//! Empacotamento reproduzível e extração segura de bundles `.zip` do ATRIUM.
//!
//! Proteções implementadas:
//! - Verificação SHA-256 em tempo constante antes de extrair qualquer byte;
//! - Anti-Zip-Slip (rejeita caminhos absolutos, `..`, backslashes e prefixos de drive);
//! - Anti-Zip-Bomb (limites estritos de contagem de entradas e bytes descomprimidos reais);
//! - Anti-symlink (rejeita entradas symlink no `.zip` e valida diretórios de destino).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::error::{InstallerError, Result};
use crate::fs_safe::{
    ensure_dir_no_symlink, reject_symlinks_in_path, set_unix_permissions, validate_safe_rel_path,
};
use crate::manifest::validate_sha256_hex;
use crate::platform::{OsFamily, TargetPlatform};

/// Número máximo de entradas permitidas em um pacote `.zip` de release.
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;

/// Limite máximo de bytes descomprimidos permitidos em um pacote `.zip` (512 MiB).
pub const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Nome do arquivo de metadados gravado na raiz do pacote `.zip`.
pub const BUNDLE_META_FILE: &str = "bundle-meta.json";

/// Metadados embarcados dentro de cada pacote `.zip` de release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleMetadata {
    /// Plataforma alvo do pacote.
    pub platform: TargetPlatform,
    /// Versão SemVer do pacote (opcional quando empacotado sem tag explícita).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Caminho relativo do binário principal dentro do `.zip`.
    pub binary_rel_path: String,
    /// Caminho relativo do diretório `ui-dist` dentro do `.zip`.
    pub ui_dir_rel_path: String,
}

/// Resultado do empacotamento de um pacote `.zip` de release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackedArtifact {
    /// Caminho de saída onde o `.zip` foi gravado.
    pub archive_path: PathBuf,
    /// Plataforma alvo.
    pub platform: TargetPlatform,
    /// Digest SHA-256 em hex minúsculo do arquivo `.zip`.
    pub sha256: String,
    /// Tamanho em bytes do arquivo `.zip`.
    pub size_bytes: u64,
    /// Caminho relativo do binário dentro do `.zip`.
    pub binary_rel_path: String,
    /// Caminho relativo do diretório de UI dentro do `.zip`.
    pub ui_dir_rel_path: String,
    /// Quantidade total de arquivos incluídos no pacote.
    pub file_count: usize,
}

/// Resultado da extração verificada de um pacote `.zip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedBundle {
    /// Diretório raiz onde o pacote foi extraído.
    pub root_dir: PathBuf,
    /// Metadados lidos de `bundle-meta.json`, quando presentes.
    pub metadata: Option<BundleMetadata>,
    /// Quantidade de arquivos extraídos.
    pub extracted_files: usize,
    /// Total de bytes descomprimidos gravados em disco.
    pub extracted_bytes: u64,
}

/// Calcula o SHA-256 hexadecimal minúsculo de um slice de bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Compara o SHA-256 de `bytes` com `expected_sha256` em tempo constante.
pub fn verify_sha256_bytes(bytes: &[u8], expected_sha256: &str) -> Result<()> {
    let normalized_expected = validate_sha256_hex(expected_sha256)?;
    let expected_raw = hex::decode(&normalized_expected)
        .map_err(|_| InstallerError::Archive("SHA-256 esperado inválido".to_string()))?;
    let actual_raw = Sha256::digest(bytes);
    if bool::from(actual_raw.as_slice().ct_eq(expected_raw.as_slice())) {
        Ok(())
    } else {
        Err(InstallerError::Archive(format!(
            "SHA-256 divergente: esperado {normalized_expected}, obtido {}",
            hex::encode(actual_raw)
        )))
    }
}

/// Empacota o binário do ATRIUM e o diretório `ui-dist` em um `.zip` determinístico.
pub fn pack_release_bundle(
    binary_path: &Path,
    ui_dist_dir: &Path,
    out_zip_path: &Path,
    platform: TargetPlatform,
) -> Result<PackedArtifact> {
    pack_release_bundle_with_version(binary_path, ui_dist_dir, out_zip_path, platform, None)
}

/// Variante de `pack_release_bundle` que grava também a versão em `bundle-meta.json`.
pub fn pack_release_bundle_with_version(
    binary_path: &Path,
    ui_dist_dir: &Path,
    out_zip_path: &Path,
    platform: TargetPlatform,
    version: Option<&str>,
) -> Result<PackedArtifact> {
    pack_release_bundle_with_files(
        binary_path,
        ui_dist_dir,
        out_zip_path,
        platform,
        version,
        &[],
    )
}

/// Variante de `pack_release_bundle_with_version` que copia `root_files` (ex.: `LICENSE`
/// e `NOTICE.md`) para a raiz do pacote, sem sobrescrever entradas existentes.
pub fn pack_release_bundle_with_files(
    binary_path: &Path,
    ui_dist_dir: &Path,
    out_zip_path: &Path,
    platform: TargetPlatform,
    version: Option<&str>,
    root_files: &[PathBuf],
) -> Result<PackedArtifact> {
    reject_symlinks_in_path(binary_path)?;
    reject_symlinks_in_path(ui_dist_dir)?;
    let bin_meta =
        fs::symlink_metadata(binary_path).map_err(|e| InstallerError::io(binary_path, e))?;
    if !bin_meta.is_file() {
        return Err(InstallerError::Archive(format!(
            "binário de origem não é arquivo regular: {}",
            binary_path.display()
        )));
    }
    let ui_meta =
        fs::symlink_metadata(ui_dist_dir).map_err(|e| InstallerError::io(ui_dist_dir, e))?;
    if !ui_meta.is_dir() {
        return Err(InstallerError::Archive(format!(
            "diretório ui-dist inválido: {}",
            ui_dist_dir.display()
        )));
    }

    let binary_rel_path = platform.default_binary_rel_path();
    let ui_dir_rel_path = "ui-dist".to_string();

    let mut entries: BTreeMap<String, (Vec<u8>, u32)> = BTreeMap::new();

    let binary_bytes = fs::read(binary_path).map_err(|e| InstallerError::io(binary_path, e))?;
    let bin_mode = match platform.os_family() {
        OsFamily::Windows => 0o644,
        OsFamily::Macos | OsFamily::Linux => 0o755,
    };
    entries.insert(binary_rel_path.clone(), (binary_bytes, bin_mode));

    collect_dir_files(ui_dist_dir, Path::new(&ui_dir_rel_path), &mut entries)?;

    let bundle_meta = BundleMetadata {
        platform,
        version: version.map(ToOwned::to_owned),
        binary_rel_path: binary_rel_path.clone(),
        ui_dir_rel_path: ui_dir_rel_path.clone(),
    };
    let meta_json = serde_json::to_vec_pretty(&bundle_meta)
        .map_err(|e| InstallerError::json("bundle-meta.json", e))?;
    entries.insert(BUNDLE_META_FILE.to_string(), (meta_json, 0o644));

    for file in root_files {
        reject_symlinks_in_path(file)?;
        let name = file.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            InstallerError::UnsafePath {
                path: file.display().to_string(),
                reason: "nome de arquivo adicional inválido".to_string(),
            }
        })?;
        validate_safe_rel_path(name)?;
        let bytes = fs::read(file).map_err(|e| InstallerError::io(file, e))?;
        if entries.insert(name.to_string(), (bytes, 0o644)).is_some() {
            return Err(InstallerError::Archive(format!(
                "arquivo adicional repetido ou reservado no pacote: '{name}'"
            )));
        }
    }

    if entries.len() > MAX_ARCHIVE_ENTRIES {
        return Err(InstallerError::Archive(format!(
            "pacote excede o limite máximo de {MAX_ARCHIVE_ENTRIES} entradas"
        )));
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let fixed_time = DateTime::from_date_and_time(2025, 1, 1, 0, 0, 0)
            .unwrap_or_else(|_| DateTime::default());

        for (rel_name, (data, mode)) in &entries {
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(*mode)
                .last_modified_time(fixed_time);
            writer.start_file(rel_name, options).map_err(|e| {
                InstallerError::Archive(format!("falha ao criar entrada '{rel_name}': {e}"))
            })?;
            writer.write_all(data).map_err(|e| {
                InstallerError::Archive(format!("falha ao gravar entrada '{rel_name}': {e}"))
            })?;
        }
        writer
            .finish()
            .map_err(|e| InstallerError::Archive(format!("falha ao finalizar zip: {e}")))?;
    }

    let zip_bytes = cursor.into_inner();
    let sha256 = sha256_hex(&zip_bytes);
    let size_bytes = zip_bytes.len() as u64;

    if let Some(parent) = out_zip_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_no_symlink(parent, None)?;
        }
    }
    crate::fs_safe::write_file_atomic(out_zip_path, &zip_bytes, Some(0o644))?;

    Ok(PackedArtifact {
        archive_path: out_zip_path.to_path_buf(),
        platform,
        sha256,
        size_bytes,
        binary_rel_path,
        ui_dir_rel_path,
        file_count: entries.len(),
    })
}

/// Verifica o SHA-256 em tempo constante e extrai o `.zip` de forma segura em `dest_dir`.
/// Nunca extrai um único byte se o hash não conferir.
pub fn extract_verified_bundle(
    zip_bytes: &[u8],
    expected_sha256: &str,
    dest_dir: &Path,
) -> Result<ExtractedBundle> {
    verify_sha256_bytes(zip_bytes, expected_sha256)?;
    extract_bundle_inner(
        zip_bytes,
        dest_dir,
        MAX_ARCHIVE_ENTRIES,
        MAX_EXTRACTED_BYTES,
    )
}

/// Extrai um pacote `.zip` local já validado pelo chamador (ou quando o hash não é pré-informado).
pub fn extract_bundle_unchecked_hash(zip_bytes: &[u8], dest_dir: &Path) -> Result<ExtractedBundle> {
    extract_bundle_inner(
        zip_bytes,
        dest_dir,
        MAX_ARCHIVE_ENTRIES,
        MAX_EXTRACTED_BYTES,
    )
}

/// Versão interna parametrizável nos tetos (usada também para testes de zip-bomb).
pub fn extract_bundle_with_limits(
    zip_bytes: &[u8],
    expected_sha256: &str,
    dest_dir: &Path,
    max_entries: usize,
    max_extracted_bytes: u64,
) -> Result<ExtractedBundle> {
    verify_sha256_bytes(zip_bytes, expected_sha256)?;
    extract_bundle_inner(zip_bytes, dest_dir, max_entries, max_extracted_bytes)
}

fn extract_bundle_inner(
    zip_bytes: &[u8],
    dest_dir: &Path,
    max_entries: usize,
    max_extracted_bytes: u64,
) -> Result<ExtractedBundle> {
    ensure_dir_no_symlink(dest_dir, None)?;

    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| InstallerError::Archive(format!("arquivo .zip inválido: {e}")))?;

    if archive.len() > max_entries {
        return Err(InstallerError::Archive(format!(
            "pacote .zip contém {} entradas, acima do limite de {max_entries}",
            archive.len()
        )));
    }

    if archive.has_duplicate_names() {
        return Err(InstallerError::Archive(
            "entrada duplicada detectada no diretório central do pacote .zip".to_string(),
        ));
    }

    archive.validate_header_consistency().map_err(|e| {
        InstallerError::Archive(format!(
            "inconsistência entre cabeçalhos local e central do .zip: {e}"
        ))
    })?;

    // Pré-validação completa de todas as entradas antes de gravar em disco (fail-closed).
    let mut declared_total: u64 = 0;
    let mut seen_entries: BTreeSet<String> = BTreeSet::new();
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| InstallerError::Archive(format!("falha ao ler entrada #{idx}: {e}")))?;
        validate_zip_entry_header(&entry)?;
        let entry_name = entry.name().map_err(|e| {
            InstallerError::Archive(format!("nome de entrada inválido na entrada #{idx}: {e}"))
        })?;
        let normalized = entry_name.trim_end_matches('/');
        if !normalized.is_empty() && !seen_entries.insert(normalized.to_string()) {
            return Err(InstallerError::Archive(format!(
                "entrada duplicada detectada no pacote .zip: '{normalized}'"
            )));
        }
        declared_total = declared_total.saturating_add(entry.size());
        if declared_total > max_extracted_bytes {
            return Err(InstallerError::Archive(format!(
                "tamanho descomprimido declarado excede o teto de {max_extracted_bytes} bytes"
            )));
        }
    }

    let mut extracted_files: usize = 0;
    let mut extracted_bytes: u64 = 0;
    let mut parsed_meta: Option<BundleMetadata> = None;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| InstallerError::Archive(format!("falha ao abrir entrada #{idx}: {e}")))?;
        let raw_name = entry
            .name()
            .map_err(|e| {
                InstallerError::Archive(format!("nome de entrada inválido na entrada #{idx}: {e}"))
            })?
            .into_owned();
        let is_dir = entry.is_dir() || raw_name.ends_with('/');
        let normalized_name = raw_name.trim_end_matches('/');
        if normalized_name.is_empty() {
            continue;
        }
        let rel_path = validate_safe_rel_path(normalized_name)?;
        let out_path = dest_dir.join(&rel_path);

        if is_dir {
            ensure_dir_no_symlink(&out_path, None)?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            ensure_dir_no_symlink(parent, None)?;
        }
        reject_symlinks_in_path(&out_path)?;

        let remaining = max_extracted_bytes.saturating_sub(extracted_bytes);
        let mut limited = (&mut entry).take(remaining.saturating_add(1));

        let written = if normalized_name == BUNDLE_META_FILE {
            // `bundle-meta.json` é pequeno (teto de 64 KiB) e precisa ser validado antes de continuar.
            let meta_cap = remaining.min(64 * 1024);
            let mut meta_reader = limited.take(meta_cap.saturating_add(1));
            let mut content = Vec::new();
            meta_reader.read_to_end(&mut content).map_err(|e| {
                InstallerError::Archive(format!("falha ao descomprimir '{raw_name}': {e}"))
            })?;
            let len = content.len() as u64;
            if len > remaining {
                return Err(InstallerError::Archive(format!(
                    "zip-bomb bloqueada: bytes reais excederam o teto de {max_extracted_bytes} bytes"
                )));
            }
            if len > 64 * 1024 {
                return Err(InstallerError::Archive(
                    "bundle-meta.json excede o tamanho máximo permitido de 64 KiB".to_string(),
                ));
            }
            let meta: BundleMetadata = serde_json::from_slice(&content)
                .map_err(|e| InstallerError::json(BUNDLE_META_FILE, e))?;
            validate_safe_rel_path(&meta.binary_rel_path)?;
            validate_safe_rel_path(&meta.ui_dir_rel_path)?;
            parsed_meta = Some(meta);

            let mut out_file =
                File::create(&out_path).map_err(|e| InstallerError::io(&out_path, e))?;
            out_file
                .write_all(&content)
                .map_err(|e| InstallerError::io(&out_path, e))?;
            out_file
                .sync_all()
                .map_err(|e| InstallerError::io(&out_path, e))?;
            len
        } else {
            // Extração em streaming com buffer limitado (reduz pico de RAM).
            let mut out_file =
                File::create(&out_path).map_err(|e| InstallerError::io(&out_path, e))?;
            let copied = io::copy(&mut limited, &mut out_file).map_err(|e| {
                let _ = fs::remove_file(&out_path);
                InstallerError::Archive(format!("falha ao descomprimir '{raw_name}': {e}"))
            })?;
            if copied > remaining {
                drop(out_file);
                let _ = fs::remove_file(&out_path);
                return Err(InstallerError::Archive(format!(
                    "zip-bomb bloqueada: bytes reais excederam o teto de {max_extracted_bytes} bytes"
                )));
            }
            out_file
                .sync_all()
                .map_err(|e| InstallerError::io(&out_path, e))?;
            copied
        };

        extracted_bytes = extracted_bytes.saturating_add(written);

        let is_executable = entry
            .unix_mode()
            .map(|mode| (mode & 0o111) != 0)
            .unwrap_or(false)
            || normalized_name.starts_with("bin/");
        if is_executable {
            set_unix_permissions(&out_path, 0o755)?;
        } else {
            set_unix_permissions(&out_path, 0o644)?;
        }
        extracted_files += 1;
    }

    Ok(ExtractedBundle {
        root_dir: dest_dir.to_path_buf(),
        metadata: parsed_meta,
        extracted_files,
        extracted_bytes,
    })
}

fn validate_zip_entry_header<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> Result<()> {
    let raw_name = entry.name().map_err(|e| {
        InstallerError::Archive(format!("nome de entrada inválido no arquivo .zip: {e}"))
    })?;
    if entry.is_symlink() {
        return Err(InstallerError::UnsafePath {
            path: raw_name.into_owned(),
            reason: "entrada symlink dentro do arquivo .zip é proibida".to_string(),
        });
    }
    if let Some(mode) = entry.unix_mode() {
        // S_IFLNK = 0o120000 sob máscara S_IFMT = 0o170000.
        if (mode & 0o170000) == 0o120000 {
            return Err(InstallerError::UnsafePath {
                path: raw_name.into_owned(),
                reason: "entrada symlink dentro do arquivo .zip é proibida".to_string(),
            });
        }
    }
    let trimmed = raw_name.trim_end_matches('/');
    if !trimmed.is_empty() {
        validate_safe_rel_path(trimmed)?;
    }
    Ok(())
}

fn collect_dir_files(
    src_dir: &Path,
    rel_prefix: &Path,
    out: &mut BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<()> {
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(src_dir).map_err(|e| InstallerError::io(src_dir, e))? {
        let entry = entry.map_err(|e| InstallerError::io(src_dir, e))?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let meta = fs::symlink_metadata(&child).map_err(|e| InstallerError::io(&child, e))?;
        if meta.file_type().is_symlink() {
            return Err(InstallerError::UnsafePath {
                path: child.display().to_string(),
                reason: "symlink dentro de ui-dist não é permitido no empacotamento".to_string(),
            });
        }
        let name = child.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            InstallerError::UnsafePath {
                path: child.display().to_string(),
                reason: "nome de arquivo não UTF-8".to_string(),
            }
        })?;
        let rel = rel_prefix.join(name);
        if meta.is_dir() {
            collect_dir_files(&child, &rel, out)?;
        } else if meta.is_file() {
            let bytes = fs::read(&child).map_err(|e| InstallerError::io(&child, e))?;
            let zip_key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            validate_safe_rel_path(&zip_key)?;
            out.insert(zip_key, (bytes, 0o644));
        }
    }
    Ok(())
}
