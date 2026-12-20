//! Serviço de arquivos estáticos com allowlist.
//!
//! Espelha as regras do Senda (`serveStatic`/`isPrivateStaticPath`): somente
//! arquivos explicitamente permitidos dentro do diretório de estáticos são
//! servidos; `..`, segmentos ocultos (`.env`, `.git/`, …), diretórios privados
//! (`data/`, `lib/`, `tests/`, …) e extensões sensíveis são recusados, inclusive
//! quando o alvo real (após resolver link simbólico) sai da raiz permitida.
//! O fallback de SPA (`index.html`) vale apenas para as rotas do painel.

use axum::body::Bytes;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

/// Rotas do painel (mesmas do Senda, `VIEW_PATHS`) que recebem o `index.html`.
pub const PANEL_ROUTES: &[&str] = &[
    "",
    "app",
    "login",
    "visao-geral",
    "trabalho/processos",
    "trabalho/publicacoes",
    "trabalho/tarefas",
    "trabalho/agenda",
    "relacionamento/contatos",
    "relacionamento/atendimentos",
    "gestao/financeiro",
    "gestao/relatorios",
    "calculos",
    "gestao/calculos",
    "gestao/documentos",
    "inteligencia/assistente",
    "inteligencia/prompts",
    "acesso",
    "sistema/monitoramento",
    "sistema/integracoes",
    "sistema/credenciais-judiciais",
    "sistema/configuracoes",
    "sistema/importador",
    "sistema/auditoria",
    "sistema/links",
];

/// Prefixos de diretório privado, recusados mesmo dentro da raiz de estáticos.
const PRIVATE_PREFIXES: &[&str] = &[
    "data/",
    ".git/",
    ".github/",
    "lib/",
    "tests/",
    "scripts/",
    "collector/",
    "vendor/",
    "src/",
];

/// Arquivos privados na raiz da área servida.
const PRIVATE_FILES: &[&str] = &[
    ".env",
    "package.json",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "Cargo.toml",
    "Cargo.lock",
];

/// Extensões sensíveis, nunca servidas.
const PRIVATE_EXTENSIONS: &[&str] = &["key", "pem", "pfx", "p12", "crt", "env"];

/// Extensões permitidas para arquivos explícitos dentro dos diretórios públicos.
const PUBLIC_EXTENSIONS: &[&str] = &[
    "html", "css", "js", "mjs", "json", "svg", "png", "jpg", "jpeg", "gif", "ico", "webp", "ttf",
    "woff", "woff2", "wasm", "txt", "mp4", "webm",
];

/// Diretórios públicos dentro da raiz de estáticos (somente com extensão permitida).
const PUBLIC_DIRECTORIES: &[&str] = &["assets/", "css/", "js/"];

/// Arquivos públicos na raiz. Inclui exatamente os artefatos do bundle WASM
/// gerados por `crates/atrium-ui/build-wasm.sh`; qualquer outro `.js`, `.wasm`,
/// `.css` ou `.html` na raiz continua recusado.
const PUBLIC_FILES: &[&str] = &[
    "index.html",
    "favicon.ico",
    "robots.txt",
    "atrium_ui.js",
    "atrium_ui_bg.wasm",
    "bootstrap.js",
    "styles.css",
];

/// Resultado da resolução de um caminho requisitado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaticResolution {
    /// Arquivo permitido e existente, pronto para leitura.
    File(PathBuf),
    /// Caminho inválido (codificação excessiva ou caractere nulo).
    InvalidPath,
    /// Arquivo fora da allowlist, privado, inexistente ou rota não-painel.
    NotFound,
}

/// Erro de decodificação de caminho estático.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StaticPathError {
    /// Percent-encoding inválido ou aninhado além do limite aceito.
    #[error("caminho com codificação inválida")]
    InvalidEncoding,
}

/// Decodifica percent-encoding repetidamente (até 4 níveis, como no Senda),
/// recusando codificação excessiva.
pub fn decode_static_path(raw_path: &str) -> Result<String, StaticPathError> {
    let mut decoded = raw_path.to_string();
    for _ in 0..4 {
        let next = percent_decode(&decoded).ok_or(StaticPathError::InvalidEncoding)?;
        if next == decoded {
            return Ok(decoded);
        }
        decoded = next;
    }
    Err(StaticPathError::InvalidEncoding)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let value = u8::from_str_radix(hex, 16).ok()?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn extension_of(relative: &str) -> &str {
    relative
        .rsplit('.')
        .next()
        .filter(|_| relative.contains('.'))
        .unwrap_or("")
}

fn is_private_static_path(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    let segments: Vec<&str> = lower
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.iter().any(|segment| segment.starts_with('.')) {
        return true;
    }
    if PRIVATE_FILES
        .iter()
        .any(|file| file.eq_ignore_ascii_case(&lower))
    {
        return true;
    }
    if PRIVATE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()))
    {
        return true;
    }
    let extension = extension_of(&lower);
    PRIVATE_EXTENSIONS.contains(&extension)
}

fn is_allowed_static_path(relative: &str) -> bool {
    if PUBLIC_FILES.contains(&relative) {
        return true;
    }
    if PUBLIC_DIRECTORIES
        .iter()
        .any(|directory| relative.starts_with(directory))
    {
        let extension = extension_of(relative).to_ascii_lowercase();
        return PUBLIC_EXTENSIONS.contains(&extension.as_str());
    }
    false
}

/// Normaliza a rota requisitada (sem barras das pontas) para comparação com o painel.
pub fn normalize_route(raw_path: &str) -> String {
    raw_path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

fn path_root(path: &Path) -> PathBuf {
    let mut root = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            Component::RootDir => root.push(Component::RootDir.as_os_str()),
            _ => break,
        }
    }
    root
}

fn path_parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// Resolve o caminho real seguindo links simbólicos (até 8 saltos), sem expor
/// componentes `..`/`.` no resultado. Usado para conferir se o alvo permanece
/// dentro da raiz permitida.
fn resolve_real_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut resolved = path_root(&absolute);
    let mut pending = path_parts(&absolute);
    let mut hops = 0u32;
    while let Some(part) = pending.pop_front() {
        if part == OsStr::new("..") {
            resolved.pop();
            continue;
        }
        if part == OsStr::new(".") || part.is_empty() {
            continue;
        }
        resolved.push(&part);
        let metadata = std::fs::symlink_metadata(&resolved)?;
        if metadata.file_type().is_symlink() {
            hops += 1;
            if hops > 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "links simbólicos em excesso",
                ));
            }
            let target = std::fs::read_link(&resolved)?;
            resolved.pop();
            let target_path = if target.is_absolute() {
                target
            } else {
                resolved.join(target)
            };
            let absolute_target = if target_path.is_absolute() {
                target_path
            } else {
                std::env::current_dir()?.join(target_path)
            };
            resolved = path_root(&absolute_target);
            for target_part in path_parts(&absolute_target).into_iter().rev() {
                pending.push_front(target_part);
            }
        }
    }
    Ok(resolved)
}

/// Resolve `raw_path` dentro de `static_dir` aplicando allowlist, bloqueio de
/// travessia e conferência do alvo real (links simbólicos).
pub fn resolve_static_file(static_dir: &Path, raw_path: &str) -> StaticResolution {
    let decoded = match decode_static_path(raw_path) {
        Ok(decoded) => decoded,
        Err(StaticPathError::InvalidEncoding) => return StaticResolution::InvalidPath,
    };
    let normalized = decoded.replace('\\', "/");
    if normalized.contains('\0') {
        return StaticResolution::NotFound;
    }
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments
        .iter()
        .any(|segment| *segment == "." || *segment == "..")
    {
        return StaticResolution::NotFound;
    }
    let clean_route = normalize_route(&normalized);
    let is_panel_route = PANEL_ROUTES.contains(&clean_route.as_str());
    let relative = if is_panel_route {
        "index.html".to_string()
    } else {
        clean_route
    };
    if !is_allowed_static_path(&relative) || is_private_static_path(&relative) {
        return StaticResolution::NotFound;
    }
    let candidate = static_dir.join(&relative);
    let Ok(real_root) = resolve_real_path(static_dir) else {
        return StaticResolution::NotFound;
    };
    let Ok(target) = resolve_real_path(&candidate) else {
        return StaticResolution::NotFound;
    };
    if !target.starts_with(&real_root) {
        return StaticResolution::NotFound;
    }
    let target_relative = target
        .strip_prefix(&real_root)
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if !is_allowed_static_path(&target_relative) || is_private_static_path(&target_relative) {
        return StaticResolution::NotFound;
    }
    match std::fs::metadata(&target) {
        Ok(info) if info.is_file() => StaticResolution::File(target),
        _ => StaticResolution::NotFound,
    }
}

/// Tipo de conteúdo pelo nome do arquivo (extensão em minúsculas).
pub fn mime_type_for(path: &Path) -> &'static str {
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "ttf" => "font/ttf",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

/// Política de `Cache-Control` para arquivos estáticos públicos da UI.
pub fn cache_control_for(path: &Path) -> &'static str {
    let file_name = path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if file_name == "index.html" {
        return "no-cache, must-revalidate";
    }
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "woff2" | "woff" | "ttf" | "ico" | "svg" | "png" | "jpg" | "jpeg" | "webp" | "gif" => {
            "public, max-age=604800"
        }
        _ => "public, max-age=0, must-revalidate",
    }
}

/// Indica se o `Content-Type` se beneficia de compressão HTTP `gzip`.
pub fn is_compressible_mime(mime: &str) -> bool {
    let media_type = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media_type.as_str(),
        "application/wasm"
            | "application/json"
            | "text/css"
            | "text/javascript"
            | "application/javascript"
            | "text/html"
            | "image/svg+xml"
    )
}

/// Tamanho mínimo de payload para aplicar compressão `gzip` (1 KiB).
pub const GZIP_MIN_BYTES: usize = 1024;

/// Metadados de frescor do arquivo estático no disco.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StaticFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

/// Artefato estático cacheado em memória com `ETag` SHA-256 curto e variante
/// `gzip` pré-comprimida.
#[derive(Debug, Clone)]
pub struct CachedStaticAsset {
    stamp: StaticFileStamp,
    pub mime: &'static str,
    pub cache_control: &'static str,
    pub etag: String,
    pub raw: Bytes,
    pub gzip: Option<Bytes>,
}

/// Cache em memória de arquivos estáticos validado por metadados do disco
/// (`symlink_metadata` + `(dev, ino)` em Unix, preservando a validação
/// anti-symlink de [`resolve_static_file`]).
#[derive(Debug, Default)]
pub struct StaticFileCache {
    entries: RwLock<HashMap<PathBuf, Arc<CachedStaticAsset>>>,
}

impl StaticFileCache {
    /// Cria um cache vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Obtém o artefato do cache se o carimbo de metadados coincidir com o disco;
    /// caso contrário, lê do disco, calcula `ETag` e pré-comprime `gzip`.
    pub fn get_or_load(&self, path: &Path) -> io::Result<Arc<CachedStaticAsset>> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Link simbólico não permitido para arquivo estático.",
            ));
        }
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        let stamp = StaticFileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        };

        if let Ok(guard) = self.entries.read() {
            if let Some(existing) = guard.get(path) {
                if existing.stamp == stamp {
                    return Ok(Arc::clone(existing));
                }
            }
        }

        let bytes = std::fs::read(path)?;
        let mime = mime_type_for(path);
        let cache_control = cache_control_for(path);
        let digest = Sha256::digest(&bytes);
        let mut short_hex = String::with_capacity(16);
        for byte in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut short_hex, "{byte:02x}");
        }
        let etag = format!("\"{short_hex}\"");
        let gzip = if is_compressible_mime(mime) && bytes.len() >= GZIP_MIN_BYTES {
            atrium_judicial::gzip_compress_fast(&bytes)
                .ok()
                .filter(|compressed| compressed.len() < bytes.len())
                .map(Bytes::from)
        } else {
            None
        };
        let asset = Arc::new(CachedStaticAsset {
            stamp,
            mime,
            cache_control,
            etag,
            raw: Bytes::from(bytes),
            gzip,
        });
        if let Ok(mut guard) = self.entries.write() {
            // Limita cardinalidade defensivamente para evitar crescimento ilimitado.
            if guard.len() >= 256 && !guard.contains_key(path) {
                guard.clear();
            }
            guard.insert(path.to_path_buf(), Arc::clone(&asset));
        }
        Ok(asset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotas_do_painel_e_uniformes() {
        assert!(PANEL_ROUTES.contains(&"trabalho/processos"));
        assert_eq!(
            normalize_route("/trabalho/processos/"),
            "trabalho/processos"
        );
        assert_eq!(normalize_route("\\app\\"), "app");
    }

    #[test]
    fn decode_repetido_e_limitado() {
        assert_eq!(
            decode_static_path("/%252e%252e/x").unwrap_or_default(),
            "/../x"
        );
        assert!(decode_static_path("/%2525252525252e").is_err());
    }

    #[test]
    fn resolve_real_path_pop_componentes() {
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let ui = temp.path().join("ui");
        std::fs::create_dir_all(ui.join("assets")).unwrap_or_else(|error| panic!("{error}"));
        std::fs::write(ui.join("index.html"), "ok").unwrap_or_else(|error| panic!("{error}"));
        let resolved = resolve_real_path(&ui.join("assets/../index.html"))
            .unwrap_or_else(|error| panic!("{error}"));
        let expected =
            resolve_real_path(&ui.join("index.html")).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(resolved, expected);
    }

    #[test]
    fn allowlist_raiz_aceita_apenas_arquivos_publicos_e_bundle_wasm() {
        assert_eq!(
            PUBLIC_FILES,
            &[
                "index.html",
                "favicon.ico",
                "robots.txt",
                "atrium_ui.js",
                "atrium_ui_bg.wasm",
                "bootstrap.js",
                "styles.css",
            ]
        );
        let temp = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let ui = temp.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap_or_else(|error| panic!("{error}"));
        let bundle = [
            "atrium_ui.js",
            "atrium_ui_bg.wasm",
            "bootstrap.js",
            "styles.css",
        ];
        for file in PUBLIC_FILES {
            std::fs::write(ui.join(file), b"conteudo sintetico")
                .unwrap_or_else(|error| panic!("{error}"));
        }
        for file in bundle {
            let resolved = resolve_static_file(&ui, &format!("/{file}"));
            assert!(
                matches!(resolved, StaticResolution::File(_)),
                "bundle {file} deveria ser permitido, obtido {resolved:?}"
            );
        }
        let denied = [
            "app.js",
            "evil.wasm",
            "config.css",
            "outro.html",
            "atrium_ui.d.ts",
            "outro.js",
            "outro.wasm",
            "outro.css",
        ];
        for file in denied {
            std::fs::write(ui.join(file), b"nao servir").unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(
                resolve_static_file(&ui, &format!("/{file}")),
                StaticResolution::NotFound,
                "arquivo arbitrário {file} deveria ser recusado"
            );
        }
    }
}
