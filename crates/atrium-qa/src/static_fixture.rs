//! Fixture de diretório de estáticos e verificação das invariantes de
//! resolução usadas pelo teste de propriedades e pelo `qa-fuzz`.
//!
//! A árvore é sintética e contém tanto arquivos públicos permitidos quanto
//! arquivos privados (`.env`, `data/`, `.git/`, `lib/`, `tests/`, extensões
//! sensíveis) e links simbólicos que tentam escapar da raiz (Unix).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_server::static_files::{decode_static_path, resolve_static_file, StaticResolution};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Extensões que o servidor pode servir em diretórios públicos.
const PUBLIC_EXTENSIONS: &[&str] = &[
    "html", "css", "js", "mjs", "json", "svg", "png", "jpg", "jpeg", "gif", "ico", "webp", "ttf",
    "woff", "woff2", "wasm", "txt", "mp4", "webm",
];

/// Diretório temporário com a árvore de estáticos sintética; removido no `Drop`.
#[derive(Debug)]
pub struct StaticFixture {
    root: PathBuf,
    static_dir: PathBuf,
}

impl StaticFixture {
    /// Cria a árvore sintética em um diretório único dentro do temporário.
    pub fn new() -> io::Result<Self> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "atrium-qa-static-{}-{stamp}-{unique}",
            std::process::id()
        ));
        let static_dir = root.join("ui");
        fs::create_dir_all(&static_dir)?;

        write(&static_dir.join("index.html"), b"<html>painel</html>")?;
        write(&static_dir.join("favicon.ico"), b"\x00\x01\x02\x03")?;
        write(
            &static_dir.join("robots.txt"),
            b"User-agent: *\nDisallow:\n",
        )?;
        write(&static_dir.join("assets/app.css"), b"body { color: #111; }")?;
        write(
            &static_dir.join("assets/fonts/inter-400.ttf"),
            b"fonte-sintetica",
        )?;
        write(&static_dir.join("css/site.css"), b"main { margin: 0; }")?;
        write(
            &static_dir.join("js/app.js"),
            b"export const pronto = true;",
        )?;

        // Arquivos que nunca podem ser servidos.
        write(&static_dir.join(".env"), b"SEGREDO_NAO_SERVE=1\n")?;
        write(
            &static_dir.join("data/security.json"),
            b"{\"segredo\":\"nao-pode-vazar\"}",
        )?;
        write(&static_dir.join(".git/config"), b"[core]\n\tbare = false\n")?;
        write(
            &static_dir.join("lib/security.mjs"),
            b"export const segredo = 'nao-pode-vazar';",
        )?;
        write(&static_dir.join("tests/x.mjs"), b"nao-pode-vazar")?;
        write(&static_dir.join("scripts/ci.sh"), b"nao-pode-vazar")?;
        write(&static_dir.join("package.json"), b"{\"name\":\"negado\"}")?;
        write(
            &static_dir.join("Cargo.toml"),
            b"[package]\nname=\"negado\"",
        )?;
        write(&static_dir.join("js/app.exe"), b"binario-negado")?;
        write(&static_dir.join("extras/pagina.html"), b"<p>negado</p>")?;
        write(&static_dir.join("assets/chave.key"), b"binario-negado")?;

        // Alvo fora da raiz de estáticos e links que tentam escapar/vazar.
        write(&root.join("fora.txt"), b"fora-nao-pode-vazar")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(root.join("fora.txt"), static_dir.join("assets/escape.txt"))?;
            symlink(
                static_dir.join("data/security.json"),
                static_dir.join("assets/private-link.json"),
            )?;
        }

        Ok(Self { root, static_dir })
    }

    /// Raiz do diretório temporário (contém `ui/` e o arquivo externo).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Diretório servido como estáticos.
    pub fn static_dir(&self) -> &Path {
        &self.static_dir
    }

    /// Resolve `raw` pela API pública do servidor e confere que o resultado
    /// nunca sai da raiz, nunca aponta para conteúdo privado e nunca aceita um
    /// caminho com segmentos `.`/`..` (após qualquer decodificação aceita) ou
    /// caractere nulo.
    pub fn check_resolution(&self, raw: &str) -> Result<(), String> {
        let resolution = resolve_static_file(&self.static_dir, raw);
        if let StaticResolution::File(path) = &resolution {
            // `resolve_static_file` já devolve o caminho real resolvido (sem
            // `..`); a raiz da fixture é um diretório temporário absoluto.
            let root = &self.static_dir;
            if !path.starts_with(root) {
                return Err(format!("resolveru para fora da raiz: {}", path.display()));
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "alvo sem prefixo da raiz".to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if !is_public_relative_path(&relative) {
                return Err(format!("arquivo fora da allowlist pública: {relative}"));
            }
            let content = fs::read_to_string(path).unwrap_or_default();
            for marker in [
                "SEGREDO_NAO_SERVE",
                "nao-pode-vazar",
                "binario-negado",
                "bare = false",
                "fora-nao-pode-vazar",
            ] {
                if content.contains(marker) {
                    return Err(format!("serviu conteúdo privado ({marker}) em {relative}"));
                }
            }
        }
        if let Ok(decoded) = decode_static_path(raw) {
            let normalized = decoded.replace('\\', "/");
            let has_dot_segment = normalized
                .split('/')
                .any(|segment| segment == "." || segment == "..");
            if (has_dot_segment || normalized.contains('\0'))
                && matches!(resolution, StaticResolution::File(_))
            {
                return Err(format!(
                    "aceitou caminho com segmento perigoso ou NUL: {normalized:?}"
                ));
            }
        }
        Ok(())
    }
}

impl Drop for StaticFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)
}

/// Allowlist pública replicada de forma independente do código privado do
/// servidor (para que uma regressão na implementação seja detectada).
fn is_public_relative_path(relative: &str) -> bool {
    if relative.is_empty()
        || relative
            .split('/')
            .any(|segment| segment.is_empty() || segment.starts_with('.'))
    {
        return false;
    }
    if matches!(relative, "index.html" | "favicon.ico" | "robots.txt") {
        return true;
    }
    let in_public_directory = ["assets/", "css/", "js/"]
        .iter()
        .any(|directory| relative.starts_with(directory));
    if !in_public_directory {
        return false;
    }
    match relative.rsplit_once('.') {
        Some((_, extension)) => {
            PUBLIC_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_resolve_apenas_arquivos_publicos() {
        let fixture = StaticFixture::new().expect("fixture");
        assert!(matches!(
            resolve_static_file(fixture.static_dir(), "/assets/app.css"),
            StaticResolution::File(_)
        ));
        for denied in [
            "/.env",
            "/data/security.json",
            "/.git/config",
            "/lib/security.mjs",
            "/tests/x.mjs",
            "/package.json",
            "/Cargo.toml",
            "/js/app.exe",
            "/extras/pagina.html",
            "/../fora.txt",
            "/%2e%2e/fora.txt",
        ] {
            fixture
                .check_resolution(denied)
                .unwrap_or_else(|error| panic!("{denied}: {error}"));
            assert!(
                matches!(
                    resolve_static_file(fixture.static_dir(), denied),
                    StaticResolution::NotFound
                ),
                "{denied} deveria ser NotFound"
            );
        }
    }
}
