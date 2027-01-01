//! Renderiza o template NSIS customizado com a mesma versão/escape/helpers do
//! tauri-bundler 2.11.1 (handlebars 6.3.0) e confere os caminhos gerados.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use handlebars::{
    Context, Handlebars, Helper, HelperResult, Output, RenderContext, RenderErrorReason,
};
use serde_json::{json, Value};

fn handlebars_or(
    h: &Helper<'_>,
    _: &Handlebars<'_>,
    _: &Context,
    _: &mut RenderContext<'_, '_>,
    out: &mut dyn Output,
) -> HelperResult {
    let param1 = h.param(0).unwrap().render();
    let param2 = h.param(1).unwrap();
    out.write(&if param1.is_empty() {
        param2.render()
    } else {
        param1
    })?;
    Ok(())
}

fn association_description(
    h: &Helper<'_>,
    _: &Handlebars<'_>,
    _: &Context,
    _: &mut RenderContext<'_, '_>,
    out: &mut dyn Output,
) -> HelperResult {
    let description = h.param(0).unwrap().render();
    let ext = h.param(1).unwrap();
    out.write(&if description.is_empty() {
        format!("{} File", ext.render().to_uppercase())
    } else {
        description
    })?;
    Ok(())
}

fn handlebars_no_escape(
    h: &Helper<'_>,
    _: &Handlebars<'_>,
    _: &Context,
    _: &mut RenderContext<'_, '_>,
    out: &mut dyn Output,
) -> HelperResult {
    let param = h
        .param(0)
        .ok_or(RenderErrorReason::ParamNotFoundForIndex("no-escape", 0))?;
    write!(out, "{}", param.render())?;
    Ok(())
}

fn fixture() -> Value {
    // Destinos reais do bundle (tauri.conf.json resources: ../resources/bin -> bin,
    // ../ui-dist -> ui-dist) mais um binário lateral para exercitar `{{this}}`.
    let resources = BTreeMap::from([
        (
            "desktop/resources/bin/README.md",
            json!(["bin", "bin\\README.md"]),
        ),
        (
            "desktop/resources/bin/atrium-server.exe",
            json!(["bin", "bin\\atrium-server.exe"]),
        ),
        (
            "desktop/resources/bin/atrium-rust-desktop.exe",
            json!(["bin", "bin\\atrium-rust-desktop.exe"]),
        ),
        (
            "desktop/ui-dist/styles.css",
            json!(["ui-dist", "ui-dist\\styles.css"]),
        ),
        (
            "desktop/ui-dist/bootstrap.js",
            json!(["ui-dist", "ui-dist\\bootstrap.js"]),
        ),
        (
            "desktop/ui-dist/index.html",
            json!(["ui-dist", "ui-dist\\index.html"]),
        ),
        (
            "desktop/resources/vcruntime140.dll",
            json!(["", "vcruntime140.dll"]),
        ),
    ]);
    let binaries = BTreeMap::from([("desktop/resources/atrium-sidecar.exe", "atrium-sidecar.exe")]);
    // Reproduz o tauri-bundler real: resources_dirs = diretórios pais dos
    // destinos dos resources; recurso na raiz (ex.: vcruntime140.dll) gera "".
    let mut derived_dirs = BTreeSet::new();
    for target in resources.values() {
        let path = target
            .as_array()
            .and_then(|pair| pair.get(1))
            .and_then(Value::as_str)
            .expect("destino de resource ausente");
        let parent = path.rsplit_once('\\').map(|(p, _)| p).unwrap_or("");
        derived_dirs.insert(parent.to_string());
    }
    let resources_dirs: Vec<String> = derived_dirs.into_iter().collect();
    // Inclui o pai vazio também em resources_ancestors para exercitar o guard
    // do loop de RMDir /REBOOTOK do desinstalador.
    let resources_ancestors = resources_dirs.clone();
    json!({
        "installer_target": "x86_64-pc-windows-msvc",
        "unicode": "true",
        "compression": "lzma",
        "additional_plugins_paths": [],
        "tauri_dir": "desktop/src-tauri",
        "manufacturer": "ATRIUM Rust",
        "product_name": "ATRIUM Rust",
        "version": "0.1.0-beta.6",
        "version_with_build": "0.1.0.4",
        "homepage": "https://github.com/ricarossetto/atrium-rust",
        "install_mode": "currentUser",
        "license": "",
        "installer_icon": "icons/icon.ico",
        "sidebar_image": "",
        "header_image": "",
        "uninstaller_icon": "icons/icon.ico",
        "uninstaller_header_image": "",
        "main_binary_name": "atrium-rust-desktop",
        "main_binary_path": "target/release/atrium-rust-desktop.exe",
        "bundle_id": "br.adv.atrium.rust",
        "copyright": "ATRIUM",
        "out_file": "nsis-output.exe",
        "arch": "x64",
        "allow_downgrades": "true",
        "display_language_selector": "false",
        "install_webview2_mode": "downloadBootstrapper",
        "webview2_installer_args": "",
        "webview2_bootstrapper_path": "",
        "webview2_installer_path": "",
        "minimum_webview2_version": "",
        "uninstaller_sign_cmd": "",
        "estimated_size": 1024,
        "start_menu_folder": "",
        "resources": resources,
        "resources_dirs": resources_dirs,
        "resources_ancestors": resources_ancestors,
        "binaries": binaries,
        "file_associations": [],
        "deep_link_protocols": ["atrium"],
        "languages": ["PortugueseBR"],
        "language_files": [],
    })
}

fn main() {
    // Mantém o pin de libc (checksum compatível com a higiene do repo) em uso.
    let _ = std::mem::size_of::<libc::c_int>();
    let template_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("desktop/src-tauri/nsis/installer.nsi"));
    let template = std::fs::read_to_string(&template_path)
        .unwrap_or_else(|e| panic!("não foi possível ler {}: {e}", template_path.display()));

    let mut hb = Handlebars::new();
    hb.register_helper("or", Box::new(handlebars_or));
    hb.register_helper("association-description", Box::new(association_description));
    hb.register_helper("no-escape", Box::new(handlebars_no_escape));
    hb.register_escape_fn(|s| {
        let mut output = String::new();
        for c in s.chars() {
            match c {
                '"' => output.push_str("$\\\""),
                '$' => output.push_str("$$"),
                '`' => output.push_str("$\\`"),
                '\n' => output.push_str("$\\n"),
                '\t' => output.push_str("$\\t"),
                '\r' => output.push_str("$\\r"),
                _ => output.push(c),
            }
        }
        output
    });
    hb.register_template_string("installer.nsi", template)
        .expect("template Handlebars inválido");
    let rendered = hb
        .render("installer.nsi", &fixture())
        .expect("falha ao renderizar template NSIS");

    assert!(
        !rendered.contains("{{") && !rendered.contains("}}"),
        "saída renderizada contém expressão Handlebars literal:\n{}",
        rendered
            .lines()
            .filter(|line| line.contains("{{") || line.contains("}}"))
            .take(20)
            .collect::<Vec<_>>()
            .join("\n")
    );

    let data = fixture();
    assert!(
        data["resources_dirs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.as_str() == Some("")),
        "fixture deve conter resources_dirs vazio (recurso na raiz)"
    );
    assert!(
        data["resources_ancestors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.as_str() == Some("")),
        "fixture deve conter resources_ancestors vazio (recurso na raiz)"
    );
    for line in rendered.lines() {
        assert!(
            !line.contains(r#""$INSTDIR\""#),
            "caminho com barra final em $INSTDIR: {line}"
        );
        assert!(
            !line.contains(r#""$AtriumStageDir\""#),
            "caminho com barra final em $AtriumStageDir: {line}"
        );
    }
    let paths = [
        "ui-dist\\styles.css",
        "ui-dist\\bootstrap.js",
        "ui-dist\\index.html",
        "bin\\README.md",
        "bin\\atrium-server.exe",
        "bin\\atrium-rust-desktop.exe",
        "vcruntime140.dll",
        "atrium-sidecar.exe",
    ];
    let lines: Vec<&str> = rendered.lines().map(str::trim).collect();
    for path in paths {
        let full = format!("$INSTDIR\\{path}");
        for expected in [
            format!("!insertmacro AtriumCheckCollisionPath \"{full}\""),
            format!("!insertmacro AtriumBackupPath \"{full}\""),
            format!("!insertmacro AtriumRestorePath \"{full}\""),
            format!("Delete \"{full}\""),
            format!("!insertmacro AtriumPromotePath \"$AtriumStageDir\\{path}\" \"{full}\""),
        ] {
            assert!(
                lines.iter().any(|line| *line == expected),
                "caminho ausente/incorreto na saída renderizada: {expected}"
            );
        }
        assert!(
            rendered.contains(&format!("\"/oname={path}\"")),
            "File /oname ausente/incorreto para {path}"
        );
    }
    assert!(rendered.contains("SetOutPath \"$AtriumStageDir\""));
    assert!(
        rendered.find("SetOutPath \"$AtriumStageDir\"").unwrap()
            < rendered.find("\"/oname=").unwrap(),
        "SetOutPath do staging deve preceder os File"
    );
    assert!(
        rendered.rfind("\"/oname=").unwrap()
            < rendered.rfind("!insertmacro AtriumPromotePath").unwrap(),
        "todos os File devem ocorrer antes da promoção"
    );
    assert!(
        rendered
            .find("StrCpy $AtriumModificationStarted 1")
            .unwrap()
            < rendered.find("!insertmacro AtriumPromotePath").unwrap(),
        "rollback deve ser armado imediatamente antes da promoção"
    );
    assert!(
        lines.iter().any(|line| *line
            == "!insertmacro AtriumPromotePath \"$AtriumStageDir\\${MAINBINARYNAME}.exe\" \"$INSTDIR\\${MAINBINARYNAME}.exe\""),
        "promoção do executável principal ausente/incorreta"
    );
    assert!(rendered.contains("\"desktop/resources/bin/atrium-server.exe\""));
    println!(
        "NSIS render OK: Handlebars 6.3.0; {} caminhos reais verificados",
        paths.len()
    );
}
