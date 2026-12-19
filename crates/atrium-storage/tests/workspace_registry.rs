//! Testes de integração do registro e isolamento multi-workspace
//! (dados 100% sintéticos).

use atrium_storage::{
    validate_workspace_id, WorkspacePaths, WorkspaceRegistry, WorkspaceStatus,
    DEFAULT_WORKSPACE_ID, MAX_REGISTRY_FILE_BYTES, MAX_WORKSPACES, WORKSPACES_DIR_NAME,
    WORKSPACES_REGISTRY_FILE_NAME,
};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

const T0: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00.000Z

#[test]
fn ciclo_de_vida_e_permissoes_privadas() {
    let dir = TempDir::new().expect("tempdir");
    let registry = WorkspaceRegistry::new(dir.path());

    // Antes do arquivo existir, ws-default já aparece ativo implicitamente.
    let initial = registry.list(true).expect("list inicial");
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].workspace_id, DEFAULT_WORKSPACE_ID);
    assert_eq!(initial[0].status, WorkspaceStatus::Active);
    assert!(initial[0].is_default);
    assert!(!registry.registry_path().exists());

    registry.ensure_initialized(T0).expect("init");
    assert_eq!(
        registry.registry_path(),
        dir.path().join(WORKSPACES_REGISTRY_FILE_NAME)
    );

    let ws_b = registry
        .register("ws-beta", "Escritório Beta", T0 + 1_000)
        .expect("register beta");
    let ws_a = registry
        .register("ws-alpha", "Escritório Alpha", T0 + 2_000)
        .expect("register alpha");
    assert_eq!(ws_a.status, WorkspaceStatus::Active);
    assert!(!ws_a.is_default);
    assert_eq!(ws_b.workspace_id, "ws-beta");

    // Ordem: ws-default primeiro, depois alfabético.
    let listed = registry.list(false).expect("list ativos");
    let ids: Vec<&str> = listed.iter().map(|r| r.workspace_id.as_str()).collect();
    assert_eq!(ids, vec!["ws-default", "ws-alpha", "ws-beta"]);

    // Arquivo 0600 e sem temporários residuais no Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(registry.registry_path())
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let leftovers: Vec<String> = fs::read_dir(dir.path())
        .expect("readdir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty());

    // Arquivar bloqueia resolve_paths(require_active = true), mas permite consulta histórica.
    let archived = registry.archive("ws-beta", T0 + 3_000).expect("archive");
    assert_eq!(archived.status, WorkspaceStatus::Archived);
    assert!(archived.archived_at.is_some());
    assert!(registry.resolve_paths("ws-beta", true).is_err());
    let beta_paths = registry
        .resolve_paths("ws-beta", false)
        .expect("paths arquivado");
    assert_eq!(
        beta_paths.workspace_directory(),
        dir.path().join(WORKSPACES_DIR_NAME).join("ws-beta")
    );
    assert_eq!(registry.list(false).expect("ativos").len(), 2);
    assert_eq!(registry.list(true).expect("todos").len(), 3);

    // Reativar libera novamente.
    let reactivated = registry.activate("ws-beta", T0 + 4_000).expect("activate");
    assert_eq!(reactivated.status, WorkspaceStatus::Active);
    assert!(reactivated.archived_at.is_none());
    assert!(registry.resolve_paths("ws-beta", true).is_ok());

    // Remover apaga apenas metadados, preservando arquivos no diretório.
    beta_paths.ensure_workspace_dir().expect("ensure beta dir");
    let sentinel = beta_paths.workspace_directory().join("sentinel.txt");
    fs::write(&sentinel, b"preservar").expect("sentinel");
    assert!(registry.remove("ws-beta", T0 + 5_000).expect("remove beta"));
    assert!(!registry
        .remove("ws-beta", T0 + 6_000)
        .expect("remove again"));
    assert!(registry.get("ws-beta").expect("get beta").is_none());
    assert!(sentinel.exists());
}

#[test]
fn ws_default_imutavel_e_teto_max_workspaces() {
    let dir = TempDir::new().expect("tempdir");
    let registry = WorkspaceRegistry::new(dir.path());

    assert!(registry
        .register(DEFAULT_WORKSPACE_ID, "Outro", T0)
        .is_err());
    assert!(registry.archive(DEFAULT_WORKSPACE_ID, T0).is_err());
    assert!(registry.remove(DEFAULT_WORKSPACE_ID, T0).is_err());
    assert_eq!(
        registry
            .activate(DEFAULT_WORKSPACE_ID, T0)
            .expect("activate default")
            .status,
        WorkspaceStatus::Active
    );

    // Preenche até exatamente MAX_WORKSPACES (incluindo ws-default).
    for idx in 1..MAX_WORKSPACES {
        let id = format!("ws-escritorio-{idx:02}");
        registry
            .register(&id, "Escritório Sintético", T0)
            .expect("register");
    }
    assert_eq!(registry.list(true).expect("list").len(), MAX_WORKSPACES);

    // O próximo deve falhar.
    assert!(registry.register("ws-excedente", "Excedente", T0).is_err());
    // Duplicado falha.
    assert!(registry.register("ws-escritorio-01", "Dup", T0).is_err());
}

#[test]
fn validacao_estrita_de_workspace_id_e_display_name() {
    let dir = TempDir::new().expect("tempdir");
    let registry = WorkspaceRegistry::new(dir.path());

    let too_long = "w".repeat(65);
    let invalid_ids = [
        "",
        "a",
        "ab",
        ".",
        "..",
        "../ws-escape",
        "ws-a/b",
        "ws-a\\b",
        "ws-%2e%2e",
        "ws-a\0b",
        "ws-a.b",
        "ws-Alpha",
        "ws-ábc",
        " ws-abc",
        "ws-abc ",
        "-ws-abc",
        "_ws-abc",
        "ws:abc",
        "con",
        "nul",
        "aux",
        "prn",
        "com1",
        "lpt9",
        too_long.as_str(),
    ];
    for bad in invalid_ids {
        assert!(
            WorkspacePaths::for_workspace(dir.path(), bad).is_err(),
            "for_workspace aceitou id inválido: {bad:?}"
        );
        assert!(
            registry.register(bad, "Nome Válido", T0).is_err(),
            "register aceitou id inválido: {bad:?}"
        );
        assert!(
            registry.get(bad).is_err(),
            "get aceitou id inválido: {bad:?}"
        );
    }

    // Nomes de exibição inválidos.
    assert!(registry.register("ws-ok-1", "   ", T0).is_err());
    assert!(registry.register("ws-ok-2", "Linha\nQuebrada", T0).is_err());
    assert!(registry.register("ws-ok-3", &"x".repeat(121), T0).is_err());

    // Compatibilidade preservada com a função legada do Senda.
    assert!(validate_workspace_id("ws-ABCDEF12-aaaa-bbbb-cccc-123456789012").is_ok());
    assert!(validate_workspace_id("ws-outro").is_err());
}

#[test]
fn confinamento_e_bloqueio_de_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    let outside = TempDir::new().expect("outside");

    let default_paths =
        WorkspacePaths::for_workspace(dir.path(), DEFAULT_WORKSPACE_ID).expect("default");
    assert!(default_paths.is_default());
    assert_eq!(default_paths.workspace_directory(), dir.path());

    let extra_paths = WorkspacePaths::for_workspace(dir.path(), "ws-filial_sul-01").expect("extra");
    assert!(!extra_paths.is_default());
    assert_eq!(
        extra_paths.workspace_directory(),
        dir.path()
            .join(WORKSPACES_DIR_NAME)
            .join("ws-filial_sul-01")
    );
    assert!(extra_paths
        .workspace_directory()
        .starts_with(dir.path().join(WORKSPACES_DIR_NAME)));

    #[cfg(unix)]
    {
        let ws_root = dir.path().join(WORKSPACES_DIR_NAME);
        fs::create_dir_all(&ws_root).expect("mkdir workspaces");
        std::os::unix::fs::symlink(outside.path(), ws_root.join("ws-symlink")).expect("symlink ws");
        assert!(WorkspacePaths::for_workspace(dir.path(), "ws-symlink").is_err());

        let registry = WorkspaceRegistry::new(dir.path());
        assert!(registry.register("ws-symlink", "Escape", T0).is_err());

        // Symlink no próprio workspaces-registry.json.
        let fake_reg = outside.path().join("fake-registry.json");
        fs::write(&fake_reg, b"{}").expect("fake");
        std::os::unix::fs::symlink(&fake_reg, registry.registry_path()).expect("symlink reg");
        assert!(registry.list(true).is_err());
    }
}

#[test]
fn registro_corrompido_ou_acima_do_limite_falha_fechado() {
    let dir = TempDir::new().expect("tempdir");
    let registry = WorkspaceRegistry::new(dir.path());

    // Acima de MAX_REGISTRY_FILE_BYTES antes do parse JSON.
    fs::write(
        registry.registry_path(),
        vec![b'x'; MAX_REGISTRY_FILE_BYTES + 1],
    )
    .expect("big");
    let err = registry.list(true).expect_err("deve rejeitar oversized");
    assert_eq!(err.status_code(), 413);

    // ws-default arquivado em disco -> corrompido.
    let bad = serde_json::json!({
        "version": 1,
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "workspaces": [{
            "workspaceId": "ws-default",
            "displayName": "Principal",
            "status": "archived",
            "isDefault": true,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "archivedAt": "2026-01-01T00:00:00.000Z"
        }]
    });
    fs::write(
        registry.registry_path(),
        serde_json::to_vec(&bad).expect("json"),
    )
    .expect("write bad");
    assert!(registry.list(true).is_err());

    // Duplicado em disco -> corrompido.
    let dup = serde_json::json!({
        "version": 1,
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "workspaces": [
            {
                "workspaceId": "ws-dup",
                "displayName": "Um",
                "status": "active",
                "isDefault": false,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z"
            },
            {
                "workspaceId": "ws-dup",
                "displayName": "Dois",
                "status": "active",
                "isDefault": false,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z"
            }
        ]
    });
    fs::write(
        registry.registry_path(),
        serde_json::to_vec(&dup).expect("json"),
    )
    .expect("write dup");
    assert!(registry.list(true).is_err());

    // S-4: status=active com archivedAt presente ou status=archived sem archivedAt -> corrompido.
    let active_with_archived_at = serde_json::json!({
        "version": 1,
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "workspaces": [{
            "workspaceId": "ws-inconsistente",
            "displayName": "Inconsistente",
            "status": "active",
            "isDefault": false,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "archivedAt": "2026-01-02T00:00:00.000Z"
        }]
    });
    fs::write(
        registry.registry_path(),
        serde_json::to_vec(&active_with_archived_at).expect("json"),
    )
    .expect("write");
    assert!(registry.list(true).is_err());

    let archived_without_ts = serde_json::json!({
        "version": 1,
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "workspaces": [{
            "workspaceId": "ws-inconsistente",
            "displayName": "Inconsistente",
            "status": "archived",
            "isDefault": false,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z"
        }]
    });
    fs::write(
        registry.registry_path(),
        serde_json::to_vec(&archived_without_ts).expect("json"),
    )
    .expect("write");
    assert!(registry.list(true).is_err());

    // ensure_initialized persiste reparo quando ws-default estiver ausente no arquivo.
    let missing_default = serde_json::json!({
        "version": 1,
        "updatedAt": "2026-01-01T00:00:00.000Z",
        "workspaces": [{
            "workspaceId": "ws-somente-extra",
            "displayName": "Extra",
            "status": "active",
            "isDefault": false,
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z"
        }]
    });
    fs::write(
        registry.registry_path(),
        serde_json::to_vec(&missing_default).expect("json"),
    )
    .expect("write");
    let repaired = registry.ensure_initialized(T0 + 100).expect("repaired");
    assert_eq!(repaired.len(), 2);
    let raw_after = fs::read_to_string(registry.registry_path()).expect("raw");
    assert!(raw_after.contains("\"ws-default\""));
}

#[test]
fn cadastro_concorrente_serializado() {
    let dir = TempDir::new().expect("tempdir");
    let registry = Arc::new(WorkspaceRegistry::new(dir.path()));
    let mut handles = Vec::new();
    for idx in 0..8 {
        let reg = Arc::clone(&registry);
        handles.push(std::thread::spawn(move || {
            reg.register(&format!("ws-thread-{idx}"), "Thread Sintética", T0 + idx)
                .expect("register thread");
        }));
    }
    for handle in handles {
        handle.join().expect("join");
    }
    // ws-default + 8 threads = 9.
    assert_eq!(registry.list(true).expect("list").len(), 9);
}

#[test]
fn cadastro_concorrente_com_instancias_distintas_e_data_dir_privado() {
    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("novo-data-dir");
    let mut handles = Vec::new();
    for idx in 0..8 {
        let path = data_dir.clone();
        handles.push(std::thread::spawn(move || {
            // Cada thread instancia um WorkspaceRegistry independente (B-3).
            let reg = WorkspaceRegistry::new(&path);
            reg.register(&format!("ws-handle-{idx}"), "Handle Distinto", T0 + idx)
                .expect("register handle");
        }));
    }
    for handle in handles {
        handle.join().expect("join");
    }
    let reg = WorkspaceRegistry::new(&data_dir);
    assert_eq!(reg.list(true).expect("list").len(), 9);

    // I-4: data_directory recém-criado por ensure_workspace_dir recebe 0700.
    let ws_paths = WorkspacePaths::for_workspace(&data_dir, "ws-handle-0").expect("paths");
    ws_paths.ensure_workspace_dir().expect("ensure");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&data_dir)
                .expect("stat data_dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}
