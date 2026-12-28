# Correção dos achados da revisão R1 do instalador no Windows

Branch: `ricarossetto/juncao-beta3`. Base: `660213e829d43d825477494aac27ae8f0249a788`
(`fix(installer): identidade estavel no Windows, trava morta e recusa no uninstall`).
Commit local desta correção: filho imediato de `660213e` no topo da branch, sem push, PR,
merge, tag, release, deploy ou publicação; `atrium-pro` e TryPost não foram tocados.
Relatório revisado: `/home/orca/entregas/atrium-rust/juncao-beta3/REVISAO-WINDOWS-R1.md`
(veredito REPROVADO). Dados usados nos testes: sintéticos em diretórios temporários.

## R1-1 — erro de `cleanup_dead_instance_lock` propagado em install e rollback

- `crates/atrium-installer/src/error.rs` ganhou a variante
  `InstallerError::InstanceLock { data_dir, reason }`, cuja mensagem inclui
  `Nada foi alterado`.
- `crates/atrium-installer/src/vault_files.rs` ganhou `cleanup_dead_lock`, que chama
  `atrium_security::cleanup_dead_instance_lock` e converte qualquer erro (`InstanceLockUnverifiable`,
  `InstanceLockUnavailable`, `SecurityIo`) em `InstallerError::InstanceLock` com o diretório
  de dados e o motivo.
- `install.rs::install` e `updater.rs::rollback_to_previous` deixaram de descartar o
  `Result` (`let _ = ...`) e agora usam `?` antes de criar pastas, adquirir `OperationLock`,
  alterar `install-state.json` ou trocar `active_version`. Um erro de limpeza aborta a
  operação sem gravar nova versão e sem tocar no lock suspeito.
- Teste de integração novo em `crates/atrium-installer/tests/installer_safety.rs`:
  `install_e_rollback_falham_fechado_em_trava_invalida_ou_takeover_ocupado` cobre conteúdo
  `"abc"`, vazio, `"0"`, symlink (Unix) / junction (Windows) e `.takeover` ocupado,
  verificando `active_version` inalterada (`BETA3`), árvore de `install_dir` idêntica antes
  e depois de `install` e `rollback_to_previous`, e que a trava suspeita permanece.

## R1-2 — `instance_lock_is_live` e checagem de trava fail-closed

- `crates/atrium-security/src/instance_lock.rs`:
  - `file_lock_is_held` (usado por `is_locked` e `is_data_dir_lock_held`) agora só considera
    livre quando `File::try_lock()` devolve `Ok(())`; `WouldBlock`, `TryLockError::Error(_)`
    e erro de abertura (exceto `NotFound`) contam como travado.
  - `instance_lock_is_live` usa `symlink_metadata` (`regular_file_state`): ausência real é
    livre; erro de metadado, symlink (inclusive junction) ou diretório no lugar do lock
    contam como aberto. O arquivo compatível é lido com `read_lock_content_with_retry`
    (3 tentativas de 10 ms para a janela em que a versão antiga cria o arquivo e só depois
    grava o PID); conteúdo vazio persistente ou sem PID positivo também conta como aberto.
    Só devolve `false` para ausência comprovada ou prova de PID morto/formato desta versão
    sem trava do SO.
- Teste unitário novo em `instance_lock.rs`:
  `instance_lock_is_live_falha_fechado_em_conteudo_invalido_vazio_e_suspeito` cobre
  `""`, `"abc"`, `"0"`, `"-12"`, diretório no lugar do lock, symlink, erro de leitura
  (permissão negada), erro ao abrir a trava do SO e erro de metadado em pasta sem acesso,
  além de manter livre a sobra de PID morto.
- Testes de integração novos em `installer_safety.rs`:
  - `uninstall_recusa_trava_invalida_ou_vazia_e_preserva_cofre_e_atrium_env`: com `""`,
    `"abc"` e `"0"`, `uninstall` com e sem `--purge-data` recusa com a mensagem de ATRIUM
    aberto, mantém a árvore de `install_dir` e o cofre (`vault`) idênticos, preserva
    `atrium.env` e não remove a trava.
  - `uninstall_sem_purge_ve_trava_compativel_viva_e_ignora_pid_morto` agora também confere
    que a trava de PID vivo não é alterada.

## R1-3 — teste do guard portátil no Windows e cobertura `cfg(windows)`

- `crates/atrium-installer/src/guard.rs`: o teste
  `identidade_de_pastas_nao_depende_de_data_nem_de_horario_de_criacao` deixou de usar
  `File::open` no diretório (que falha no Windows); agora cria e remove um filho para
  alterar o mtime de forma portátil e confere que a identidade não muda.
- Novo teste `#[cfg(windows)] identidade_no_windows_resolve_caixa_prefixo_junction_e_nome_curto`
  cobre caixa diferente, prefixo `\\?\`, junction criada por `mklink /J` (com
  `same_dir`, `contains` e recusa de cofre dentro de `releases`) e nome curto 8.3 quando o
  volume o fornece. Compila só no Windows, sem afetar o Linux; a execução real em Windows
  continua pendente (não há target/MSVC nem VM Windows neste host).

## R1-4 — limpeza de trava morta também no uninstall

- Decisão: sim, `uninstall` também limpa a trava compatível de PID morto, para a beta.2
  oficial abrir o cofre direto depois de desinstalar sem `--purge-data`.
- `install.rs::uninstall` chama `vault_files::cleanup_dead_lock(&state.data_dir)?` depois de
  `guard::check_uninstall`, da recusa por `vault_files::in_use` e das demais pré-condições
  de `--purge-data`, e antes de `OperationLock`, `recovery::recover` e qualquer remoção.
  PID vivo continua recusado antes por `in_use` e é revalidado sob `.takeover` pela limpeza;
  erro (inclusive takeover ocupado) aborta sem alterar a instalação nem o cofre.
- Teste novo `uninstall_limpa_trava_de_pid_morto_e_deixa_beta2_abrir_direto` cobre formato
  legado (`4294967295`) e formato desta versão sem trava do SO, verificando que a trava
  some, o cofre e `atrium.env` são preservados e `InstanceLock::acquire` abre o cofre em
  seguida. O teste existente de PID vivo continua garantindo que ele não é removido.

## R1-5 — documentação pública e relatórios

- `crates/atrium-security/docs/API.md` (seção 13) documenta
  `cleanup_dead_instance_lock(data_directory) -> Result<bool>`,
  `instance_lock_is_live(data_directory) -> bool`, a semântica fail-closed (incluindo retry
  de conteúdo vazio e erros de trava/leitura/metadado) e o uso pelo instalador.
- `CORRECAO-WINDOWS.md` na raiz foi alinhado à cópia versionada em
  `/home/orca/entregas/atrium-rust/juncao-beta3/` (linha do commit com o hash completo).
- `CHANGELOG.md` registra a limpeza no uninstall e a falha fechada de install/rollback/uninstall.

## Testes rodados (Linux; um cargo/rustc por vez, `CARGO_BUILD_JOBS=2`)

- `cargo fmt --all -- --check`: passou.
- `cargo test -p atrium-security -p atrium-installer --no-fail-fast`: todos passaram, 0 falhas:
  - `atrium-installer`: 18 unit + 7 `bundle_sha256` + 1 `e2e_upgrade_beta` + 12 `installer_e2e`
    + 7 `installer_identity` + 16 `installer_ownership` + **58 `installer_safety`** +
    4 `release_verify_embedded` + 4 `ssrf_hardening` + 6 `windows_scripts`.
  - `atrium-security`: 87 unit (inclui o novo teste fail-closed de `instance_lock`) +
    integrações (`account_security` 9, `audit_regressions` 12, `crosscheck_r12_r15` 1,
    `crypto_property` 6, `flow_integration` 1, `instance_lock_processes` 7,
    `judicial_credentials` 7, `judicial_credentials_property` 4, `otpauth_migration` 11)
    + 1 doc-test.
- Entre os novos, passaram `install_e_rollback_falham_fechado_em_trava_invalida_ou_takeover_ocupado`,
  `uninstall_recusa_trava_invalida_ou_vazia_e_preserva_cofre_e_atrium_env`,
  `uninstall_limpa_trava_de_pid_morto_e_deixa_beta2_abrir_direto`,
  `instance_lock_is_live_falha_fechado_em_conteudo_invalido_vazio_e_suspeito` e
  `identidade_de_pastas_nao_depende_de_data_nem_de_horario_de_criacao` (Linux).

## Pendências no Windows real

1. Compilar e rodar no MSVC o novo teste `cfg(windows)` do guard (caixa, `\\?\`, junction e
   8.3) e a bateria `atrium-installer`/`atrium-security`; aqui o ramo Windows não foi compilado
   nem executado.
2. Repetir na VM Windows: install/rollback/uninstall com trava inválida/vazia/link/junction e
   `.takeover` ocupado, conferindo que nada muda; e desinstalar sem `--purge-data` com trava de
   PID morto e abrir a beta.2 oficial direto em seguida.
3. Os itens 4 (Ctrl+C com console real), 5 (reprodução de `atrium.env`/`.atrium-dados` na conta
   `atriumteste`) e 6 do relatório anterior continuam pendentes de verificação em Windows real.
