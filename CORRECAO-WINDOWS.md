# Correção dos defeitos do instalador no Windows

Branch: `ricarossetto/juncao-beta3`. HEAD conferido antes de qualquer mudança:
`df8cb5a13af9081234ea9effcbba1801f3561cfb` (`fix(instalador): --purge-data reconhece tudo o que o ATRIUM grava nos dados`).
Commit local desta correção: `660213e829d43d825477494aac27ae8f0249a788` (cabeça de `ricarossetto/juncao-beta3`), mensagem
`fix(installer): identidade estavel no Windows, trava morta e recusa no uninstall` (sem push, sem
tag, sem release; `main` e ATRIUM Pro não foram tocados).

Prova usada: `RESULTADO-PARTE-B.md` e `RESULTADO-VM.md` em
`/home/orca/entregas/atrium-rust/juncao-beta3/provas-windows-parte-b/`.

## O que mudou

### 1. Identidade estável de pasta no Windows (guard de caminho)

`crates/atrium-installer/src/guard.rs`: `identity()` no Windows deixou de usar
`(creation_time(), last_write_time())`. Agora usa `std::fs::canonicalize` em minúsculas
(caminho final resolvido pelo sistema, que segue junctions e não muda ao alterar
`LastWriteTime`). `same_dir()` passou a usar a identidade em disco nas duas plataformas,
sem recorrer a datas.

Isso elimina as recusas falsas de `caminho inseguro rejeitado` — inclusive
`não pode ser a raiz do disco`, `não pode ser nem conter a pasta do aplicativo` e
`não pode ficar dentro de uma pasta que as atualizações apagam` — quando `releases`,
`updates` e o cofre são criados no mesmo tique de relógio (~15 ms), e torna desnecessário
o contorno de mexer em `LastWriteTime` do roteiro de teste.

Teste de regressão: `identidade_de_pastas_nao_depende_de_data_nem_de_horario_de_criacao`
em `guard.rs` (pastas irmãs criadas em sequência têm identidades distintas; alterar o mtime
não muda a identidade; layout padrão `app`, `app/releases`, `app/updates` e `dados` passa
em `check_pair` e `check_outside`).

### 2. Trava de PID morto no início e no rollback

`crates/atrium-security/src/instance_lock.rs` ganhou `cleanup_dead_instance_lock()` e
`instance_lock_is_live()`, exportadas em `lib.rs`. A limpeza é serializada pelo
`.takeover`, como a aquisição, e é falha fechada: só remove a trava compatível quando o
PID está morto, ou quando é do formato desta versão sem trava do SO; conteúdo sem PID
verificável, link ou takeover ocupado não são alterados. Trava de processo vivo continua
recusando a segunda abertura com `[ATRIUM_INSTANCE_LOCKED]`.

`crates/atrium-installer/src/install.rs` chama a limpeza no início de `install()` e
`crates/atrium-installer/src/updater.rs` chama em `rollback_to_previous()`, antes de
qualquer escrita. O `atrium-installer` passou a depender de `atrium-security` (sem ciclo).
O servidor desta branch já recupera trava órfã no Windows por `tasklist`; a beta.2
oficial já publicada não pode ser recompilada aqui, então o rollback e a reinstalação
feitos por este instalador deixam o cofre pronto para ela abrir.

Testes de regressão: `limpeza_de_trava_de_pid_morto_preserva_a_de_pid_vivo` e
`limpeza_de_trava_fail_closed_em_conteudo_invalido_ou_takeover_ocupado` em
`instance_lock.rs`; `install_e_rollback_limpam_trava_de_pid_morto_e_preservam_a_de_pid_vivo`
em `crates/atrium-installer/tests/installer_safety.rs` (formato legado da beta.2 e formato
desta versão, com verificação de que a beta.2 consegue adquirir o lock depois do rollback
e que um PID vivo não é liberado).

### 3. `uninstall` sem `--purge-data` com o servidor aberto

`crates/atrium-installer/src/install.rs::uninstall` moveu a checagem de
`vault_files::in_use(&state.data_dir)` para fora de `if purge_data`, antes do
`OperationLock`, da renomeação de `releases` e de qualquer remoção. A mensagem passa a ser
a mesma do `--purge-data`: `o ATRIUM está aberto com estes dados; feche-o e tente de novo.
Nada foi removido`.

`crates/atrium-installer/src/vault_files.rs::in_use` passou a usar
`atrium_security::instance_lock_is_live`, que reconhece tanto a trava do SO no diretório
de dados (versão nova) quanto a trava compatível de PID vivo no `%TEMP%` (beta.1, beta.2 e
Senda), sem ser enganada por sobra de PID morto. `docs/INSTALL.md` e `CHANGELOG.md` foram
atualizados.

Testes de regressão: `uninstall_sem_purge_recusa_com_servidor_aberto_antes_de_apagar`
(árvore de `install_dir` idêntica antes/depois, sem `releases.removing-*`, e desinstalação
bem-sucedida depois de soltar a trava) e
`uninstall_sem_purge_ve_trava_compativel_viva_e_ignora_pid_morto`, em `installer_safety.rs`.

### 4. Ctrl+C (investigado; sem mudança de código)

O código do servidor tem tratamento de Ctrl+C: `crates/atrium-server/src/app.rs::shutdown_signal`
usa `tokio::signal::ctrl_c()` (Tokio 1.54.2, que registra `SetConsoleCtrlHandler` no Windows)
e `serve_with_limits(...).with_graceful_shutdown`; `atrium-server` não declara
`windows_subsystem = "windows"`, e `atrium-start.cmd` chama `atrium.exe` no mesmo console.
A Etapa 4 do relatório registra Ctrl+C encerrando em cerca de 3 s.

Os dois relatórios não descrevem como o Ctrl+C foi entregue nos momentos em que falhou:
não dizem se `atrium.exe` estava anexado a um console interativo, qual processo recebeu
`CTRL_C_EVENT`, qual era o estilo de janela do atalho, se o `cmd.exe` mostrou
`Terminate batch job (Y/N)?`, nem o process tree / código de saída depois do Ctrl+C. O
relatório da VM afirma explicitamente que o servidor era iniciado por `cmd` oculto, sem
console para Ctrl+C. Portanto o material não basta para reproduzir nem para atribuir
causa no Linux; nenhuma alteração especulativa foi feita.

### 5. `atrium.env` e `.atrium-dados` no purge (auditado; sem mudança de código)

`crates/atrium-installer/src/vault_files.rs` classifica `atrium.env` como `Format::Env` e
`.atrium-dados` como `Format::Marker` na raiz do cofre e os apaga por último em
`visit_area`, quando o conteúdo comprova que são do ATRIUM. Os testes
`purge_apaga_so_o_que_o_atrium_criou` e `purge_preserva_arquivo_do_usuario_com_nome_do_atrium`
em `installer_safety.rs` exigem que os dois arquivos não sobrem, preservando só os da
pessoa. O commit `df8cb5a` ampliou justamente o reconhecimento do que o ATRIUM grava.

O roteiro `vm-teste.ps1` não está neste workspace (os relatórios o citam em
`C:\Users\Public\AtriumTeste` no Windows), então não foi possível comparar passo a passo
a rodada da conta `atriumteste` com a do Sandbox. Não há evidência de que o produto esteja
deixando esses dois arquivos; nenhuma mudança foi feita neste item.

## Testes rodados (Linux; um cargo por vez, `CARGO_BUILD_JOBS=2`)

- `cargo test -p atrium-security -p atrium-installer --no-fail-fast`: todos passaram,
  incluindo os novos testes de regressão.
- `cargo test -p atrium-installer --test installer_safety`: 55 passaram, 0 falharam.
- `cargo test --workspace --no-fail-fast`: bateria completa do workspace passou.
- `cargo fmt --all -- --check`: passou depois de formatar os arquivos alterados.
- Nota: em uma das repetições, o proptest pré-existente
  `atrium-security::judicial_credentials_property::roundtrip_pfx_e_senha_quaisquer` falhou com
  uma semente aleatória e passou ao ser repetido; não tem relação com estas mudanças.

Não foi rodado nenhum teste no Windows daqui, não foi gerado novo pacote `.zip` e não
foram copiados dados reais.

## O que ainda precisa ser conferido no Windows

1. Gerar de novo o pacote de teste (`atrium-TESTE-windows-x64.zip` / instalador de teste)
   a partir deste commit e repetir as etapas 4 a 10 do roteiro **sem** o contorno de
   alterar `LastWriteTime` de `releases`, `updates`, cofre e pasta do app. Conferir em
   especial a atualização beta.2 → teste1, a reinstalação com `--data-dir` no cofre antigo
   e a atualização em pasta personalizada (`--install-dir` + `--data-dir`).
2. Trava de PID morto: conferir o encerramento forçado do servidor teste1 seguido de
   `rollback` e abertura da beta.2, e o encerramento forçado seguido de reinstalação da
   beta.2. A beta.2 oficial já publicada continua sem recuperar trava órfã no próprio
   boot: se ela for reaberta diretamente após encerramento forçado, **sem** passar por
   `install` ou `rollback`, ainda vai falhar com `[ATRIUM_INSTANCE_LOCKED]`; isso só se
   resolve publicando uma beta.2 recompilada com o código de lock desta branch. Confirmar
   também que a segunda abertura com processo vivo continua recusada.
3. `uninstall` sem `--purge-data` com o servidor aberto (tanto teste1 quanto beta.2
   oficial), nas duas instalações do mesmo cofre: conferir recusa antes de qualquer
   remoção, sem `releases.removing-*` pela metade, e sucesso depois de fechar o ATRIUM;
   conferir também que sobra de PID morto não bloqueia a desinstalação.
4. Ctrl+C: repetir com console visível e ctrl+c real (não `taskkill`, não janela oculta),
   tanto após reabrir quanto pelo atalho do Menu Iniciar/Inicialização. Registrar antes e
   depois: `tasklist /FI "IMAGENAME eq atrium.exe"`, porta 4180, árvore de processos,
   estilo de janela do atalho (`WindowStyle`) e se o `cmd.exe` exibiu
   `Terminate batch job (Y/N)?`. Sem esses dados não há causa comprovada nem correção.
5. Purge com arquivos da pessoa: na conta `atriumteste`, listar com `Get-ChildItem -Force
   -Recurse` o conteúdo de `atrium.env` e `.atrium-dados` que sobraram, conferir se não
   foram recriados depois do purge e comparar a sequência exata do roteiro com a do
   Sandbox (onde os dois não sobraram). Só alterar o produto se o roteiro mandar apagar
   arquivo do ATRIUM e o instalador daqui o deixar.
6. Logoff/logon real para início automático, fechar a janela no X e desinstalação por
   Configurações > Aplicativos instalados (não executáveis no Sandbox nem na conta de
   teste); compilação MSVC e testes automáticos da seção 11.
