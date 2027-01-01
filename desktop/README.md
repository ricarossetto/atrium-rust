# desktop — casca Tauri 2 do atrium-rust

Casca desktop do ATRIUM (reescrita em Rust), adaptada de
`Atrium-Senda/desktop/src-tauri`. Usa **Tauri 2** com
single-instance, prepara um diretório de dados **isolado do Senda**
(`atrium-rust`), faz bootstrap seguro e atômico das chaves locais
(`runtime.env`, `0700`/`0600`), sobe o servidor local **Rust**
(`atrium-server`) com `ATRIUM_BOOT_TOKEN` efêmero e `ATRIUM_STATIC_DIR`
resolvido para a UI WASM, valida `/api/health` em tempo constante e abre a
janela na origem `http://127.0.0.1:<porta>/`. Fica **fora do workspace Cargo
raiz** (`exclude = ["desktop"]` em `Cargo.toml`) e tem workspace Cargo próprio
em `desktop/src-tauri/Cargo.toml`; por isso não entra no CI básico do workspace.

## Estado atual

- `atrium-server` e `atrium-ui` já estão implementados (o servidor
  integra `atrium-storage`, `atrium-security` e `atrium-core`, exige
  `ATRIUM_ENCRYPTION_KEY` de 32 bytes e falha fechado sem ela; expõe
  `bootToken` somente em `GET /api/health`, omitindo-o em `GET /api/version`;
  emite `[ATRIUM_PORT_IN_USE]` com código `98` e `[ATRIUM_INSTANCE_LOCKED]
  pid=<pid>`; serve o bundle WASM com allowlist e CSP).
- A casca `desktop/` já implementa o bootstrap automático de chaves locais,
  o isolamento de diretórios em relação ao Atrium-Senda, a validação em tempo
  constante de `bootToken`, a redação defensiva de segredos em logs e a
  resolução automática de `ATRIUM_STATIC_DIR`.
- **Bandeja e autostart:** a janela nasce oculta (`visible: false`), é exibida
  no início normal e permanece oculta quando iniciada com `--autostart`. O
  ícone na bandeja tem menu **Abrir ATRIUM** / **Verificar atualizações** /
  **Instalar atualização vX** (quando pendente) / **Sair de verdade** (o último
  encerra o `atrium-server`, remove `server.pid` e registra
  `ATRIUM encerrado; servidor local finalizado.`); fechar a janela esconde
  para a bandeja quando a preferência `MinimizeToTray` está ligada (com
  `MinimizeToTray=0` encerra o app/servidor pelo mesmo caminho gracioso). O instalador NSIS customizado
  (`src-tauri/nsis/installer.nsi`) pergunta **Iniciar com o Windows** e
  **Manter na bandeja ao fechar** e grava
  `HKCU\Software\br.adv.atrium.rust\Desktop` (`Autostart`/`MinimizeToTray`) e
  o valor `ATRIUM Rust` em `Run` com `"…\atrium-rust-desktop.exe"
  --autostart`. A instalação usa identidade própria (`ATRIUM Rust`,
  `%LOCALAPPDATA%\ATRIUM Rust`, atalhos `ATRIUM Rust.lnk`), sem tocar
  `%LOCALAPPDATA%\ATRIUM`, `Run\ATRIUM` nem `Software\ATRIUM\ATRIUM` do
  ATRIUM legado/ATRIUM Pro. No macOS/Linux o tray/fechar-para-bandeja está no
  shell, mas sem instalador/autostart gerado nesta entrega.
- **Atualização automática verificável (Windows x64):** o shell depende de
  `atrium-installer` (path `../../crates/atrium-installer`) e reaproveita o
  mesmo manifesto assinado Ed25519, a mesma chave pública embutida
  (`8db4df2b017c9837`) e o mesmo feed do CLI. O instalador desktop entra no
  campo aditivo opcional `desktop_windows_x64` do `manifest.signed.json` e no
  `SHA256SUMS.txt`; clientes CLI antigos ignoram o campo. No app, a checagem no
  início é configurável (registro `CheckUpdatesOnStartup` ou
  `ATRIUM_DESKTOP_UPDATE_CHECK=0`) e o menu da bandeja tem **Verificar
  atualizações**. Quando há versão nova, o app avisa/atualiza o menu e só
  baixa/instala depois do aceite do usuário (`MessageBox` nativo, sem abrir
  navegador/terminal): baixa por HTTPS com anti-SSRF/timeout, confere tamanho e
  SHA-256 determinístico contra o manifesto assinado, grava em
  `%APPDATA%\atrium-rust\updates\atrium-desktop-windows-x64-setup.exe`,
  encerra o servidor local (serializando instalação e boot: bloqueia nova
  abertura, cancela a geração e aguarda o worker), executa o NSIS silencioso
  (`/S /UPDATE /R /ARGS`) e sai para o instalador reiniciar o app. O feed é
  móvel: estável em `releases/latest`; beta resolve, entre as releases
  publicadas (não rascunho) retornadas pela API de releases do GitHub em
  páginas pequenas e limitadas, a de maior versão SemVer elegível `v<versão>`
  (não necessariamente a mais recente por data), e depois exige o manifesto
  Ed25519 oficial. O cofre em `%APPDATA%\atrium-rust\data` e as preferências
  são preservados. Falhas antes do spawn do NSIS (ou do encerramento do
  servidor/boot) mantêm o app/servidor na versão atual e religam o servidor;
  se o NSIS já iniciou e falhar, ele extrai os arquivos primeiro para
  `.atrium-rust-stage-*` (mesmo volume) e só promove destinos por `Rename`
  verificado. Até a primeira promoção nenhum arquivo ativo é reescrito: falha
  na extração/criação do staging apenas limpa temporários/backup e reabre a
  versão anterior reconhecida; o rollback é armado imediatamente antes do
  primeiro `Delete` da promoção. A limpeza do staging sai do diretório
  corrente, confere se sumiu e registra falha. Em falha de promoção tenta
  restaurar o backup e só relança o app anterior se a restauração for
  confirmada. Se a restauração falhar, o que restou do backup é preservado em
  `%TEMP%\atrium-rust-backup-*`, o log registra `rollback_reason`
  (`backup_absent`, `source_untrusted`, `copy_failed`, `inventory_mismatch` ou
  `remove_failed`) e `rollback_file`, a gravação de `rollback-failed.txt` é
  conferida (pode falhar em diretório ausente ou disco cheio sem apagar o
  backup), o app não é relançado e a orientação distingue diretório ausente,
  conteúdo não confiável e falha de cópia com fonte validada (a pasta pode
  conter versões misturadas); só há orientação
  de restauração manual de cópia conferida por marcador/hash. Falha na preparação do backup reabre a
  versão atual quando havia instalação reconhecida, inclusive em atualização
  silenciosa; `.onInstFailed` aciona o fluxo de falha nativo. Em `/S` o
  motivo/caminhos tentam ser registrados em
  `%TEMP%\atrium-rust-install-failure.log`, truncado a cada falha e com
  `modification` capturado antes do rollback; códigos de saída distinguem falha
  comum (`2`), falha de restauração (`3`, preservando o que restou do backup
  quando existir) e sobra de
  limpeza (`4`, prioridade de `3`); a remoção de staging, runtime tmp e backup
  é conferida pela mesma rotina nas três rotas (preparação de backup,
  commit/rollback e runtime tmp), mantendo o caminho nos campos estruturados
  do log em falha; a janela interativa mostra só o resultado curto, o risco de
  versões misturadas quando houver e a indicação do log, sem concatenar
  caminhos. Sucesso com sobras não faz rollback: grava
  `%TEMP%\atrium-rust-commit-leftover.log` e o log de falha com `code=4` e
  retorna `4` no processo (sem janela/mensagem e sem consumo pelo updater, que
  já saiu; a remoção manual depende dos logs), preservando a instalação ativa.
  Falha ao remover staging após a promoção, antes do commit, aciona rollback da
  versão anterior (relança só se confirmado; código 4/3 com caminho no log); o
  backup registra presença `P|hash-sha256`/ausência `A` verificada de cada
  destino, conserva a presença original em memória e rejeita marcador trocado,
  cópia truncada/hash divergente ou inventário inconsistente antes de alterar o
  ativo (preserva ativo+backup, código 3, sem relançar). Atalhos só são
  criados/atualizados se o alvo for o próprio exe (ou `ATRIUM Rust.exe` legado
  reconhecido, com `MainBinaryName` sanitizado), preservando argumentos, e
  `/UPDATE`/`/NS` não alteram `.lnk` algum; o relançamento valida o token de
  elevação antes do plugin, usa `RunAsUser` e só cai para `Exec` direto após
  consulta completa com processo não elevado se o plugin falhar
  (`%TEMP%\atrium-rust-launch-failure.log`; consulta inconclusiva, setup
  elevado ou shell indisponível não usam fallback elevado). A
  remoção de `MainBinaryName` legado só ocorre na mesma pasta reconhecida e
  para `ATRIUM Rust.exe`. `server.pid` de servidor anterior não confirmado
  permanece preservado e bloqueia nova abertura/atualização até reconfirmação
  real, inclusive após sair/reabrir e quando o boot falha antes de examinar o
  registro; falha ao gravar o `server.pid` de um novo filho encerra o processo
  pelo handle e mantém a pendência se o término não for confirmado. Erro de escrita
  durante a extração fica no staging e não trunca os ativos, mas o cenário real
  de disco cheio no Windows ainda precisa ser ensaiado; interrupção abrupta do
  instalador/power loss não é transacional. URLs em erros/logs são sanitizadas
  (sem query/fragmento/userinfo). Nenhuma chave ou segredo novo foi criado; o
  `tauri-plugin-updater` do Senda continua fora.
- **Instalador de janela Windows x64:** o job `desktop-windows-x64` de
  `.github/workflows/release-installers.yml` compila `atrium-server`, sincroniza
  a UI WASM, gera o instalador NSIS one-click (`currentUser`) e o publica como
  `atrium-desktop-windows-x64-setup.exe` junto aos artefatos da release. O
  instalador CLI (`atrium-installer`) continua sendo publicado nos seis alvos
  como opção avançada/headless. Os instaladores de janela para Windows ARM64,
  macOS e Linux ainda não são gerados. A compilação local do Tauri exige as
  bibliotecas nativas de cada sistema (ver
  [Pré-requisitos de build](#pré-requisitos-de-build)); os módulos sem Tauri
  (`runtime_env.rs`, `startup.rs` e `process_guard.rs`) têm testes que rodam sem
  elas. Para instalar, veja [`docs/INSTALL.md`](../docs/INSTALL.md).

## Estrutura

```text
desktop/
├── README.md                 este arquivo
├── NOTICE.md                 proveniência de ícones/tela local adaptados do Senda
├── .gitignore                ignora binários/resources/ui-dist/runtime.env/gen
├── resources/bin/            destino do binário atrium-server empacotado
├── scripts/
│   ├── build-server.sh       compila e copia atrium-server para resources/bin
│   ├── build-ui.sh           gera/sincroniza crates/atrium-ui/dist para ui-dist
│   ├── build-desktop.sh      orquestra servidor + UI opcional + crate Tauri
│   └── validate-config.sh    valida JSON, valores, ícones e caminhos do config
├── www/                      tela local de abertura/erro (startup/fallback)
└── src-tauri/
    ├── Cargo.toml            projeto Cargo independente (workspace vazio próprio)
    ├── Cargo.lock            dependências travadas (Tauri 2.13.1/tauri-build 2.8.1)
    ├── build.rs              tauri_build::build()
    ├── tauri.conf.json       productName ATRIUM Rust, mainBinaryName atrium-rust-desktop, identifier br.adv.atrium.rust
    ├── capabilities/default.json
    ├── nsis/installer.nsi   template NSIS 2.13.1 com página de opções/autostart
    ├── icons/                ícones herdados do Atrium-Senda (mesmo projeto ATRIUM)
    └── src/
        ├── main.rs           ponto de entrada do binário
        ├── lib.rs            janela, single-instance, bandeja, ciclo do servidor, comandos
        ├── desktop_updater.rs updater Ed25519/SHA-256 via atrium-installer, aviso na bandeja e NSIS silencioso
        ├── desktop_settings.rs preferências do instalador, --autostart e checagem no início
        ├── runtime_env.rs    diretórios isolados, chaves 0600, bootToken, static dir e redação
        ├── startup.rs        decisões de abertura e validação constant-time de bootToken
        └── process_guard.rs  Job Object/BCryptGenRandom e MessageBox (Windows), sinais/órfãos e imagem
```

## Isolamento de diretórios

O `atrium-rust` usa pasta própria **`atrium-rust`** (diferente de
`ATRIUM`/`atrium` usada pelo Atrium-Senda, inclusive em sistemas de arquivos
insensíveis a caixa), evitando colisão de `WorkspaceLock`, `app-state.json` e
`security.json`:

| Sistema | Diretório raiz (`config_root`) | Dados padrão (`data_dir`) | Logs e PID |
|---|---|---|---|
| Windows | `%APPDATA%\atrium-rust` | `%APPDATA%\atrium-rust\data` | `logs\server.log`, `server.pid` |
| macOS | `~/Library/Application Support/atrium-rust` | `.../atrium-rust/data` | `logs/server.log`, `server.pid` |
| Linux/Unix | `$XDG_DATA_HOME/atrium-rust` (se absoluto) ou `~/.local/share/atrium-rust` | `.../atrium-rust/data` | `logs/server.log`, `server.pid` |

Override explícito: definir `ATRIUM_DATA_DIR` redireciona `data_dir` (caminhos
relativos são convertidos para absolutos antes de subir o servidor). O arquivo
de chaves locais `runtime.env` acompanha o `data_dir` isolado
(`<data_dir>/runtime.env`). No Unix os diretórios são criados/ajustados para
`0700` e os arquivos privados para `0600`.

## Bootstrap seguro de chaves (`runtime.env`) e segredos

Antes de subir o `atrium-server`, `runtime_env::bootstrap_runtime_env` resolve:

- **`ATRIUM_ENCRYPTION_KEY`**: exatamente **32 bytes** (gerada via CSPRNG do SO
  em base64url sem padding, 43 caracteres). Aceita override explícito do
  ambiente do processo pai (`ATRIUM_ENCRYPTION_KEY` ou alias compatível
  `AUTH_ENCRYPTION_KEY`) em base64url, base64 padrão ou hexadecimal (64
  caracteres).
- **`ATRIUM_SESSION_SECRET`**: ao menos **32 bytes** em base64url (gerado com
  **48 bytes** via CSPRNG, 64 caracteres, alinhado ao servidor). Aceita
  override explícito (`ATRIUM_SESSION_SECRET` ou alias `AUTH_SESSION_SECRET`).

Comportamento de segurança (fail-closed):

- Quando ausentes no ambiente e sem `runtime.env` existente, o shell cria
  `<data_dir>/runtime.env` de forma atômica e exclusiva (temporário `0600` no
  mesmo diretório → `write_all` → `sync_all` → `hard_link` exclusivo, com
  fallback `create_new` em sistemas de arquivos sem hard link → `fsync` do
  diretório pai; remove o temporário em qualquer erro). Se outro processo
  criar `runtime.env` em paralelo entre a checagem e a gravação, o shell não
  sobrescreve o arquivo e o relê com as mesmas validações fail-closed.
- Se já existirem `app-state.json`, `security.json`, `runtime.json`,
  `sessions.enc.json`, `workspaces/`, `backups/` ou `documents/` em `<data_dir>`
  sem `runtime.env` e sem `ATRIUM_ENCRYPTION_KEY` no ambiente, o shell
  **recusa** gerar uma nova chave para não perder acesso nem colocar o estado em
  quarentena.
- Releituras seguintes reutilizam `runtime.env` de forma idempotente,
  recusando links simbólicos, arquivos não regulares, tamanho acima de 64 KiB,
  linhas malformadas, chaves duplicadas, entradas desconhecidas, valores
  curtos/corrompidos ou `ATRIUM_BOOT_TOKEN` salvo em arquivo. Permissões
  frouxas em Unix são restringidas para `0600` diretamente no descritor aberto
  (`file.set_permissions`).
- Overrides explícitos válidos no ambiente do processo pai têm precedência e
  não são gravados em disco; overrides inválidos falham fechado sem ecoar o
  valor.
- As variáveis são injetadas **somente** no `Command` filho `atrium-server`
  (aliases legados como `HOST`, `PORT`, `JURISFLOW_DATA_DIR`,
  `KELLER_DATA_DIR`, `AUTH_ENCRYPTION_KEY`, `AUTH_SESSION_SECRET` e
  `ATRIUM_UI_DIR` são removidos do ambiente do filho).
- `SecretString`, `RuntimeEnv` e `SecretRedactor` redigem valores em `Debug` e
  nunca os retornam via IPC. O dreno de stdout/stderr (`server.log`, últimas
  linhas da tela de erro e `startup-error.log`) também substitui qualquer
  ocorrência acidental de chave, segredo de sessão ou `bootToken` por
  `[redigido]`.
- Fonte CSPRNG: `/dev/urandom` em Unix (sem código inseguro) e
  `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`) isolado em
  `process_guard.rs` no Windows — sem novas dependências no `Cargo.toml`.

## `ATRIUM_BOOT_TOKEN` vs `SETUP_BOOTSTRAP_TOKEN` (contratos distintos)

Não confunda os dois tokens:

| Token (env → campo JSON) | Dono / ciclo de vida | Endpoint | Finalidade |
|---|---|---|---|
| `ATRIUM_BOOT_TOKEN` → `bootToken` | Gerado pelo shell desktop via CSPRNG a cada abertura; **efêmero** (nunca gravado em disco) | Somente `GET /api/health` (omitido em `GET /api/version`) | Provar que o processo respondendo na porta `127.0.0.1:<porta>` é o filho `atrium-server` desta tentativa; validado em tempo constante (`startup::constant_time_eq`) junto com `"ok": true` |
| `SETUP_BOOTSTRAP_TOKEN` (alias `ATRIUM_SETUP_BOOTSTRAP_TOKEN`) → `bootstrapToken` | Definido opcionalmente pelo operador do servidor | `POST /api/auth/setup` | Autorizar o setup inicial quando configurado; se ausente, o setup inicial só é aceito em endereço loopback e qualquer `bootstrapToken` enviado é recusado |

## Resolução de `ATRIUM_STATIC_DIR` (UI WASM)

O `desktop/www` permanece como `frontendDist` (tela local de abertura/erro,
sem lógica de negócio). Após `/api/health` confirmar o servidor, a janela
navega para `http://127.0.0.1:<porta>/`, onde o `atrium-server` serve a UI
WASM com allowlist e CSP (`script-src 'self' 'wasm-unsafe-eval'`).

A casca localiza o diretório de estáticos (exigindo `index.html`) nesta ordem:

1. `ATRIUM_STATIC_DIR` explícito no ambiente (falha fechado se inexistente ou
   sem `index.html`);
2. `<resource_dir>/ui-dist` (quando empacotado junto ao instalador);
3. `desktop/ui-dist` (em builds dev via `CARGO_MANIFEST_DIR/../ui-dist`, ou
   irmão `ui-dist` do executável);
4. `../../crates/atrium-ui/dist` (somente em builds debug/dev).

Se nenhum diretório existir, o shell registra aviso em `server.log` e sobe o
servidor sem `ATRIUM_STATIC_DIR` (até que `desktop/scripts/build-ui.sh` seja
executado ou `ATRIUM_STATIC_DIR` seja informado).

## Pré-requisitos de build

- **Rust 1.92 ou mais novo** (`rust-version = "1.92"` em `desktop/src-tauri/Cargo.toml`):
  o `Cargo.lock` trava `tauri` 2.13.1 e `tauri-build` 2.8.1, que declaram
  `rust-version = "1.92"` (`tauri-plugin-single-instance` 2.5.5 pede 1.90).
  `rustfmt`/`clippy` recomendados.
- **Alvo WASM** (`wasm32-unknown-unknown`) + `trunk` ou `wasm-bindgen-cli`
  na versão travada no `Cargo.lock` raiz para gerar `crates/atrium-ui/dist`.
- **Tauri CLI 2** apenas para gerar instaladores (`cargo install tauri-cli --version "2.13.1"`,
  versão alinhada ao template NSIS vendorizado e ao `tauri` 2.13.1 do
  `Cargo.lock`).
- **Linux (Debian/Ubuntu)**:

  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    build-essential pkg-config \
    libwebkit2gtk-4.1-dev libgtk-3-dev \
    libayatana-appindicator3-dev librsvg2-dev
  ```

  Equivalentes em Fedora: `webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel`.
- **Windows 10/11**: MSVC Build Tools ("Desktop development with C++"),
  WebView2 e NSIS/WiX baixados pelo Tauri na primeira compilação.
- **macOS 11+**: Xcode Command Line Tools.

## Como buildar

Todos os comandos partem da raiz do repositório (`atrium-rust/`), salvo
indicação.

### 1. UI Rust/WASM (`crates/atrium-ui`)

A pasta `crates/atrium-ui/dist/` é ignorada pelo Git (`dist/` no `.gitignore`
raiz) e gerada localmente por `crates/atrium-ui/build-wasm.sh` (via `trunk` ou
`wasm-bindgen-cli` compatível com o `Cargo.lock` raiz). Para gerar e
sincronizar para `desktop/ui-dist/`:

```bash
rustup target add wasm32-unknown-unknown
desktop/scripts/build-ui.sh              # recompila via build-wasm.sh (se trunk/wasm-bindgen no PATH) e sincroniza
desktop/scripts/build-ui.sh --sync-only  # apenas sincroniza crates/atrium-ui/dist já gerado
```

Em desenvolvimento, o shell desktop detecta `desktop/ui-dist` (ou
`crates/atrium-ui/dist`) automaticamente e repassa `ATRIUM_STATIC_DIR` ao
`atrium-server`. O `tauri.conf.json` já mapeia `../resources/bin` → `bin` e
`../ui-dist` → `ui-dist` em `bundle.resources`, mantendo `desktop/www` em
`frontendDist`; basta rodar o build Tauri depois destes dois passos.

### 2. Servidor local (`crates/atrium-server`)

```bash
desktop/scripts/build-server.sh   # compila release --locked e copia para desktop/resources/bin/atrium-server[.exe]
```

Contrato real atendido pelo `atrium-server`:

- lê `ATRIUM_HOST` (`127.0.0.1`), `ATRIUM_PORT` (porta sorteada; `PORT` é
  apenas fallback legado), `ATRIUM_DATA_DIR`, `ATRIUM_STATIC_DIR`,
  `ATRIUM_ENCRYPTION_KEY`, `ATRIUM_SESSION_SECRET` e `ATRIUM_BOOT_TOKEN`;
- responde `200` em `GET /api/health` com `{"ok":true,...,"bootToken":"<ATRIUM_BOOT_TOKEN>"}`
  e omite `bootToken` em `GET /api/version`;
- sai com código `98` e imprime `[ATRIUM_PORT_IN_USE]` quando a porta está
  ocupada;
- imprime `[ATRIUM_INSTANCE_LOCKED] pid=<pid>` quando outro processo mantém a
  trava do diretório de dados;
- não grava chaves nem `bootToken` em stdout/stderr nem em `Debug`.

### 3. Aplicativo Tauri (`desktop/src-tauri`)

```bash
# opção A: scripts do desktop (sem instaladores)
desktop/scripts/build-desktop.sh --with-ui
desktop/scripts/validate-config.sh

# opção B: direto no projeto independente do desktop
cargo check --manifest-path desktop/src-tauri/Cargo.toml
cargo build --release --locked --manifest-path desktop/src-tauri/Cargo.toml

# desenvolvimento (override do binário do servidor apenas em builds debug)
ATRIUM_SERVER_BIN="$PWD/target/release/atrium-server" \
  cargo run --manifest-path desktop/src-tauri/Cargo.toml

# instaladores (Windows NSIS/MSI, Linux deb/AppImage, macOS dmg), em cada sistema
# A versão do config é sobrescrita pela versão SemVer da release.
cd desktop/src-tauri
cargo tauri build --config '{"version":"0.1.0-beta.5"}'
# No Windows, o instalador one-click é o NSIS:
cargo tauri build --bundles nsis --config '{"version":"0.1.0-beta.5"}'
```

### 4. Instalador de janela no release (Windows x64)

O workflow `.github/workflows/release-installers.yml` gera o NSIS em
`windows-latest` com `cargo tauri build --bundles nsis --config
'{"version":"<versão-da-release>"}'`, usando `atrium-server.exe` copiado para
`desktop/resources/bin/` e `desktop/ui-dist/` sincronizado de
`crates/atrium-ui/dist`. O instalador resultante é renomeado para
`atrium-desktop-windows-x64-setup.exe`, entra em `SHA256SUMS.txt` e é anexado
à release. O job desktop não bloqueia a montagem/publicação dos seis pacotes
CLI se falhar; `desktop/resources/bin/atrium-server.exe` e `desktop/ui-dist/`
nunca são versionados.

O NSIS instala por usuário em `%LOCALAPPDATA%\ATRIUM Rust` com o executável
`atrium-rust-desktop.exe` (`mainBinaryName`), cria atalhos `ATRIUM Rust.lnk`
no Menu Iniciar (e oferece o da Área de Trabalho na tela final), registra o
desinstalador e mantém os dados em `%APPDATA%\atrium-rust`. A identidade
`ATRIUM Rust`/`br.adv.atrium.rust` não colide com `%LOCALAPPDATA%\ATRIUM`,
`Run\ATRIUM` nem `Software\ATRIUM\ATRIUM` do ATRIUM legado/ATRIUM Pro. A
página **Opções do ATRIUM** do template `nsis/installer.nsi` grava
`Autostart`/`MinimizeToTray` em `HKCU\Software\br.adv.atrium.rust\Desktop` e
cria/remove o valor `ATRIUM Rust` em
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
(`"…\atrium-rust-desktop.exe" --autostart`), somente quando vazio ou apontando
para o comando próprio do ATRIUM (pasta atual ou pasta anterior capturada em
`.onInit` antes da reinstalação), corrigindo-o na troca de pasta A → B;
comandos externos no mesmo valor de `Run` são preservados. `.onInit` captura
as preferências antes do fluxo interativo de reinstalação para preservá-las no
upgrade. O template copia para `bin\` somente a lista explícita dos 10 runtimes
VC++ do bundle (`concrt140`, `msvcp140*`, `vccorlib140`, `vcruntime140*`),
nunca `*.dll` da raiz, e aborta com código não-zero se a cópia falhar; a
remoção no desinstalador também usa essa lista explícita (sem
`bin\*.dll`), preservando sentinelas/`bin\terceiro.dll` de pasta personalizada.
A pasta escolhida é checada antes de gravar contra **todos** os destinos
renderizados do bundle (recursos como `ui-dist\styles.css`,
`ui-dist\bootstrap.js`, `bin\README.md`, executáveis, runtimes, marcador) —
não só alguns nomes. O marcador `.atrium-rust-install` atual contém
`ATRIUM_RUST_INSTALL_V2|br.adv.atrium.rust|<pasta>` em UTF-16LE explícito
(caminhos Unicode preservados; qualquer V1, exato ou conversão ANSI esperada
do caminho, exige registro `InstallLocation` coincidente; o legado `ATRIUM
Rust` só exato, sem segunda linha/conteúdo adicional e removendo apenas CR/LF
finais, também com registro coincidente; vazio/adulterado é colisão). Sem
marcador, `InstallLocation` só reconhece instalação antiga com evidência de
`atrium-rust-desktop.exe`, `uninstall.exe`, `bin\atrium-server.exe` e
`ui-dist\index.html`; senão as checagens de colisão completas rodam. Em pasta
não reconhecida, qualquer destino existente aborta sem sobrescrever nem apagar
nada, enquanto arquivos alheios fora dos destinos (inclusive
`bin\.atrium-tmp*`) são preservados. O temporário de runtime é exclusivo por
execução (`bin\.atrium-rust-rt-<pid>-<tick>-<n>`). Antes de alterar arquivos o
instalador grava backup dos destinos existentes e extrai os `File` para
`.atrium-rust-stage-*` no mesmo volume; só então promove cada destino por
`Rename` verificado. Falha antes da promoção (criação/extração do staging) não
reescreve ativos: limpa temporários/backup e reabre a versão anterior
reconhecida; o rollback é armado antes do primeiro `Delete` da promoção. Em
falha de promoção, validação ou marcador ele restaura o backup (ou remove os
novos em instalação nova) e relança o exe anterior somente se a restauração foi
confirmada; `.onInstFailed` cobre aborto nativo. Falha na restauração preserva
o que restou do backup em `%TEMP%\atrium-rust-backup-*`, registra
`rollback_reason`/`rollback_file` e distingue diretório ausente, conteúdo não
confiável e falha de cópia com fonte validada; `rollback-failed.txt` é
conferido e pode faltar em diretório ausente/disco cheio (sem apagar o backup),
e o app não é relançado; só se orienta restauração de cópia conferida. A garantia para
erro de escrita durante a extração é o staging isolado; o cenário real de
disco cheio no Windows ainda será ensaiado no Sandbox. O desinstalador de uma pasta antiga
A executado depois de migrar para B compara `InstallLocation` com seu
`$INSTDIR` e remove apenas arquivos próprios de A, sem desregistrar B nem
tocar preferências/Run/associações/cofre (mesmo com remover dados em A); só a
instalação ativa remove integrações compartilhadas, e a caixa **Remover dados
do programa** apaga também `%APPDATA%\atrium-rust` (sem tocar
`%LOCALAPPDATA%\atrium-rust` do CLI). No autostart o shell inicia oculto e
mostra a janela como fallback se a bandeja não puder ser criada. Não há `tauri-plugin-updater`
nem Authenticode configurados (sem segredos inventados): o updater próprio usa
o manifesto Ed25519 e a chave embutida do `atrium-installer` CLI, com campo
aditivo opcional `desktop_windows_x64`; o `SHA256SUMS.txt` cobre o instalador e
o SmartScreen pode avisar até haver assinatura. A assinatura cobre o URL,
tamanho e SHA-256 do instalador desktop no manifesto; o executável NSIS em si
continua sem Authenticode. O `atrium-installer` CLI continua compatível com
manifestos sem o campo novo e com o schema v1.

Teste no Windows: instale com as duas opções marcadas; confira `Run\ATRIUM
Rust` e `HKCU\Software\br.adv.atrium.rust\Desktop`; feche a janela pelo X e
veja o ícone da bandeja/`server.log`; use **Abrir ATRIUM** e **Sair de
verdade** (processo `atrium-server.exe` termina); rode
`atrium-rust-desktop.exe --autostart` e confirme início sem janela; reinstale
desmarcando o autostart e confira a remoção do `Run`; atualize por cima e
confira que as preferências foram preservadas; desinstale (sem **Remover
dados do programa**) e confira atalhos/executável/`Run`/preferências removidos
e `%APPDATA%\atrium-rust` preservado, sem alterar `%LOCALAPPDATA%\ATRIUM` do
legado/Pro. Detalhes em
[`docs/INSTALL.md`](../docs/INSTALL.md#teste-rápido-no-windows-autostart-bandeja-atualização-e-desinstalação).

Localização do binário do servidor pelo shell, em ordem: variável
`ATRIUM_SERVER_BIN` (**somente builds debug**), `resource_dir/bin/atrium-server(.exe)`
(empacotado via `bundle.resources`), depois irmão do executável atual. O
caminho é convertido para absoluto e comparado com symlinks resolvidos (em Unix
por identidade `dev`+`ino`).

## Configuração Tauri e segurança

- `productName`: `ATRIUM Rust` e `mainBinaryName`: `atrium-rust-desktop`
  (identidade própria para instalação/atalhos/registro e executável real
  `atrium-rust-desktop.exe`); versão `0.1.0` no config (o release sobrescreve
  com a versão SemVer da tag via `--config`, e o shell usa essa versão em
  `app_version`).
- `identifier`: `br.adv.atrium.rust` (distinto do `br.adv.atriumsenda` do
  Senda) e `upgradeCode` WiX próprio (`9458D92A-0691-4D51-9B13-4FC2F64D3B02`).
  Somados à pasta `atrium-rust`, evitam colisão de instalador, lock e dados
  com o Senda.
- `capabilities/default.json`: janela `main` apenas com `core:default`. A UI
  principal em `http://127.0.0.1:<porta>/` não recebe IPC do shell por padrão.
- `bundle.resources`: `../resources/bin` → `bin` e `../ui-dist` → `ui-dist`
  (o binário do servidor e a UI são gerados antes do build; só o placeholder
  `resources/bin/README.md` é versionado).
- `bundle.windows.bundleVCRuntime`: `true`, para levar o runtime VC++ ao lado
  do `atrium-server.exe` empacotado.
- `bundle.windows.nsis.template`: `nsis/installer.nsi` (cópia adaptada do
  template do Tauri 2.13.1 com a página de opções/autostart); a janela `main`
  usa `visible: false` e o shell mostra quando não é `--autostart`.
- `bundle.windows.nsis.installerIcon`/`uninstallerIcon`: ambos apontam para
  `icons/icon.ico` (ICO com 16/24/32/48/64/256, PNG interno). O template exige
  os placeholders `{{installer_icon}}`/`{{uninstaller_icon}}` preenchidos
  (`MUI_ICON`/`MUI_UNICON`); o mesmo `icon.ico` de `bundle.icon` é usado pelo
  `tauri-build` no executável/janela e pelo `default_window_icon` da bandeja,
  e `DisplayIcon` aponta para `atrium-rust-desktop.exe`.
- CSP local: `default-src 'self' tauri://localhost; connect-src 'self' ipc: http://ipc.localhost; img-src 'self' data:; style-src 'self' 'unsafe-inline'`.
  A CSP da aplicação principal vem do `atrium-server`.
- Alvos de bundle: `"all"` (NSIS/MSI no Windows, deb/AppImage no Linux, dmg no macOS).
- Lint: `unsafe_code = "deny"` em `Cargo.toml`, com exceção explícita apenas
  para `mod process_guard` em `lib.rs` (Job Object/`kill`/`proc_pidpath`/
  `BCryptGenRandom` no Windows); blocos `unsafe` têm comentários `SAFETY:`.

## Comandos Tauri expostos

- `startup_status` — fase (`starting`/`ready`/`failed`), motivo, caminho do
  `server.log`, tentativa.
- `retry_startup` — reinicia a abertura somente após falha.
- `app_version` — versão do shell desktop.
- `server_health` — sonda `/api/health` com o token efêmero da sessão na porta
  local atual (`ok`, `port`, `logPath`, sem expor token nem chaves).

## Ciclo do processo, órfãos e logs

- **Zumbis**: em Unix, `process_alive` não trata zumbi como vivo (Linux via
  `/proc/<pid>/stat`, macOS via `/bin/ps`); Windows usa `GetExitCodeProcess`.
- **Imagem do processo**: Linux via `/proc/<pid>/exe`; macOS via `proc_pidpath`;
  Windows via `QueryFullProcessImageNameW`. `same_executable` compara `dev`+`ino`
  em Unix e normaliza symlinks/`\\?\`/caixa no Windows.
- **Encerramento**: Windows usa `%SystemRoot%\System32\taskkill.exe /PID <pid> /T /F`
  com fallback `TerminateProcess` e Job Object `KILL_ON_JOB_CLOSE` (falha ao
  associar o filho ao Job encerra o servidor iniciado e falha a abertura em vez
  de tolerar processo sem a garantia); Unix
  sinaliza o grupo de processos (`-pid`, SIGTERM → SIGKILL). `terminate_child`
  faz `try_wait` com timeout (2 s + fallback `child.kill()` + 2 s).
- **Posse da parada**: `stop_flow.rs` serializa quem retira o `Child` e espera
  o término (inclusive com `taskkill` fora do mutex); saída e atualização
  concorrentes aguardam a posse ou são vetadas sem remover `server.pid`, e a
  atualização só é autorizada a iniciar o setup sob o lock.
- **Dados/logs**: `config_root`, `logs/` e `data/` em `0700` no Unix;
  `runtime.env`, `server.log`, `server.pid` e `startup-error.log` em `0600`
  (gravação atômica para `runtime.env`, `server.pid` e `startup-error.log`).
  `server.log` rejeita links simbólicos e arquivos não regulares (com
  `O_NOFOLLOW` onde aplicável, checagem `dev`+`ino` e `file.set_permissions` no
  descritor aberto), rotaciona para `server.log.1` ao passar de 2 MiB; linhas
  truncadas em 4096 bytes e redigidas pelo `SecretRedactor` com janela de
  sobreposição para não vazar prefixos de segredo cortados na fronteira.
  Resposta de `/api/health` limitada a 4096 bytes.

## Diferenças em relação ao desktop do Atrium-Senda

- **Sem Node/`server.mjs`/`resources/app`/`resources/node`**: servidor local é
  o binário Rust `atrium-server` em `resources/bin`.
- **Diretório isolado `atrium-rust`**: não compartilha `ATRIUM`/`atrium` nem
  `WorkspaceLock` com o Senda.
- **Bootstrap seguro sem `.env` solto**: grava `runtime.env` (`0600`) de forma
  atômica com `ATRIUM_ENCRYPTION_KEY` (32 bytes) e `ATRIUM_SESSION_SECRET`
  (48 bytes), sem reutilizar nomes/segredos do Senda e sem persistir
  `ATRIUM_BOOT_TOKEN`.
- **Sem updater herdado e sem `tauri-plugin-shell`**: o updater do Senda foi
  removido (não assina releases do `atrium-rust`); o updater próprio reutiliza
  `atrium-installer`/manifesto Ed25519 do projeto, sem chave nova. O
  `tauri-plugin-shell` seria inerte fora da origem local.
- **Validação de saúde em tempo constante**: `ATRIUM_BOOT_TOKEN` efêmero via
  CSPRNG, conferido em `GET /api/health` com `"ok": true` e `constant_time_eq`.
- **Multiplataforma**: bundle habilitado para Windows, Linux e macOS.

## Validação

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH" CARGO_BUILD_JOBS=1

rustfmt --edition 2021 --check desktop/src-tauri/src/*.rs desktop/src-tauri/build.rs
bash desktop/scripts/validate-config.sh
bash -n desktop/scripts/*.sh
cargo metadata --manifest-path desktop/src-tauri/Cargo.toml --no-deps --offline
bash scripts/check-hygiene.sh
bash scripts/test-ci-scripts.sh

# Módulos puros sem dependências externas (executa testes reais):
# Observação: o atalho isolado de `runtime_env.rs` abaixo aplica-se a hosts
# Unix sem GTK. No Windows, `runtime_env.rs` usa `crate::process_guard::fill_os_random`
# e precisa ser testado via `cargo test --manifest-path desktop/src-tauri/Cargo.toml`.
rustc --edition 2021 --test desktop/src-tauri/src/desktop_settings.rs -o /tmp/test_desktop_settings && /tmp/test_desktop_settings
rustc --edition 2021 --test desktop/src-tauri/src/boot_gate.rs -o /tmp/test_boot_gate && /tmp/test_boot_gate
rustc --edition 2021 --test desktop/src-tauri/src/runtime_env.rs -o /tmp/test_runtime_env && /tmp/test_runtime_env
rustc --edition 2021 --test desktop/src-tauri/src/process_guard.rs -o /tmp/test_process_guard && /tmp/test_process_guard

# Updater compartilhado (manifesto Ed25519 aditivo + SHA-256 do instalador):
CARGO_BUILD_JOBS=2 cargo test -p atrium-installer --test desktop_update --offline
```

Para rodar também os testes de `startup.rs` (que usa `serde`/`serde_json`) sem
GTK, compile-o em um harness temporário fora do repositório ou rode a suíte
completa em uma máquina com as bibliotecas de sistema:

```bash
cargo check --manifest-path desktop/src-tauri/Cargo.toml
cargo test --manifest-path desktop/src-tauri/Cargo.toml
```

## Pendências restantes

- [ ] Rodar `cargo check`, `cargo test`, `cargo build --release --locked` e
  `cargo tauri build` em máquinas com as bibliotecas GTK/WebKit2GTK (Linux),
  MSVC/WebView2 (Windows) e Xcode (macOS) para validar compilação ponta a ponta
  do crate Tauri completo e geração dos instaladores (o workflow já exercita
  Windows x64 na CI).
- [ ] Validar em Windows e macOS reais `BCryptGenRandom`, `taskkill`/Job Object
  e `proc_pidpath`, e testar instalação/desinstalação/atualização do NSIS,
  incluindo a página de opções, autostart (`Run`/`--autostart`), bandeja e
  "Sair de verdade".
- [ ] Rebuild do instalador a partir deste commit e teste do updater no Windows
  real/Sandbox: verificar no início, item **Verificar atualizações**, aviso na
  bandeja, download/checagem SHA-256, instalação NSIS silenciosa e reinício
  preservando `%APPDATA%\atrium-rust`; o teste fim a fim com versão nova exige
  um manifesto assinado publicado (ou feed HTTPS assinado apontado por
  `ATRIUM_DESKTOP_UPDATE_FEED_URL`). O job `desktop-windows-x64` precisa
  recompilar o shell com a nova dependência `atrium-installer`.
- [ ] Revalidar no Sandbox novo (com atualizar `$ExpectedSha`/`$ExpectedSize`):
  verificações `6B.1`–`6B.41` para colisão completa (inclusive
  `ui-dist\styles.css`, `ui-dist\bootstrap.js`, `bin\README.md` e marcador
  vazio), sentinelas raiz/`bin\terceiro.dll`/`.atrium-tmp*` em
  instalação/reinstalação/desinstalação, rollback em falha de cópia/lock,
  restauração que falha preservando backup/diagnóstico sem relançar,
  remoção da pasta antiga A com B ativa preservando registro/preferências/Run/
  cofre, troca A → B do `Run` com `Autostart` 0/1, comando externo, marcador
  V2 em caminho Unicode com compatibilidade V1/legado restrita (rejeitando
  sufixos adulterados), ícone do `setup.exe`/exe/atalhos/`DisplayIcon`, sobras
  de limpeza bloqueadas nas rotas de preparação do backup, commit e runtime
  tmp (`6B.29`–`6B.31`, código `4` sem rollback no sucesso), perda de `b-N`/
  `m-N`/backup inteiro (`6B.16`, `6B.32`, `6B.33`) com controle intacto
  (`6B.34`), marcador trocado `P→A` (`6B.37`) e cópia truncada (`6B.38`),
  erro de leitura do marcador bloqueado sem compartilhamento (`6B.39`),
  caminho com `%VAR%` literal via `certutil` direto sem `cmd` (`6B.40`–
  `6B.41`), atalhos alheios em `/UPDATE`, `/NS`, wrapper da tela final e
  `MainBinaryName=terceiro.exe` (`6B.35`) e preservação de argumentos/ícone de
  atalho próprio (`6B.36`), e teste
  real de falta de espaço em disco durante a extração; e o teste real do
  updater com manifesto `desktop_windows_x64` de versão maior/feed beta móvel.
- [ ] Adaptar/expor autostart em macOS/Linux (o tray e o fechar-para-bandeja já
  estão no shell; falta instalador/UI para gravar LaunchAgent/XDG autostart).
- [ ] Estender o job desktop e o updater para Windows ARM64, macOS
  (dmg/notarização) e Linux (deb/AppImage), e ligar assinatura Authenticode
  quando houver certificado e segredo próprios.
- [ ] Avaliar se a janela deve compartilhar o cofre do instalador CLI (hoje o
  desktop usa `%APPDATA%\atrium-rust` com `runtime.env`; o CLI usa
  `%LOCALAPPDATA%\atrium-rust` com `atrium.env`).
- [x] `productName` próprio `ATRIUM Rust` e `mainBinaryName`
  `atrium-rust-desktop`, separando atalhos/instalação/registro do ATRIUM
  legado/ATRIUM Pro.
- [ ] Avaliar se a UI principal (`http://127.0.0.1:<porta>/`) precisará de
  alguma capability remota restrita no futuro.

## Segurança e dados

- Somente dados sintéticos em desenvolvimento/testes; nunca versionar `.env`,
  `runtime.env`, `secrets.env`, chaves, certificados, PFX ou dados reais.
- Ícones e tela local foram herdados do `Atrium-Senda` (mesmo projeto e mesma
  licença); ver `desktop/NOTICE.md`.
