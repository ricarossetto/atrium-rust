# desktop — casca Tauri 2 do atrium-rust

Casca desktop do ATRIUM (reescrita em Rust), adaptada de
`Atrium-Senda/desktop/src-tauri` (somente leitura). Usa **Tauri 2** com
single-instance, sobe o servidor local **Rust** (`atrium-server`), espera
`/api/health` (com token de abertura) e abre a janela na origem
`http://127.0.0.1:<porta>/`. Fica **fora do workspace Cargo raiz**
(`exclude = ["desktop"]` em `Cargo.toml`) e tem workspace Cargo próprio em
`desktop/src-tauri/Cargo.toml`; por isso não entra no CI básico do workspace.

Estado atual: a casca está completa em código/configuração, mas **o crate
desktop ainda não foi compilado nem executado na VPS** porque faltam
`pkg-config`, compilador C e `webkit2gtk-4.1-dev` (ver Validação). `atrium-server`
e `atrium-ui` ainda são esqueletos. A lógica de `process_guard.rs` e `startup.rs`
foi checada com `rustc --emit=metadata` e revisão de API; o teste de build/testes
do crate desktop precisa rodar no Colab/runner com as bibliotecas de sistema.
O fluxo de abertura já trata o caso de o servidor não existir/responder mostrando
a tela local de erro com o caminho do `server.log` e o botão "Tentar de novo".

## Estrutura

```text
desktop/
├── README.md                 este arquivo
├── NOTICE.md                 proveniência de ícones/tela local adaptados do Senda
├── .gitignore                ignora binários/resources/ui-dist/gen locais
├── resources/bin/            destino do binário atrium-server empacotado
├── scripts/
│   ├── build-server.sh       compila e copia atrium-server para resources/bin
│   ├── build-ui.sh           compila atrium-ui (wasm32) e sincroniza dist (quando existir)
│   ├── build-desktop.sh      orquestra servidor + UI opcional + crate Tauri
│   └── validate-config.sh    valida JSON, valores e caminhos do config
├── www/                      tela local de abertura/erro (startup/fallback)
└── src-tauri/
    ├── Cargo.toml            projeto Cargo independente (workspace vazio próprio)
    ├── Cargo.lock            dependências travadas (Tauri 2.13.1/tauri-build 2.8.1)
    ├── build.rs              tauri_build::build()
    ├── tauri.conf.json       productName ATRIUM, identifier br.adv.atrium.rust
    ├── capabilities/default.json
    ├── icons/                ícones herdados do Atrium-Senda (mesmo projeto ATRIUM/FSL)
    └── src/
        ├── main.rs           ponto de entrada do binário
        ├── lib.rs            janela, single-instance, ciclo do servidor, comandos
        ├── startup.rs        decisões de abertura (testável sem janela/Tauri)
        └── process_guard.rs  Job Object (Windows), sinais/órfãos e imagem do processo
```

## Pré-requisitos de build

- **Rust 1.92 ou mais novo** (`rust-version = "1.92"` em `desktop/src-tauri/Cargo.toml`):
  o `Cargo.lock` trava `tauri` 2.13.1 e `tauri-build` 2.8.1, que declaram
  `rust-version = "1.92"` (plugins single-instance 2.5.5 pedem 1.90).
  `rustfmt`/`clippy` recomendados.
- Tauri CLI 2 apenas para gerar instaladores (`cargo install tauri-cli --version "^2"` ou
  `cargo tauri`); para `cargo check`/`cargo build` do crate não é necessário.
- **Linux (Debian/Ubuntu)**:

  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    build-essential pkg-config \
    libwebkit2gtk-4.1-dev libgtk-3-dev \
    libayatana-appindicator3-dev librsvg2-dev
  ```

  Equivalentes em Fedora: `webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel`.
- **Windows 10/11**: MSVC Build Tools (Visual Studio Build Tools com "Desktop development
  with C++"), WebView2 (já presente no Windows 11) e NSIS/WiX baixados pelo Tauri na primeira
  compilação.
- **macOS 11+**: Xcode Command Line Tools.

## Como buildar

Todos os comandos partem da raiz do repositório (`atrium-rust/`), salvo indicação.

### 1. UI Rust/WASM (`crates/atrium-ui`)

```bash
rustup target add wasm32-unknown-unknown
cargo check -p atrium-ui --target wasm32-unknown-unknown
cargo build --release -p atrium-ui --target wasm32-unknown-unknown
```

O crate `atrium-ui` está em construção e ainda não gera `crates/atrium-ui/dist`.
Quando a UI passar a publicar assets estáticos em `crates/atrium-ui/dist`, rode:

```bash
desktop/scripts/build-ui.sh
```

O script compila o WASM (`--locked`), sincroniza `crates/atrium-ui/dist` para
`desktop/ui-dist/` e imprime a opção de override do Tauri:
`--config '{"build":{"frontendDist":"../ui-dist"}}'`.

**frontendDist atual**: `../www` (pasta documentada da tela local de abertura/erro).
Ela não contém lógica de negócio nem Node; apenas HTML/CSS e um conector mínimo
(`startup.js`) para os comandos `startup_status` / `retry_startup`. A UI principal
Rust/WASM é servida pelo servidor local em `http://127.0.0.1:<porta>/` após
`/api/health` responder. Quando a UI WASM tiver `dist/`, aponte `frontendDist`
para `../../crates/atrium-ui/dist` (ou use `desktop/ui-dist` via `--config`).

### 2. Servidor local (`crates/atrium-server`)

```bash
cargo build --release -p atrium-server
desktop/scripts/build-server.sh   # copia para desktop/resources/bin/atrium-server[.exe]
```

Contrato inicial esperado do `atrium-server` (TODO de integração — o crate ainda é
esqueleto e apenas imprime uma linha):

- aceitar `HOST`/`ATRIUM_HOST` (`127.0.0.1`), `PORT`/`ATRIUM_PORT` (porta sorteada),
  `ATRIUM_DATA_DIR` (diretório de dados do usuário) e `ATRIUM_BOOT_TOKEN` (token
  aleatório sorteado a cada tentativa do shell);
- responder `200` em `GET /api/health` com JSON contendo o token recebido, no formato
  `{"ok":true,"bootToken":"<ATRIUM_BOOT_TOKEN>"}` — o shell só considera o servidor
  pronto se status e token conferirem, evitando abrir janela em servidor local de
  terceiro que tenha pegado a porta antes;
- sair com código `98` ou imprimir `[ATRIUM_PORT_IN_USE]` quando a porta estiver ocupada;
- imprimir `[ATRIUM_INSTANCE_LOCKED] pid=<pid>` (ou a mensagem legada compatível) quando
  outro processo detiver a trava do diretório de dados;
- não gravar segredos/tokens/dados sensíveis em stdout/stderr (o shell copia a saída
  para `server.log`).

### 3. Aplicativo Tauri (`desktop/src-tauri`)

```bash
# opção A: script que compila servidor + crate desktop (sem instaladores)
desktop/scripts/build-desktop.sh          # ou --with-ui quando a UI tiver dist
desktop/scripts/validate-config.sh        # valida JSON/valores/caminhos/ícones

# opção B: direto no projeto independente do desktop
cargo check --manifest-path desktop/src-tauri/Cargo.toml
cargo build --release --locked --manifest-path desktop/src-tauri/Cargo.toml

# desenvolvimento (override do binário do servidor apenas em build debug)
ATRIUM_SERVER_BIN="$PWD/target/release/atrium-server" \
  cargo run --manifest-path desktop/src-tauri/Cargo.toml

# instaladores (Windows NSIS/MSI, Linux deb/AppImage, macOS dmg) no Colab/runner
cd desktop/src-tauri
cargo tauri build
```

Localização do binário do servidor pelo shell, em ordem: variável
`ATRIUM_SERVER_BIN` (**somente builds debug**, para desenvolvimento), 
`resource_dir/bin/atrium-server(.exe)` (empacotado via `bundle.resources`),
depois irmão do executável atual. O caminho é convertido para absoluto e comparado com symlinks resolvidos
(em Unix por identidade `dev`+`ino`).

## Configuração Tauri

- `productName`: `ATRIUM`; versão `0.1.0` (acompanha o workspace Rust, não o 3.5.1 do Senda).
- `identifier`: `br.adv.atrium.rust` (o Senda usa `br.adv.atriumsenda`; o identificador
  e o `upgradeCode` novos evitam colisão de updater/instalador, mas **não garantem
  coexistência completa** porque `productName` também é `ATRIUM` e o diretório de dados
  ainda é o mesmo do Senda — ver TODO).
- `capabilities/default.json`: janela `main` apenas com `core:default`. O plugin shell
  foi removido (ficaria inerte: a UI principal em `http://127.0.0.1:<porta>/` está fora
  da origem local do Tauri e não herda capabilities). Essa origem remota **não** recebe
  IPC do shell por padrão; se a UI precisar de recurso nativo, reavaliar com capability
  remota restrita ou comando próprio.
- `bundle.resources`: `../resources/bin` → `bin` (o placeholder versionado é só o README;
  o binário é copiado pelo script e ignorado no Git).
- CSP: `default-src 'self' tauri://localhost; connect-src 'self' ipc: http://ipc.localhost;
  img-src 'self' data:; style-src 'self' 'unsafe-inline'`. A CSP da aplicação principal
  vem do `atrium-server`.
- Alvos de bundle: `"all"` (NSIS/MSI no Windows, deb/AppImage no Linux, dmg no macOS).
- `upgradeCode` WiX novo (`9458D92A-0691-4D51-9B13-4FC2F64D3B02`), diferente do Senda.
- Lint: `unsafe_code = "deny"` em `Cargo.toml`, com exceção explícita apenas para
  `mod process_guard` em `lib.rs`; blocos `unsafe` têm comentários `SAFETY:`.

## Comandos Tauri expostos

- `startup_status` — fase (`starting`/`ready`/`failed`), motivo, caminho do `server.log`, tentativa.
- `retry_startup` — reinicia a abertura somente após falha.
- `app_version` — versão do shell desktop.
- `server_health` — sonda `/api/health` com o token da sessão na porta local atual
  (`ok`, `port`, `logPath`).

Nenhum comando executa regra de negócio, autenticação ou persistência: isso é
responsabilidade de `atrium-server`/`atrium-security`.

## Ciclo do processo, órfãos e logs

- **Zumbis**: em Unix, `process_alive` deixa de considerar zumbi vivo — no Linux lê o
  estado em `/proc/<pid>/stat` (campo após o último `)`) e trata `Z`/`X`/`x` como morto;
  no macOS consulta `/bin/ps -o stat= -p <pid>` (`Z`/`X`). No Windows usa
  `GetExitCodeProcess` (`STILL_ACTIVE`).
- **Imagem do processo**: Linux via `/proc/<pid>/exe`; macOS via `proc_pidpath`
  (`libproc`); Windows via `QueryFullProcessImageNameW`. `same_executable` resolve symlinks/caminhos relativos
  (em Unix comparando `dev`+`ino`) e tolera `\\?\` e caixa no
  Windows.
- **Encerramento**: Windows usa `%SystemRoot%\System32\taskkill.exe /PID <pid> /T /F`
  (caminho absoluto) com fallback `TerminateProcess`; Unix sinaliza o grupo de processos
  (`-pid`, SIGTERM e depois SIGKILL se o grupo ou o processo ainda existir) com fallback
  ao PID isolado. `terminate_tree` ignora `pid == 0` e o próprio PID.
- **Espera sem travar**: `terminate_child` faz `try_wait` com timeout (2 s + fallback
  `child.kill()` + 2 s), sem `wait()` bloqueante indefinido.
- **Windows**: Job Object com `KILL_ON_JOB_CLOSE` continua derrubando o servidor se o
  shell morrer à força.
- **Dados/logs**: no Unix `config_root`, `logs/` e `data/` são criados/ajustados para
  `0700` e arquivos (`server.log`, `server.pid`, `startup-error.log`) para `0600`.
  `server.log` rotaciona para `server.log.1` ao passar de 2 MiB; cada linha copiada é
  limitada a 4096 bytes (excedente vira `…[linha truncada]`). A resposta de `/api/health`
  é limitada a 4096 bytes.

## Diferenças em relação ao desktop do Atrium-Senda

- **Sem Node/`server.mjs`/`resources/app`/`resources/node`**: o servidor é o binário Rust
  `atrium-server` em `resources/bin`.
- **Sem geração de `.env`/segredos no shell**: o Senda gerava `AUTH_SESSION_SECRET` e
  `AUTH_ENCRYPTION_KEY` no shell; aqui isso não é duplicado — deve ficar em
  `atrium-server`/`atrium-security` (TODO de integração).
- **Sem updater**: removidos `tauri-plugin-updater`, permissão `updater:default`,
  `createUpdaterArtifacts` e a chave/endpoint públicos do Senda (apontavam para releases
  do Atrium-Senda).
- **Sem `tauri-plugin-shell`/`shell:allow-open`**: plugin não era usado e não alcançaria
  a UI servida em `127.0.0.1`; removido do manifesto, do lock e da capability.
- **Sem script de staging Node**: removido `scripts/build-desktop-resources.mjs` e o
  `package.json`/pnpm (não há dependências JS no desktop).
- **Comandos extras**: `app_version` e `server_health` além dos comandos de abertura.
- **Health autenticado por token de abertura** (`ATRIUM_BOOT_TOKEN`/`bootToken`), prazo
  por tentativa e detecção de zumbi/symlink/macOS no `process_guard`.
- **Logs privados e limitados** (0700/0600, rotação de 2 MiB, linha máx. 4096 bytes).
- **Plataformas**: bundle habilitado para Windows, Linux e macOS no manifesto (o Senda
  documentava Windows-only na prática).
- **Monitoramento do servidor**: mantidos Job Object no Windows, grupo de processos no
  Unix, `server.pid`, detecção de porta ocupada, encerramento de órfão verificado por
  caminho do executável e tela de erro com "Tentar de novo".

## Validação

```bash
desktop/scripts/validate-config.sh
# equivale a:
python3 -m json.tool desktop/src-tauri/tauri.conf.json >/dev/null
python3 -m json.tool desktop/src-tauri/capabilities/default.json >/dev/null

# workspace raiz continua íntegro (desktop está em exclude):
cargo metadata --no-deps --format-version 1 >/dev/null
cargo test --workspace
```

Na VPS sem `pkg-config`/`gcc`/`webkit2gtk-4.1-dev`, `cargo check --manifest-path
desktop/src-tauri/Cargo.toml` falha antes de compilar o crate (o relatório de entrega
do worker registra o comando/erro; ele fica fora do repositório). O build/check Tauri
completo e os testes do crate (`cargo test --manifest-path
desktop/src-tauri/Cargo.toml`) devem rodar no Colab/runner com os pacotes de sistema
acima.

## TODOs de integração

- [ ] Implementar `atrium-server` (rotas, `/api/health` retornando `bootToken`,
  flags/ambiente `HOST`/`PORT`/`ATRIUM_DATA_DIR`, marcadores de porta/trava e código 98)
  e remover o contrato provisório duplicado no shell se o CLI adotar outro.
- [ ] Empacotar o binário do servidor de forma reproduzível por plataforma no CI/release
  (hoje `build-server.sh` copia o binário do host; builds cruzados exigem runner nativo).
- [ ] Integrar a UI WASM (`crates/atrium-ui/dist`) como `frontendDist` ou servi-la pelo
  servidor; substituir `desktop/www/startup.js` por tela nativa/WASM quando aplicável.
- [ ] Decidir se a UI principal (`http://127.0.0.1:<porta>/`) precisa de alguma capability
  remota restrita; hoje não recebe IPC do shell (plugin shell removido).
- [ ] Updater próprio: gerar novo par Ed25519, publicar `latest.json` no repositório
  `atrium-rust`, reativar `tauri-plugin-updater` + permissão `updater:default` + assinatura
  (`TAURI_SIGNING_PRIVATE_KEY` só em secrets, nunca no repositório).
- [ ] Assinatura de instaladores (Authenticode no Windows, notarização no macOS) e testes
  em máquina limpa.
- [ ] Definir diretório de dados e nome de produto próprios do atrium-rust (hoje
  `%APPDATA%\ATRIUM` / `~/.local/share/atrium` e `productName` `ATRIUM` iguais aos do
  Senda) para coexistência segura durante o port.
- [ ] Rodar no Colab/runner com as libs de sistema: `cargo check`, `cargo test` e
  `cargo build --release --locked --manifest-path desktop/src-tauri/Cargo.toml`
  (Linux/Windows/macOS) e gerar os instaladores.

## Segurança e dados

- Somente dados sintéticos em desenvolvimento/testes; nunca versionar `.env`, chaves,
  certificados, PFX ou dados reais.
- Ícones e tela local foram herdados do `Atrium-Senda` (mesmo projeto ATRIUM, FSL-1.1-ALv2);
  ver `desktop/NOTICE.md`.
- Sem push automático; commits locais na branch `feat/desktop`.
