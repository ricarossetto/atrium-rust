# desktop — casca Tauri 2 do atrium-rust

Casca desktop do ATRIUM (reescrita em Rust), adaptada de
`Atrium-Senda/desktop/src-tauri` (somente leitura). Usa **Tauri 2** com
single-instance e shell, sobe o servidor local **Rust** (`atrium-server`), espera
`/api/health` e abre a janela na origem `http://127.0.0.1:<porta>/`. Fica **fora do
workspace Cargo raiz** (`exclude = ["desktop"]` em `Cargo.toml`) e tem workspace
Cargo próprio em `desktop/src-tauri/Cargo.toml`; por isso não entra no CI básico
do workspace.

Estado atual: a casca Tauri está completa e consistente, mas `atrium-server` e
`atrium-ui` ainda são esqueletos. O fluxo de abertura já trata o caso de o
servidor não existir/responder mostrando a tela local de erro com o caminho do
`server.log` e o botão "Tentar de novo".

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
│   └── validate-config.sh    valida JSON, ícones e caminhos
├── www/                      tela local de abertura/erro (startup/fallback)
└── src-tauri/
    ├── Cargo.toml            projeto Cargo independente (workspace vazio próprio)
    ├── build.rs              tauri_build::build()
    ├── tauri.conf.json       productName ATRIUM, identifier br.adv.atrium.rust
    ├── capabilities/default.json
    ├── icons/                ícones herdados do Atrium-Senda (mesmo projeto ATRIUM/FSL)
    └── src/
        ├── main.rs           ponto de entrada do binário
        ├── lib.rs            janela, single-instance, ciclo do servidor, comandos
        ├── startup.rs        decisões de abertura (testável sem janela/Tauri)
        └── process_guard.rs  Job Object (Windows) e encerramento de árvore/órfãos
```

## Pré-requisitos de build

- Rust estável recente com `rustfmt`/`clippy` (o desktop tem `rust-version = "1.77.2"`).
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

O script compila o WASM, sincroniza `crates/atrium-ui/dist` para `desktop/ui-dist/`
e imprime a opção de override do Tauri:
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

- aceitar `HOST`/`ATRIUM_HOST` (`127.0.0.1`), `PORT`/`ATRIUM_PORT` (porta sorteada) e
  `ATRIUM_DATA_DIR` (diretório de dados do usuário);
- responder `200` em `GET /api/health`;
- sair com código `98` ou imprimir `[ATRIUM_PORT_IN_USE]` quando a porta estiver ocupada;
- imprimir `[ATRIUM_INSTANCE_LOCKED] pid=<pid>` (ou a mensagem legada compatível) quando
  outro processo detiver a trava do diretório de dados.

### 3. Aplicativo Tauri (`desktop/src-tauri`)

```bash
# opção A: script que compila servidor + crate desktop (sem instaladores)
desktop/scripts/build-desktop.sh          # ou --with-ui quando a UI tiver dist
desktop/scripts/validate-config.sh        # valida JSON/caminhos/ícones

# opção B: direto no projeto independente do desktop
cargo check --manifest-path desktop/src-tauri/Cargo.toml
cargo build --release --manifest-path desktop/src-tauri/Cargo.toml

# desenvolvimento (com override do binário do servidor)
ATRIUM_SERVER_BIN="$PWD/target/release/atrium-server" \
  cargo run --manifest-path desktop/src-tauri/Cargo.toml

# instaladores (Windows NSIS/MSI, Linux deb/AppImage, macOS dmg) no Colab/runner
cd desktop/src-tauri
cargo tauri build
```

Localização do binário do servidor pelo shell, em ordem: variável
`ATRIUM_SERVER_BIN`, `resource_dir/bin/atrium-server(.exe)` (empacotado via
`bundle.resources`), depois irmão do executável atual.

## Configuração Tauri

- `productName`: `ATRIUM`; versão `0.1.0` (acompanha o workspace Rust, não o 3.5.1 do Senda).
- `identifier`: `br.adv.atrium.rust` (o Senda usa `br.adv.atriumsenda`; identificador
  próprio evita colisão de instalação/updater e permite coexistência durante o port).
- `capabilities/default.json`: janela `main` com `core:default` e `shell:allow-open`.
- `bundle.resources`: `../resources/bin` → `bin` (o placeholder versionado é só o README;
  o binário é copiado pelo script e ignorado no Git).
- CSP: mesma base do Senda (`default-src 'self' tauri://localhost; img-src 'self' data:;
  style-src 'self' 'unsafe-inline'`). A CSP da aplicação principal vem do `atrium-server`.
- Alvos de bundle: `"all"` (NSIS/MSI no Windows, deb/AppImage no Linux, dmg no macOS).
- `upgradeCode` WiX novo (`9458D92A-0691-4D51-9B13-4FC2F64D3B02`), diferente do Senda.

## Comandos Tauri expostos

- `startup_status` — fase (`starting`/`ready`/`failed`), motivo, caminho do `server.log`, tentativa.
- `retry_startup` — reinicia a abertura somente após falha.
- `app_version` — versão do shell desktop.
- `server_health` — sonda `/api/health` na porta local atual (`ok`, `port`, `logPath`).

Nenhum comando executa regra de negócio, autenticação ou persistência: isso é
responsabilidade de `atrium-server`/`atrium-security`.

## Diferenças em relação ao desktop do Atrium-Senda

- **Sem Node/`server.mjs`/`resources/app`/`resources/node`**: o servidor é o binário Rust
  `atrium-server` em `resources/bin`.
- **Sem gerador de `.env`/segredos no shell**: o Senda gerava `AUTH_SESSION_SECRET` e
  `AUTH_ENCRYPTION_KEY` no shell; aqui isso não é duplicado — deve ficar em
  `atrium-server`/`atrium-security` (TODO de integração).
- **Sem updater**: removido `tauri-plugin-updater`, permissão `updater:default`,
  `createUpdaterArtifacts` e a chave/endpoint públicos do Senda (apontavam para releases
  do Atrium-Senda).
- **Sem script de staging Node**: removido `scripts/build-desktop-resources.mjs` e o
  `package.json`/pnpm (não há dependências JS no desktop).
- **Comandos extras**: `app_version` e `server_health` além dos comandos de abertura.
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
desktop/src-tauri/Cargo.toml` falha antes de compilar o crate (detalhe no relatório
`<workspace>/entregas/atrium-rust/DESKTOP-RELATORIO.md`). O build/check Tauri completo
deve rodar no Colab/runner com os pacotes de sistema acima.

## TODOs de integração

- [ ] Implementar `atrium-server` (rotas, `/api/health`, flags/ambiente `HOST`/`PORT`/
  `ATRIUM_DATA_DIR`, marcadores de porta/trava e código 98) e remover o contrato provisório
  duplicado no shell se o CLI adotar outro.
- [ ] Empacotar o binário do servidor de forma reproduzível por plataforma no CI/release
  (hoje `build-server.sh` copia o binário do host; builds cruzados exigem runner nativo).
- [ ] Integrar a UI WASM (`crates/atrium-ui/dist`) como `frontendDist` ou servi-la pelo
  servidor; substituir `desktop/www/startup.js` por tela nativa/WASM quando aplicável.
- [ ] Updater próprio: gerar novo par Ed25519, publicar `latest.json` no repositório
  `atrium-rust`, reativar `tauri-plugin-updater` + permissão `updater:default` + assinatura
  (`TAURI_SIGNING_PRIVATE_KEY` só em secrets, nunca no repositório).
- [ ] Assinatura de instaladores (Authenticode no Windows, notarização no macOS) e testes
  em máquina limpa.
- [ ] Definir diretório de dados do atrium-rust vs. Senda (hoje `%APPDATA%\ATRIUM` /
  `~/.local/share/atrium` iguais aos do Senda) para coexistência segura durante o port.
- [ ] Revisar `process_guard.rs`: mantém FFI `unsafe` confinado (Job Object/`kill`) fora do
  workspace; se o produto exigir `unsafe_code = "forbid"` também no desktop, trocar por
  alternativas seguras (ex.: `kill` via `Command`).

## Segurança e dados

- Somente dados sintéticos em desenvolvimento/testes; nunca versionar `.env`, chaves,
  certificados, PFX ou dados reais.
- Ícones e tela local foram herdados do `Atrium-Senda` (mesmo projeto ATRIUM, FSL-1.1-ALv2);
  ver `desktop/NOTICE.md`.
- Sem push automático; commits locais na branch `feat/desktop`.
