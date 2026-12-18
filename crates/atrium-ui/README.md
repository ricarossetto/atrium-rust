# atrium-ui — interface Rust/WASM do ATRIUM (escopo Basic)

Interface do ATRIUM em Rust para `wasm32-unknown-unknown`, sem Node e sem JavaScript próprio no produto. O escopo **Basic** cobre as oito telas: Dashboard, Processos, Publicações, Tarefas (Lista e Kanban), Agenda, Contatos, Cálculos e Integrações/Fontes.

## Stack escolhida

**`wasm-bindgen` + `web-sys` puro, com renderização pura `App -> HTML`.**

- O estado (`App`) e os modelos vivem no host e são testados com `cargo test -p atrium-ui --locked`; a renderização é uma função pura (`render::render_app`) que devolve o HTML completo do shell e da tela ativa.
- O código de DOM, `fetch` e listeners existe somente em `src/wasm.rs` sob `#[cfg(target_arch = "wasm32")]`, usando `wasm-bindgen`, `js-sys`, `wasm-bindgen-futures` e `web-sys`.
- Não foi adotado framework de componentes (Leptos/Yew/Dioxus): o escopo é entregue com menos dependências, sem proc macros extras de UI e com testes de estado/renderização no host sem DOM. A delegação de eventos usa `data-action`, `data-input`, `data-change` e `data-form`.
- Dependências são pure Rust (`serde`, `serde_json`, `wasm-bindgen`, `js-sys`, `web-sys`, `wasm-bindgen-futures`); não há crates que exijam compilador C. O `Cargo.lock` da raiz da branch está atualizado e versionado com essas dependências.

## Arquitetura

| Arquivo | Papel |
|---|---|
| `src/model.rs` | Entidades (processo, publicação, tarefa, agenda, contato, fonte, cálculo), formatação pt-BR/CNJ/moeda/data, cálculo demonstrativo em centavos (rejeita overflow e entradas inválidas) e dados sintéticos. |
| `src/state.rs` | Store único `App`, fluxo unidirecional, filtros/busca, privacidade da demonstração (particular/segredo também na busca de Processos), tema/densidade locais, 409/erro/401 e sondagem da API (`storeStatus`/`stateStatus`). |
| `src/render.rs` | Função pura `render_app(&App) -> String` com shell V2 e as 8 telas; escape HTML em todo texto dinâmico; ícones do sprite próprio; nenhuma regra de permissão/prazo/persistência duplicada; drawer móvel com `role="dialog"`, `aria-modal` e `inert` no fundo. |
| `src/api.rs` | DTOs e parsing de `/api/health`, `/api/auth/status` e `/api/state`; saúde operacional aceita `ok=true` com `storeStatus` `READY`/`INITIALIZING`/`NEW_INSTALL` e `storeIntegrity=ok` (instalação nova é sucesso, não erro), mantendo falha explícita para `ok=false`, `RECOVERY_REQUIRED`/`RECOVERY`, `FUTURE_SCHEMA_ERROR` e integridade diferente de `ok`; reconhece envelopes `stateStatus`; mapeamento honesto de 401/403/409/5xx. |
| `src/wasm.rs` | Entrada `#[wasm_bindgen(start)]`, aplicação do HTML em `#app`, delegação de eventos, restauração de foco/seleção, trap de foco do drawer (`Tab`/`Shift+Tab`) e `Escape`, tema em `localStorage` (`atrium_theme`), `<meta name="theme-color">` e `fetch` GET `cache: no-store` somente leitura para `/api/health` → `/api/auth/status` → `/api/state`. |
| `index.html` | Documento estático com `lang="pt-BR"`, viewport mobile, sprite SVG inline (sem `<script>` inline e sem handlers `on*`), links de favicon (`assets/favicon.svg`/`assets/favicon.ico`) e links Trunk. |
| `styles.css` | Tokens semânticos V2 (`--v2-color-*`, `--v2-*`) light/dark, shell, primitivas, telas, responsivo 390 → desktop, foco visível e alvos ≥ 44px no mobile (inclusive `.table-link` de Processos). |
| `assets/icons.svg` | Sprite próprio para referência/serviço estático; 28 símbolos derivados de `Atrium-Senda/assets/icons/atrium-ui-icons.svg` (mesmo projeto) + `atrium-icon-emblem` deste crate (ver `NOTICE.md`). |
| `assets/fonts/` | Fontes locais WOFF2 Inter (400/500/600) e Playfair Display (500/600), sem CDN de fontes; licenças OFL 1.1 integrais em `assets/fonts/OFL-Inter.txt` e `assets/fonts/OFL-PlayfairDisplay.txt`. |
| `NOTICE.md` | Proveniência do sprite e atribuições/licenças das fontes (sem direitos autorais falsos). |
| `Trunk.toml` / `build-wasm.sh` | Build WASM via Trunk ou via `wasm-bindgen-cli` (versão compatível com o `Cargo.lock`, loader externo `bootstrap.js`, sem script inline). |

### Dados e autoridade

- Todos os dados exibidos são **sintéticos de demonstração** (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`, sufixo `.test`). Nenhum dado real ou segredo é usado.
- O tema (`atrium_theme`) e a densidade Basic são preferências locais de apresentação; não disparam `Store`, request ou gravação.
- No wasm, `start()` sonda em sequência somente `GET /api/health`, `GET /api/auth/status` e `GET /api/state` (com `cache: no-store`):
  - backend inacessível ou HTTP 404/405 em `/api/health` → modo demonstração identificado com o motivo;
  - `ok=false`, `storeStatus` fora de `READY`/`INITIALIZING`/`NEW_INSTALL` (ex.: `RECOVERY_REQUIRED`, `RECOVERY`, `FUTURE_SCHEMA_ERROR`), `storeIntegrity` diferente de `ok`, 5xx, corpo inválido, 401/403 ou 409 → erro/conflito exibido em banner durável (nunca sucesso); o cartão de Integrações mostra o `storeStatus`/`storeIntegrity` reais;
  - `ok=true` com `storeStatus=NEW_INSTALL` e `storeIntegrity=ok` → **sucesso de instalação nova**, sem banner de erro; a sondagem segue para `/api/auth/status` e `/api/state`; Integrações mostra saúde “ok=true (instalação nova) · storeStatus=NEW_INSTALL · storeIntegrity=ok” e estado `NEW_INSTALL` (instalação nova sem estado persistido);
  - backend saudável/instalação nova e autenticado → resumo honesto do envelope de estado em Integrações: `READY` com schema/revisão/contagens; `NEW_INSTALL` como instalação nova sem estado persistido; `RECOVERY_REQUIRED`/`RECOVERY`/`FUTURE_SCHEMA_ERROR` com mensagem do envelope em erro durável. As telas operacionais desta entrega continuam com dados sintéticos e a interface não grava no servidor.
- Nenhuma mutação (`POST`/CSRF)/persistência é duplicada no cliente: o backend é a autoridade. Ações de tratamento/leitura/kanban no protótipo são locais de demonstração e avisam isso.
- Publicação particular de terceiros nunca aparece; segredo de justiça mascara nomes na exibição e na busca (Processos e Publicações só pesquisam o rótulo exibido, nunca o nome bruto); leitura (`Lida`/`Não lida`) é distinta de tratamento (`Não tratada`/`Em revisão`/`Tratada`/`Descartada`); nenhum prazo é inferido de texto.

## Telas e estados

- **Dashboard**: métricas (não tratadas, não lidas, tarefas abertas, próximo compromisso — ordenado por data/hora declarada e independente do filtro de busca da Agenda) e fila “Precisa de atenção”.
- **Processos**: busca (cliente exibido/mascarado, órgão, área, número/CNJ com ou sem máscara), tabela com scroll local e alvo de toque ≥ 44px no mobile, detalhe com movimentos e máscara de segredo.
- **Publicações**: busca, filtros por tratamento/leitura, lista e detalhe com ações de leitura e tratamento, selos de particular/segredo.
- **Tarefas**: busca, alternância Lista/Kanban, mudança de situação por select (lista) ou botões (Kanban — alternativa acessível ao arraste).
- **Agenda**: busca e lista de compromissos com data declarada em pt-BR.
- **Contatos**: busca, filtro por papel com contagens e cartões com e-mail/telefone sintéticos.
- **Cálculos**: formulário declaratório em centavos (sem ponto flutuante), validação rejeita caracteres inválidos/mais de 2 casas/overflow, resultado resumido com memória ou erro junto ao formulário preservando os campos digitados.
- **Integrações e fontes**: cartão da API com saúde real (`storeStatus`/`storeIntegrity`), sessão, `stateStatus` e mensagem do estado; botão “Verificar API novamente”, pré-visualização local de 409 e fontes somente leitura.
- Estados: carregando a API (`aria-busy`), vazio por recorte, erro, conflito 409, sessão não autenticada, aviso durável dispensável. Empty/erro/409 nunca são mascarados como sucesso.
- Shell: sidebar no desktop, drawer com scrim, `role="dialog"`/`aria-modal`, foco contido (`Tab`/`Shift+Tab`), `inert` no fundo e botão “Mais” até 860px, navegação inferior (Hoje, Tarefas, Publicações, Agenda, Mais), skip-link, chip `Basic`, alternância de tema claro/escuro, ícones SVG próprios sem emojis, foco visível e `prefers-reduced-motion`.

## Comandos

```sh
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

# Testes no host (lógica, view models, renderização das 8 telas)
cargo test -p atrium-ui --locked

# Lint (host)
cargo clippy -p atrium-ui --all-targets -- -D warnings

# Formatação
cargo fmt --all -- --check

# Checagem wasm32 (host + alvo; --locked usa o Cargo.lock versionado)
cargo check -p atrium-ui --target wasm32-unknown-unknown --locked
```

Observação sobre a VPS: o alvo `wasm32` não usa linker C no `check`, mas o Cargo compila scripts de build/proc macros para o host. Se o linker global configurado em `~/.cargo/config.toml` falhar nesses scripts (ex.: wrapper `rust-lld-cc` recebendo `-fuse-ld=lld`), use um linker compatível local para o alvo host, por exemplo `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=<script-compat> cargo check -p atrium-ui --target wasm32-unknown-unknown --locked`, sem alterar o crate.

### Build WASM

Via Trunk (preferido):

```sh
cargo install trunk
cd crates/atrium-ui
trunk build --release        # gera dist/
trunk serve                  # desenvolvimento
```

Valide o HTML gerado pelo Trunk sob a CSP de referência (`script-src 'self'`): se a versão do Trunk emitir auto-init inline, use `data-no-auto-init` com loader externo ou hash/nonce na CSP (o caminho alternativo abaixo já gera loader externo).

Ou via script com `wasm-bindgen-cli` (sem Node):

```sh
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd crates/atrium-ui
./build-wasm.sh              # confere versão do CLI contra Cargo.lock; cargo build wasm32; wasm-bindgen --target web; loader externo bootstrap.js; copia index/styles/assets
```

O `build-wasm.sh` usa `bootstrap.js` externo (`import init from "./atrium_ui.js"; init();`) referenciado por `<script type="module" src="./bootstrap.js"></script>` — sem script inline e sem `\n` literal — e falha com instruções claras se `trunk`/`wasm-bindgen` não existirem ou se a versão do CLI divergir do `Cargo.lock`. O script também copia `assets/favicon.ico` para a raiz de `dist/` (e o Trunk faz o mesmo via `copy-file`), e o `index.html` declara `assets/favicon.svg`/`assets/favicon.ico`, eliminando o 404 de `/favicon.ico` no console. Os estilos inline dos símbolos SVG (acento `--atrium-icon-accent`) dependem de `style-src 'self' 'unsafe-inline'`, como na CSP vigente do Senda; o container do sprite usa classe CSS. O build final pode ser feito no Colab.

## Testes

- `src/*.rs` trazem testes unitários de modelos, estado, API e renderização.
- `tests/basic_scope.rs` cobre as 8 telas, navegação, filtros, privacidade/segredo (inclusive busca de Processos por nome mascarado), leitura x tratamento, cálculo válido/inválido/overflow, 401/403/409/5xx, `storeStatus`/`stateStatus` (fixtures `READY`, `NEW_INSTALL` com `storeIntegrity=ok` como sucesso sem `role="alert"`, `NEW_INSTALL` degradado, `RECOVERY_REQUIRED`/`RECOVERY`/`FUTURE_SCHEMA_ERROR` como erro), sondagem da API e integridade de `index.html`/`assets/icons.svg`/favicons/licenças/build script (sprite completo, um `h1` por tela, sem script inline, `.table-link` ≥ 44px no mobile, bootstrap externo sem `\n` literal, favicon.ico emitido no dist).
- Testes de DOM/navegador real não são executados nesta VPS sem Trunk/browser; validação visual em navegador permanece pendente e está registrada no relatório da entrega.

## Licenças e proveniência

- Fontes locais sob SIL Open Font License 1.1: textos integrais em `assets/fonts/OFL-Inter.txt` (Copyright 2020 The Inter Project Authors) e `assets/fonts/OFL-PlayfairDisplay.txt` (Copyright 2017 The Playfair Display Project Authors, com Reserved Font Name "Playfair Display").
- `NOTICE.md` registra as atribuições das fontes e a proveniência do sprite (`Atrium-Senda/assets/icons/atrium-ui-icons.svg` + `atrium-icon-emblem` próprio).
- O repositório mantém a licença raiz FSL-1.1-ALv2; o `NOTICE.md` raiz não foi alterado (escopo do crate).

## Lacunas conhecidas

- As telas operacionais ainda não consomem as coleções de `/api/state`; a sondagem valida saúde/sessão, trata `stateStatus` e resume o envelope, mantendo dados sintéticos identificados.
- Não há escrita no backend (tratamento/leitura/tarefa são locais da demonstração); quando o `atrium-server` expuser os endpoints de mutação com CSRF/revisão, a UI deverá chamá-los sem duplicar regra de negócio.
- Rotas/URL/deep-link (`history.pushState`/`popstate`/`hashchange`), grupos de navegação recolhíveis e validação visual/interativa do wasm real (eventos, foco, fetch, localStorage) em navegador sob CSP ficam para a etapa com Trunk/wasm-bindgen instalados (Colab).
- Divergência documental sobre Cálculos no Basic: a spec do Senda oculta Cálculos na densidade Basic, enquanto `ARCHITECTURE.md` e o enunciado do crate incluem Cálculos nas 8 telas; a branch segue `ARCHITECTURE.md`/enunciado e registra a pendência de decisão de produto.
