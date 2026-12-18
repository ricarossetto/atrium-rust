# atrium-ui — interface Rust/WASM do ATRIUM (escopo Basic)

Interface do ATRIUM em Rust para `wasm32-unknown-unknown`, sem Node e sem JavaScript próprio no produto. O escopo **Basic** cobre as oito telas: Dashboard, Processos, Publicações, Tarefas (Lista e Kanban), Agenda, Contatos, Cálculos e Integrações/Fontes.

## Stack escolhida

**`wasm-bindgen` + `web-sys` puro, com renderização pura `App -> HTML`.**

- O estado (`App`) e os modelos vivem no host e são testados com `cargo test -p atrium-ui`; a renderização é uma função pura (`render::render_app`) que devolve o HTML completo do shell e da tela ativa.
- O código de DOM, `fetch` e listeners existe somente em `src/wasm.rs` sob `#[cfg(target_arch = "wasm32")]`, usando `wasm-bindgen`, `js-sys`, `wasm-bindgen-futures` e `web-sys`.
- Não foi adotado framework de componentes (Leptos/Yew/Dioxus): o escopo é entregue com menos dependências, sem proc macros extras de UI e com testes de estado/renderização no host sem DOM. A delegação de eventos usa `data-action`, `data-input`, `data-change` e `data-form`.
- Dependências são pure Rust (`serde`, `serde_json`, `wasm-bindgen`, `js-sys`, `web-sys`, `wasm-bindgen-futures`); não há crates que exijam compilador C.

## Arquitetura

| Arquivo | Papel |
|---|---|
| `src/model.rs` | Entidades (processo, publicação, tarefa, agenda, contato, fonte, cálculo), formatação pt-BR/CNJ/moeda/data, cálculo demonstrativo em centavos e dados sintéticos. |
| `src/state.rs` | Store único `App`, fluxo unidirecional, filtros/busca, privacidade da demonstração, tema/densidade locais, 409/erro/401 e sondagem da API. |
| `src/render.rs` | Função pura `render_app(&App) -> String` com shell V2 e as 8 telas; escape HTML em todo texto dinâmico; ícones do sprite próprio; nenhuma regra de permissão/prazo/persistência duplicada. |
| `src/api.rs` | DTOs e parsing de `/api/health`, `/api/auth/status` e resumo de `/api/state`; mapeamento honesto de 401/403/409/5xx. |
| `src/wasm.rs` | Entrada `#[wasm_bindgen(start)]`, aplicação do HTML em `#app`, restauração de foco/cursor, tema em `localStorage` (`atrium_theme`) e sondagem `fetch` somente leitura. |
| `index.html` | Documento estático com `lang="pt-BR"`, viewport mobile, sprite SVG inline e links Trunk. |
| `styles.css` | Tokens semânticos V2 (`--v2-color-*`, `--v2-*`) light/dark, shell, primitivas, telas, responsivo 390 → desktop, foco visível e alvos ≥ 44px no mobile. |
| `assets/icons.svg` | Cópia do sprite próprio para referência/serviço estático. |
| `assets/fonts/` | Fontes locais WOFF2 Inter (400/500/600) e Playfair Display (500/600), OFL, sem CDN. |
| `Trunk.toml` / `build-wasm.sh` | Build WASM via Trunk ou via `wasm-bindgen-cli`. |

### Dados e autoridade

- Todos os dados exibidos são **sintéticos de demonstração** (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`, sufixo `.test`). Nenhum dado real ou segredo é usado.
- O tema (`atrium_theme`) e a densidade Basic são preferências locais de apresentação; não disparam `Store`, request ou gravação.
- No wasm, `start()` sonda em sequência somente `GET /api/health`, `GET /api/auth/status` e `GET /api/state`:
  - backend inacessível em `/api/health` → modo demonstração identificado com o motivo;
  - `ok=false`, 5xx, corpo inválido, 401/403 ou 409 → erro/conflito exibido em banner durável (nunca sucesso);
  - backend saudável e autenticado → resumo do envelope de estado é exibido em Integrações, deixando explícito que as telas operacionais desta entrega continuam com dados sintéticos e que a interface não grava no servidor.
- Nenhuma mutação (`POST`/CSRF)/persistência é duplicada no cliente: o backend é a autoridade. Ações de tratamento/leitura/kanban no protótipo são locais de demonstração e avisam isso.
- Publicação particular de terceiros nunca aparece; segredo de justiça mascara nomes na exibição e na busca; leitura (`Lida`/`Não lida`) é distinta de tratamento (`Não tratada`/`Em revisão`/`Tratada`/`Descartada`); nenhum prazo é inferido de texto.

## Telas e estados

- **Dashboard**: métricas (não tratadas, não lidas, tarefas abertas, próximo compromisso) e fila “Precisa de atenção”.
- **Processos**: busca, tabela com scroll local, detalhe com movimentos e máscara de segredo.
- **Publicações**: busca, filtros por tratamento/leitura, lista e detalhe com ações de leitura e tratamento, selos de particular/segredo.
- **Tarefas**: busca, alternância Lista/Kanban, mudança de situação por select (lista) ou botões (Kanban — alternativa acessível ao arraste).
- **Agenda**: busca e lista de compromissos com data declarada em pt-BR.
- **Contatos**: busca, filtro por papel com contagens e cartões com e-mail/telefone sintéticos.
- **Cálculos**: formulário declaratório em centavos (sem ponto flutuante), resultado resumido com memória ou erro de validação junto ao formulário.
- **Integrações e fontes**: cartão da API com saúde/sessão/estado da sondagem, botão “Verificar API novamente”, pré-visualização local de 409 e fontes somente leitura.
- Estados: carregando a API (`aria-busy`), vazio por recorte, erro, conflito 409, sessão não autenticada, aviso durável dispensável. Empty/erro/409 nunca são mascarados como sucesso.
- Shell: sidebar no desktop, drawer com scrim e botão “Mais” até 860px, navegação inferior (Hoje, Tarefas, Publicações, Agenda, Mais), skip-link, chip `Basic`, alternância de tema claro/escuro, ícones SVG próprios sem emojis, foco visível e `prefers-reduced-motion`.

## Comandos

```sh
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

# Testes no host (lógica, view models, renderização das 8 telas)
cargo test -p atrium-ui

# Lint
cargo clippy -p atrium-ui --all-targets -- -D warnings

# Formatação
cargo fmt --all

# Checagem wasm32 (host + alvo)
cargo check -p atrium-ui --target wasm32-unknown-unknown
```

Observação sobre a VPS: o alvo `wasm32` não usa linker C no `check`, mas o Cargo compila scripts de build/proc macros para o host. Se o linker global configurado em `~/.cargo/config.toml` falhar nesses scripts (ex.: wrapper `rust-lld-cc` recebendo `-fuse-ld=lld`), use um linker compatível local para o alvo host, por exemplo `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=<script-compat> cargo check -p atrium-ui --target wasm32-unknown-unknown`, sem alterar o crate.

### Build WASM

Via Trunk (preferido):

```sh
cargo install trunk
cd crates/atrium-ui
trunk build --release        # gera dist/
trunk serve                  # desenvolvimento
```

Ou via script com `wasm-bindgen-cli` (sem Node):

```sh
cargo install wasm-bindgen-cli --version 0.2.130
cd crates/atrium-ui
./build-wasm.sh              # cargo build wasm32 + wasm-bindgen --target web + cópia de index/styles/assets
```

Se nenhuma ferramenta estiver instalada, `./build-wasm.sh` apenas informa os comandos e sai sem mascarar sucesso. O build final também pode ser feito no Colab.

## Testes

- `src/*.rs` trazem testes unitários de modelos, estado, API e renderização.
- `tests/basic_scope.rs` cobre as 8 telas, navegação, filtros, privacidade/segredo, leitura x tratamento, cálculo válido/inválido, 401/403/409/5xx, sondagem da API e integridade de `index.html`/`assets/icons.svg` (sprite cobre todos os ícones usados, um `h1` por tela, sem script externo).
- Testes de DOM/navegador real não são executados nesta VPS sem Trunk/browser; validação visual em navegador permanece pendente e está registrada no relatório da entrega.

## Lacunas conhecidas

- As telas operacionais ainda não consomem as coleções de `/api/state`; a sondagem valida saúde/sessão e resume contagens do envelope, mantendo dados sintéticos identificados.
- Não há escrita no backend (tratamento/leitura/tarefa são locais da demonstração); quando o `atrium-server` expuser os endpoints de mutação com CSRF/revisão, a UI deverá chamá-los sem duplicar regra de negócio.
- Validação visual em navegador real (prints/leituras de imagem, contraste medido) e build WASM final com Trunk/wasm-bindgen ficam para ambiente com as ferramentas instaladas (Colab).
