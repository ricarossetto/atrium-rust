# atrium-ui — interface Rust/WASM

Escopo **Basic** do ATRIUM: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos, Cálculos e Integrações/Fontes.

- A lógica de view model/estado deve compilar e ser testada no host (`cargo test -p atrium-ui`).
- O código de DOM/WebAssembly é condicionado a `target_arch = "wasm32"`.
- Build WASM (no Colab ou máquina com toolchain): `rustup target add wasm32-unknown-unknown`, depois `cargo check -p atrium-ui --target wasm32-unknown-unknown`.
- Direção visual obrigatória: `Atrium-Senda/docs/ui-v2/VISUAL_IMPLEMENTATION_GUIDE.md` e `Atrium-Senda/specs/ui-mode.md` (editorial jurídico, tokens semânticos, SVG próprio, sem emojis, light/dark, responsivo, foco visível).
- Nenhuma regra de permissão, prazo ou persistência é duplicada no cliente; o backend é autoridade e falhas/409 nunca viram sucesso fictício.
