# desktop — casca Tauri 2

Casca desktop do atrium-rust, adaptada de `Atrium-Senda/desktop/src-tauri` como referência (Tauri 2, single-instance, shell, updater, notificações). Fica **fora do workspace Cargo** (`exclude = ["desktop"]` em `Cargo.toml`) para não pesar o CI básico; o build é validado no Colab quando as bibliotecas de sistema do Tauri estiverem disponíveis.

- Build típico: `cd desktop && cargo build --release` (requer `webkit2gtk-4.1`, `libayatana-appindicator3-dev`, `librsvg2-dev` etc.).
- Aponta para o binário/servidor local do ATRIUM Rust e para a UI WASM em `crates/atrium-ui`.
- Sem dados reais, sem credenciais, sem ícones ou branding de terceiros.
