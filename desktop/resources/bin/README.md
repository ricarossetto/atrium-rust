# desktop/resources/bin

Pasta de recursos empacotados do aplicativo desktop.

O script `desktop/scripts/build-server.sh` compila o crate `atrium-server`
(`cargo build --release -p atrium-server` na raiz do workspace) e copia o
binário para cá como `atrium-server` (Unix) ou `atrium-server.exe` (Windows).
O `tauri.conf.json` mapeia esta pasta para `bin/` em `resource_dir` e o shell
Rust (`src-tauri/src/lib.rs`) procura `bin/atrium-server(.exe)`.

Binários compilados não são versionados; só este arquivo de orientação fica no
repositório para que o caminho de recursos exista em uma cópia limpa.
