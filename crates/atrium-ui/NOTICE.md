# Avisos e proveniência — `atrium-ui`

Este crate pertence ao projeto ATRIUM (licença FSL-1.1 — ATRIUM Senda Edition, no
arquivo `LICENSE` da raiz) e
contém os seguintes materiais de terceiros e do mesmo projeto:

## Fontes

- `assets/fonts/inter-400.woff2`, `inter-500.woff2`, `inter-600.woff2`
  - **Inter** — Copyright 2020 The Inter Project Authors (https://github.com/rsms/inter).
  - Licença: SIL Open Font License 1.1 — texto integral em
    `assets/fonts/OFL-Inter.txt`.
  - Origem local: copiados de `Atrium-Senda/assets/fonts/` (mesmo projeto), sem
    modificação.
- `assets/fonts/playfair-500.woff2`, `playfair-600.woff2`
  - **Playfair Display** — Copyright 2017 The Playfair Display Project Authors
    (https://github.com/clauseggers/Playfair-Display), com Reserved Font Name
    "Playfair Display".
  - Licença: SIL Open Font License 1.1 — texto integral em
    `assets/fonts/OFL-PlayfairDisplay.txt`.
  - Origem local: copiados de `Atrium-Senda/assets/fonts/` (mesmo projeto), sem
    modificação.

## Ícones

- `assets/icons.svg` e o sprite embutido em `index.html` derivam do sprite
  `Atrium-Senda/assets/icons/atrium-ui-icons.svg` (mesmo projeto). São 32
  símbolos: 28 derivados do material do Senda e 4 desenhados para este crate
  (`atrium-icon-emblem`, `atrium-icon-login`, `atrium-icon-logout` e
  `atrium-icon-shield`). São SVG próprio do produto, sem bibliotecas de ícones
  externas e sem emojis.
- `assets/favicon.ico` e `assets/favicon.svg` derivam de
  `Atrium-Senda/assets/icons/favicon.{ico,svg}` (mesmo projeto), copiados sem
  alteração para evitar 404 em `/favicon.ico` no carregamento da aplicação.

## Dados

Todos os dados de demonstração são sintéticos (`Advogada Teste`,
`Cliente Teste`, `teste@example.test`, `OAB/RS 000000`, telefones fictícios).
Nenhum dado real, credencial, certificado ou segredo é incluído neste crate.
