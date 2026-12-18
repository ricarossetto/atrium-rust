# NOTICE — componentes, fontes e licenças de terceiros

Este arquivo registra a proveniência de material de terceiros assimilado ao ATRIUM.
Ele não substitui `LICENSE` (licença do produto) nem autoriza uso de material
proprietário.

## previdenciar.io — perfil LC 142/2013 de grau constante

- Origem pública: https://github.com/ricarossetto/previdenciar.io
- Commit fixado: `8ec45ec2501418ec62193d053a63f96caa4b05c3` (tag `v0.8.3-beta.1`)
- Licença: MIT (texto integral abaixo)
- O que foi assimilado neste repositório:
  - o **contrato matemático** do perfil `lc142-constant-grade-v1`
    (grau constante, 30/360 inclusivo com união de sobreposições, dias por
    competência, PBC desde 07/1994 até o mês anterior à DIB, correção
    IPC-r/INPC/IGP-DI/INPC-INSS, descarte de 20% com parte inteira,
    carência por competências distintas e RMI de 100% limitada a piso/teto);
  - os **códigos de bloqueio** e a semântica de envelope
    (`blocked` com `data: null` / `experimental` com `native_result`);
  - o **oráculo sintético** de 34 cenários, copiado para
    `crates/atrium-calculos/tests/fixtures/lc142-rust-oracle.json`, gerado pelo
    motor Rust do commit acima. Os 34 casos são inteiramente fictícios e não
    contêm dado de segurado.
- O que **não** foi copiado: código Rust, React/TypeScript, shell Tauri, tema,
  assets visuais, esquema de persistência DPAPI, dados de casos privados,
  credenciais e nomes proprietários.
- O port em Rust do oráculo/perfil LC 142 vive em `crates/atrium-calculos` e é
  verificado contra o fixture sintético por teste (`lc142_oracle`).

O perfil é **convenção comparativa versionada**, não regra universal de cálculo
previdenciário e não certifica concessão, deficiência, carência jurídica ou
direito adquirido.

### Texto da licença MIT da origem

```
MIT License

Copyright (c) 2026 previdenciar.io contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```


## Fontes (UI WASM)

- **Inter** (Inter Project Authors, 2020, https://github.com/rsms/inter) e
  **Playfair Display** (Playfair Display Project Authors, 2017, https://github.com/clauseggers/Playfair-Display;
  Reserved Font Name "Playfair Display").
- Licença: SIL Open Font License 1.1. Textos integrais versionados em
  `crates/atrium-ui/assets/fonts/OFL-Inter.txt` e
  `crates/atrium-ui/assets/fonts/OFL-PlayfairDisplay.txt`.
- Arquivos: `crates/atrium-ui/assets/fonts/*.woff2` (copiados de
  `Atrium-Senda/assets/fonts/`, mesmo projeto, sem modificação).
- Detalhes: `crates/atrium-ui/NOTICE.md`.

## Ícones e tela local (UI/desktop)

- Sprite/ícones da UI: `crates/atrium-ui/assets/icons.svg` contém 32 símbolos,
  sendo 28 derivados de `Atrium-Senda/assets/icons/atrium-ui-icons.svg` (mesmo
  projeto) e 4 próprios do crate UI: `atrium-icon-emblem`, `atrium-icon-login`,
  `atrium-icon-logout` e `atrium-icon-shield`. Sem bibliotecas de ícones
  externas. Detalhes: `crates/atrium-ui/NOTICE.md`.
- Favicons da UI: `crates/atrium-ui/assets/favicon.ico` e `favicon.svg` são
  cópias sem alteração de `Atrium-Senda/assets/icons/favicon.ico` e
  `favicon.svg` (mesmo projeto). Detalhes: `crates/atrium-ui/NOTICE.md`.
- Ícones desktop: `desktop/src-tauri/icons/*` copiados de
  `Atrium-Senda/desktop/src-tauri/icons/` (mesmo projeto ATRIUM, arquivos
  idênticos verificados por comparação byte a byte segundo `desktop/NOTICE.md`).
- Tela local desktop (`desktop/www/*`) e guardas de processo (`process_guard.rs`,
  `startup.rs`) adaptados da casca do Senda para o binário `atrium-server`, sem
  Node e sem dados reais. Detalhes: `desktop/NOTICE.md`.

## Licença do produto

- O ATRIUM Senda e este port `atrium-rust` são licenciados sob
  **Functional Source License 1.1 (FSL-1.1-ALv2)**. Ver `LICENSE` na raiz.
