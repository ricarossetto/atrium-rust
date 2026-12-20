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

## Dependências adicionais de pacotes Rust (Ondas 1 a 5)

As entregas das Ondas 1 e 2 adicionaram apenas pacotes Rust públicos do
registro crates.io (todos sob licenças permissivas MIT ou Apache-2.0, sem
código-fonte de terceiros copiado para o repositório e conferidos contra
`Cargo.lock`):

- `crates/atrium-calculos`: `base64` (`0.23.1`, MIT OR Apache-2.0), `calamine`
  (`0.24.0`, MIT), `chrono` (`0.4.46`, MIT OR Apache-2.0), `flate2` (`1.1.11`,
  MIT OR Apache-2.0), `lopdf` (`0.42.0`, MIT, compilado sem a feature `rayon`),
  `pdf-extract` (`0.12.1`, MIT), `quick-xml` (`0.31.0`, MIT) e `zip` (`0.6.6`,
  MIT).
- `crates/atrium-judicial`: `x509-cert` (`0.3.2`, Apache-2.0 OR MIT), `der`
  (`0.8.3`, Apache-2.0 OR MIT), `pkcs12` (`0.2.0-rc.0`, Apache-2.0 OR MIT),
  `pkcs5` (`0.8.1`, Apache-2.0 OR MIT), `cbc` (`0.2.1`, MIT OR Apache-2.0),
  `des` (`0.9.0`, MIT OR Apache-2.0), `rc2` (`0.9.0`, MIT OR Apache-2.0),
  `hmac` (`0.13.0`, MIT OR Apache-2.0), `sha1` (`0.11.0`, MIT OR Apache-2.0),
  `sha2` (`0.11.3`, MIT OR Apache-2.0) e `zeroize` (`1.9.2`, Apache-2.0 OR
  MIT). Em `[dev-dependencies]` (apenas testes): `p12-keystore` (`0.4.3`,
  MIT/Apache-2.0), `p256` (`0.14.0`, Apache-2.0 OR MIT), `pkcs8` (`0.11.0`,
  Apache-2.0 OR MIT), `spki` (`0.8.1`, Apache-2.0 OR MIT) e `getrandom`
  (`0.4.4`, MIT OR Apache-2.0).

As entregas das **Ondas 3 a 5** (`main` `a7d0ac1`) **não adicionaram novas
dependências de terceiros** ao `Cargo.lock`: apenas arestas internas do
workspace (`atrium-calculos` em `atrium-server`; `atrium-security` e
`atrium-storage` em `atrium-cli`). As implementações de SHA-256 FIPS 180-4
(`crates/atrium-calculos/src/sha256.rs`), decodificador protobuf
`otpauth-migration://` (`crates/atrium-security/src/otpauth_migration.rs`) e
suporte BER PKCS#12 RFC 7292 (`crates/atrium-judicial/src/a1.rs`) são próprias
em pure Rust.

A entrega **Item 99** (`atrium-ui` — leitor QR pure-Rust/WASM e QR SVG no
setup 2FA) adicionou apenas pacotes pure-Rust do registro crates.io em
`crates/atrium-ui` (conferidos contra `Cargo.lock` e `cargo tree -p atrium-ui`,
sem crate `image`, sem `rayon` e sem dependências C):

- `qrcodegen` (`1.8.0`, MIT, zero dependências, `#![forbid(unsafe_code)]`) —
  geração SVG inline do QR Code no setup 2FA.
- `rqrr` (`0.11.0`, `(MIT OR Apache-2.0) AND ISC`, compilado com
  `default-features = false`, sem a feature `img`/`image`) — decodificação local
  de QR Code em host e `wasm32-unknown-unknown`. Transitivas ativas: `g2p`
  (`1.2.2`, MIT/Apache-2.0), `g2gen` (`1.2.2`, MIT/Apache-2.0, proc-macro),
  `g2poly` (`1.2.2`, MIT/Apache-2.0), `lru` (`0.18.5`, MIT) e `foldhash`
  (`0.2.0`, Zlib, via `hashbrown` `0.17.2`).

Na árvore normal Linux (`cargo tree --workspace --locked -e normal --target
x86_64-unknown-linux-gnu`), não há presença ativa de `cc`, `ring`,
`aws-lc-sys`, `openssl-sys`, `rayon`, `rayon-core`, `crossbeam-deque`,
`crossbeam-epoch` ou `either`. No `Cargo.lock` completo (355 pacotes) — incluindo o crate interno
`atrium-installer` adicionado no Item 124 sem novas dependências externas na
Fase 2 —, `aws-lc-sys`, `openssl-sys`, `rayon`, `rayon-core`, `crossbeam-deque`, `crossbeam-epoch` e `either` estão ausentes;
`cc` (`1.2.8`) e `ring` (`0.17.14`) constam apenas como entradas opcionais/de
alvo inativas (`iana-time-zone-haiku` e a feature opcional `ring` de
`rustls-webpki`).

## Licença do produto

- O ATRIUM Senda e este port `atrium-rust` são licenciados sob
  **Functional Source License 1.1 (FSL-1.1-ALv2)**. Ver `LICENSE` na raiz.
