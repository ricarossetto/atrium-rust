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

## Dependências Rust

O projeto usa pacotes públicos do registro crates.io, sob licenças
permissivas e sem código-fonte de terceiros copiado para o repositório. A lista
completa e as versões exatas estão em `Cargo.lock`. Principais dependências de
cálculo e de integração judicial:

- `crates/atrium-calculos`: `base64` (`0.23.1`, MIT OR Apache-2.0), `calamine`
  (`0.41.0`, MIT), `chrono` (`0.4.46`, MIT OR Apache-2.0), `flate2` (`1.1.11`,
  MIT OR Apache-2.0), `lopdf` (`0.42.0`, MIT, compilado sem a feature `rayon`),
  `pdf-extract` (`0.12.1`, MIT), `quick-xml` (`0.31.0`, MIT) e `zip` (`9.10.1`,
  MIT, com `default-features = false` e `features = ["deflate-flate2-zlib-rs"]`;
  o `calamine` ativa transitivamente `zip/deflate`, que traz `zopfli` `0.8.4`,
  Apache-2.0, apenas no workspace raiz — `atrium-installer` e `desktop/src-tauri`
  não dependem de `zopfli`).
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

São próprias, em Rust puro, as implementações de SHA-256 para memoriais
(`crates/atrium-calculos/src/sha256.rs`), do leitor `otpauth-migration://`
(`crates/atrium-security/src/otpauth_migration.rs`) e do suporte a PKCS#12 em BER
(`crates/atrium-judicial/src/a1.rs`).

Para gerar e ler QR Code, `crates/atrium-ui` usa:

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
`crossbeam-epoch` ou `either`. No `Cargo.lock` completo (365 pacotes), `aws-lc-sys`, `openssl-sys`,
`rayon`, `rayon-core`, `crossbeam-deque`, `crossbeam-epoch` e `either` estão ausentes;
`cc` (`1.2.8`) e `ring` (`0.17.14`) constam apenas como entradas opcionais/de
alvo inativas (`iana-time-zone-haiku` e a feature opcional `ring` de
`rustls-webpki`).

### Dependência transitiva sob Apache License 2.0 (`zopfli`)

- Pacote: `zopfli` (`0.8.4`, licença `Apache-2.0`, https://github.com/zopfli-rs/zopfli),
  incluído transitivamente no workspace raiz via `calamine` `0.41.0` -> `zip` `9.10.1`
  (`deflate` / `deflate-zopfli`). Ausente em `atrium-installer` isolado e em
  `desktop/src-tauri/Cargo.lock`.
- Aviso de direitos autorais e atribuição preservados do pacote de origem
  (`COPYING` e `CONTRIBUTORS`):
  - `Copyright 2011 Google Inc.` (algoritmo Zopfli original)
  - Reimplementação em Rust pelos contribuidores de `zopfli-rs`:

```
zopfli-rs contributors. List available at:
https://github.com/zopfli-rs/zopfli/graphs/contributors?type=c

The original Zopfli C code by Google, translated to Rust by the zopfli-rs
contributors, was brought to you by:

Mark Adler
Jyrki Alakuijala
Frédéric Kayser
Jeffrey Lim
Daniel Reed
Huzaifa Sidhpurwala
Péter Szabó
Lode Vandevenne
Derek Buitenhuis
```

#### Texto integral da Apache License 2.0

```
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright 2011 Google Inc.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

## Licença do produto

- O ATRIUM Senda é distribuído com código-fonte disponível sob a **FSL-1.1 —
  ATRIUM Senda Edition**, sem conversão futura para outra licença. O texto que
  vale é o do arquivo `LICENSE`, na raiz.
