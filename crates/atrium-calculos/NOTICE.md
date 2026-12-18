# Proveniência e licenças — crate `atrium-calculos`

Este arquivo registra a origem dos dados e do oráculo usados pelo crate. O
`NOTICE.md` da raiz do workspace mantém o registro global do projeto.

## Tabelas oficiais embutidas (`src/dados.rs`)

- **INPC mensal (SGS/BCB 188)** e **IGP-DI mensal (SGS/BCB 190)** — dados
  públicos do IBGE/FGV divulgados pelo BCB; fonte e data de extração registradas
  nas constantes `INPC_FONTE` e `IGPDI_FONTE`.
- **IPC-R (1994-07 a 1995-06)** — série histórica do IBGE (agregado 86),
  proveniência e SHA-256 registrados em `IPCR_FONTE`.
- **Tetos de contribuição** — planilha RMI-PREV (JFRS/TRF4, 11/2019-c) e
  Portarias Interministeriais MPS/MF de 2020 a 2026; fonte em `TETOS_FONTE`.
- **Salário mínimo histórico** — série oficial conferida com leis e decretos;
  fonte em `SALARIO_MINIMO_FONTE`.
- As tabelas fiscais de 2026 (`src/tabelas.rs`) reproduzem a Portaria
  Interministerial MPS/MF 13/2026, a Lei 15.191/2025, a Lei 15.270/2025 e as
  tabelas do IRPF 2026.
- Os arquivos foram portados de `lib/calc/dados/*.mjs` e `lib/calc/tabelas.mjs`
  do ATRIUM Senda (main `d1b2aa7`, v3.5.1), mesma titularidade do projeto;
  os números são fatos oficiais públicos e as fontes textuais acompanham cada
  constante.

## Oráculo sintético LC 142

`tests/fixtures/lc142-rust-oracle.json` contém 34 cenários inteiramente
sintéticos e fictícios (sem dado de segurado), gerados pelo motor de referência
do projeto público `previdenciar.io`, commit
`8ec45ec2501418ec62193d053a63f96caa4b05c3` (tag `v0.8.3-beta.1`), licenciado
sob MIT. O texto integral da licença MIT está em `NOTICE.md` na raiz do
workspace. O oráculo foi copiado do Senda (`tests/fixtures/lc142-rust-oracle.json`)
para permitir a paridade 34/34 offline.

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


## Referência textual CaniveteMEI/tabelas-mei-clt

A constante de fontes da vigência fiscal de 2026 em `src/tabelas.rs` cita
`CaniveteMEI/tabelas-mei-clt (MIT)` apenas como referência funcional cruzada,
texto preservado do Senda; os valores das tabelas fiscais vêm das leis,
portarias e tabelas oficiais listadas ao lado. Nenhuma tabela ou trecho
substancial foi copiado dessa origem. Se uma frente futura passar a derivar
dados dela, o texto integral da licença MIT aplicável deverá ser incluído aqui.

## Dependências

Todas pure Rust, sem `cc`, `openssl-sys`, `ring` ou compilador C: `num-bigint`,
`num-traits`, `regex`, `serde`, `serde_json`, `thiserror`, `time`,
`unicode-normalization`; testes com `proptest`.
