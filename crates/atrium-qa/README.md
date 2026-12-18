# atrium-qa

Infraestrutura de QA do workspace `atrium-rust`: testes de propriedades com
[`proptest`](https://docs.rs/proptest), um harness de fuzz determinístico (sem
`libfuzzer`) e microbenchmarks com `std::time::Instant` (sem `criterion`).

Este crate **complementa** os testes de cada crate; ele não substitui a suíte
unitária/de integração de `atrium-security` e `atrium-server`. Somente APIs
públicas são usadas e todas as entradas são sintéticas.

## Estado atual

Nesta rodada a `main` já tem `atrium-security` e `atrium-server` integrados.
Os crates `atrium-core`, `atrium-calculos`, `atrium-judicial` e `atrium-ui`
ainda não estão na `main`; quando forem integrados, merge/privacidade, parsers
judiciais e cálculos entram em uma rodada futura de propriedades, fuzz e
benchmarks.

## Comandos

```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

# Testes de propriedades/invariantes (proptest + fixtures sintéticas)
cargo test -p atrium-qa --locked

# Fuzz determinístico: 1.000 iterações com a seed 1
cargo run --locked -p atrium-qa --bin qa-fuzz -- --iterations 1000 --seed 1

# Outras seeds são reproduzíveis: a mesma seed repete a mesma sequência
cargo run -p atrium-qa --bin qa-fuzz -- --iterations 500 --seed 42

# Benchmarks: amostra curta em tabela legível ou em JSON
cargo run -p atrium-qa --bin qa-bench -- --small
cargo run -p atrium-qa --bin qa-bench -- --iterations 1000 --warmup 50 --json

# Para tempos representativos de criptografia, compile com otimização
cargo run --release -p atrium-qa --bin qa-bench -- --small
```

Também faz parte da CI do workspace:

```bash
cargo fmt --all -- --check
cargo clippy -p atrium-qa --all-targets -- -D warnings
bash scripts/ci.sh --fast
```

## Cobertura

### `atrium-security`

| Área | Propriedade verificada |
|---|---|
| AES-256-GCM | roundtrip de bytes arbitrários; adulteração de ciphertext/tag sempre falha; chave errada sempre falha; nonce único no lote e nonce explícito determinístico |
| Envelopes | `StateEnvelope` preserva revisão/updatedAt, sobrevive a JSON, recusa versão/algoritmo divergentes e adulteração; envelope legado sem `revision` cai em `updatedAt`; `AesGcmPayload` faz roundtrip |
| Tokens | tamanho exato `ceil(8n/6)`, alfabeto base64url sem padding, decodificação devolve `n` bytes e unicidade com entropia suficiente |
| Revisão/ETag | `Revision` de 18 bytes/24 caracteres, re-parse estável, padding recusado; ETag cotada de 32 hex, forte/fraca, escopada ao principal e à revisão; tabela verdade de `check_expected_revision*` |
| TOTP | vetores RFC 4226; janela ±1 passo; anti-replay monotônico (`TotpReplayGuard`) com persistência em JSON |
| Recuperação | hash HMAC determinístico por salt, salt de 16 bytes obrigatório, formato `DDDDD-DDDDD`, consumo único e normalização de espaços |
| Throttle | nunca bloqueia antes do limite de cada balde; bloqueio respeita janela; backoff dobra até o teto; hidratação/gravação preserva campos de `security.json`; poda de entradas vencidas |
| scrypt | perfil reduzido determinístico (poucas amostras) + **uma** amostra do perfil real `SENDA_PASSWORD` (hash/verify), sem enfraquecer a produção |
| Política de senha | espelho das regras do Senda (10–128 unidades UTF-16, ao menos 3 grupos) |
| Lock de instância | hash de caminho determinístico, normalização lexical e caminhos `lock`/`takeover` coerentes |

### `atrium-server`

| Área | Propriedade verificada |
|---|---|
| Estáticos | caminhos adversariais (`..`, `%2e`, `%2f`, backslash, NUL, pontos, segmentos ocultos, extensões sensíveis, caminhos longos) nunca resolvem para fora da raiz, nunca servem conteúdo privado e nunca entram em pânico; links simbólicos de escape/vazamento são negados (Unix) |
| Decodificação | `decode_static_path` nunca entra em pânico e é idempotente quando aceita; `normalize_route` remove barras/backslash e é idempotente |
| Schema | `schemaVersion`/`dataVersion` ≤ 12 aceitos; > 12 vira `FutureSchema` |
| HTTP | schema futuro responde 422 `FUTURE_SCHEMA` (sem gravar); schema 12 responde 200; revisão divergente e `If-Match` errado respondem 409 `REVISION_CONFLICT`; estado não-objeto responde 400; sessão ausente 401 e CSRF ausente/errado 403; `ETag`/`If-None-Match` respondem 304 (forte e `W/`) só para o mesmo principal |
| Config | parsing de `ATRIUM_*` e aliases históricos do Senda, precedência, padrões e recusa de host/porta inválidos (em processo de teste isolado) |

## Fuzz determinístico (`qa-fuzz`)

Sem `libfuzzer`/AFL: um RNG SplitMix64 reproduzível gera as entradas e as
mutações. Cada iteração cai em uma das três seções:

1. **aes-gcm/json** — roundtrip, determinismo de nonce explícito, unicidade de
   nonce de produção, mutação de um byte em `iv`/`tag`/`ciphertext`, chave
   errada, campos inválidos e parsing/decrypt de envelopes JSON arbitrários
   (`AesGcmPayload`, `StateEnvelope`, `LegacyTenantStateEnvelope`,
   `VersionedEnvelope`, `EncryptedBackup`) sem pânico;
2. **static-path** — resolução de estáticos com caminhos adversariais contra a
   árvore sintética, conferindo raiz/allowlist/conteúdo privado;
3. **tokens-schema** — revisão/ETag/base64url e validação de schema.

Em falha (ou pânico) o harness imprime seed, iteração, seção, entrada e motivo,
e sai com código diferente de zero. O resumo final traz a contagem por seção.
1.000 iterações rodam em cerca de 1 segundo nesta máquina.

## Benchmarks (`qa-bench`)

Microbenchmarks com aquecimento e iterações configuráveis:
AES-256-GCM 1 KiB/64 KiB (encrypt/decrypt), SHA-256, token base64url,
`Revision` (gerar/parse), ETag, TOTP verify, hash/consumo de código de
recuperação, throttle (registrar + checar), resolução de estáticos
(permitido e travessia negada) e validação de schema. Saída em tabela legível
ou `--json`; sem rede.

Números do perfil `dev` (debug, sem otimização) não representam a produção —
use `--release` para criptografia. Os resultados observados são registrados no
relatório da frente (`<workspace>/entregas/atrium-rust/QA-RELATORIO.md`).

## Estrutura

```text
crates/atrium-qa/
├── Cargo.toml
├── README.md
├── src/
│   ├── lib.rs            # geradores, fixture e tipos de apoio
│   ├── rng.rs            # SplitMix64 determinístico
│   ├── corpus.rs         # caminhos/envelopes/schema sintéticos adversariais
│   ├── static_fixture.rs  # árvore de estáticos + invariantes de resolução
│   └── bin/
│       ├── qa-fuzz.rs
│       └── qa-bench.rs
└── tests/
    ├── security_props.rs # proptest/invariantes de atrium-security
    ├── server_props.rs   # proptest/invariantes de atrium-server
    ├── server_config.rs  # parsing de ambiente (processo isolado)
    └── http_contract.rs  # contrato HTTP com portas em memória
```

## Limites e lacunas

- Só cobre os crates já integrados na `main`; `atrium-core`, `atrium-calculos`,
  `atrium-judicial` e `atrium-ui` ficam para a rodada em que forem integrados
  (merge/privacidade, parsers judiciais, cálculos decimais e UI WASM).
- O fuzz é determinístico e baseado em invariantes, não em cobertura de código;
  `libfuzzer`/AFL e `cargo-fuzz` continuam opcionais para uma rodada futura.
- Sem oráculo JavaScript: os vetores de referência vêm dos testes/docs do
  próprio workspace; comparação direta com o Senda fica para quando o Node for
  aceitável no CI (hoje o produto é Rust puro).
- Benchmarks usam `std::time::Instant` (resolução de nanossegundos, mas ruído de
  máquina compartilhada); não substituem medições estatísticas do `criterion`.
- `scrypt` no perfil real é caro em debug: os testes usam perfil reduzido para
  as propriedades e uma única amostra do perfil de produção.
- A execução longa opcional no Colab segue o protocolo de `docs/COLAB.md`; o
  fuzz e os benchmarks são rápidos o suficiente para rodar localmente.
