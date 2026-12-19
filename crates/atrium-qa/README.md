# atrium-qa

Infraestrutura de QA do workspace `atrium-rust`: testes de propriedades com
[`proptest`](https://docs.rs/proptest), um harness de fuzz determinístico (sem
`libfuzzer`) e microbenchmarks com `std::time::Instant` (sem `criterion`).

Este crate **complementa** os testes de cada crate; ele não substitui a suíte
unitária/de integração dos crates cobertos. Somente APIs públicas são usadas e
todas as entradas são sintéticas (sem rede, sem dados reais e sem segredos).

## Estado atual

A `main` já integra `atrium-security`, `atrium-server`, `atrium-core`,
`atrium-storage`, `atrium-calculos`, `atrium-judicial` e `atrium-ui`. O
`atrium-qa` depende por path de todos eles e cobre, no host, propriedades de
merge/privacidade/busca, persistência/backup, aritmética decimal e calendário,
parsers judiciais e renderização da UI. A checagem WASM da UI continua em
`scripts/ci.sh` (`cargo check -p atrium-ui --target wasm32-unknown-unknown`).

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
cargo run --locked -p atrium-qa --bin qa-bench -- --small
cargo run --locked -p atrium-qa --bin qa-bench -- --iterations 20 --warmup 5 --json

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
| Cofre judicial (`judicial_credentials`) | selagem/abertura de cofre e registro único (`open_credential_record_for`), isolamento de `workspaceId`, adulteração de ciphertext/cabeçalho, rotação `reencrypt_credential_envelope`, redação de `Debug`/`Display`/`Serialize`, roundtrip e recusa estrita de `otpauth://` / `otpauth-migration://` (`vault_props.rs`) |
| Migração `otpauth-migration://` (`otpauth_migration`) | round-trip protobuf multi-conta com segredo/TOTP idênticos ao `otpauth://`, sigilo absoluto em `Debug`/`Display`/`Serialize` e erros (sem segredo base32, `data=` ou nome bruto), fuzz estrutural (varints 11+, wire types 3/4/6/7, campo 0, payloads `> MAX_MIGRATION_PAYLOAD_BYTES`, entradas `> MAX_MIGRATION_ENTRIES`, whitespace/controles em `data=`) e recusa estrita de HOTP/MD5/SHA256/8 dígitos (`security_migration_props.rs`) |

### `atrium-server`

| Área | Propriedade verificada |
|---|---|
| Estáticos | caminhos adversariais (`..`, `%2e`, `%2f`, backslash, NUL, pontos, segmentos ocultos, extensões sensíveis, caminhos longos) nunca resolvem para fora da raiz, nunca servem conteúdo privado e nunca entram em pânico; links simbólicos de escape/vazamento são negados (Unix) |
| Decodificação | `decode_static_path` nunca entra em pânico e é idempotente quando aceita; `normalize_route` remove barras/backslash e é idempotente |
| Schema | `schemaVersion`/`dataVersion` ≤ 12 aceitos; > 12 vira `FutureSchema` |
| HTTP | schema futuro responde 422 `FUTURE_SCHEMA` (sem gravar); schema 12 responde 200; revisão divergente e `If-Match` errado respondem 409 `REVISION_CONFLICT`; estado não-objeto responde 400; sessão ausente 401 e CSRF ausente/errado 403; `ETag`/`If-None-Match` respondem 304 (forte e `W/`) só para o mesmo principal |
| Cofre e diagnóstico | rotas `/api/judicial/credentials*` e `/api/judicial/collectors/diagnose` exigem sessão (401) e CSRF (403), gravam cofre cifrado em disco sem texto claro, verificam TOTP com anti-replay, executam diagnóstico em `dry_run: true` (sem rede externa) e interoperam com os parsers de `atrium-ui` (`server_ui_wave2_props.rs`); `Debug` de `UpsertCredentialInput` e `DiagnoseRequest` redige segredos |
| Config | parsing de `ATRIUM_*` e aliases históricos do Senda, precedência, padrões e recusa de host/porta inválidos (em processo de teste isolado) |

### `atrium-core`

| Área | Propriedade verificada |
|---|---|
| Sanitização | `sanitize_value`/`sanitize_state` nunca entram em pânico com JSON arbitrário, removem `__proto__`/`constructor`/`prototype` em qualquer profundidade e são idempotentes; teste explícito de array com 10.001 itens (corta em 10.000) e de profundidade 13/14 (vira `null`) |
| Validação | schema futuro (`> 12`) é `FutureSchema`; schema 0 normaliza para 1 e 1..12 é aceito; estado padrão schema 12 valida; chave perigosa aninhada é `Corrupted` |
| CNJ | vetores fixos independentes (`0001234-18.2024.8.21.0001` válido, DV trocado inválido), além do proptest: formatação preserva dígitos e é idempotente com 20 dígitos; números legados permanecem livres; descritor/validade coerentes |
| Privacidade | particular é visível só ao dono, nunca vira pendência de terceiros e processo particular bloqueia publicação de terceiro |
| Merge | `dedupe_publications` é idempotente e nunca funde particulares de donos diferentes |
| Busca | determinística; particular de outro dono não aparece; nome sob segredo não vaza (consulta completa nem parcial); material de credencial (`api_key`, `token`) não é indexado pelo fluxo real de `search_state` |
| Projeção multi-principal | `project_state_for_principal` gera saída sempre válida sob `validate_state`, determinística, sem vazamento de privado alheio/outra equipe/`captureSuppressed`/outro `workspaceId`/financeiro/segredos residuais (`projection_props.rs`); `merge_projected_write` preserva 100% dos registros ocultos (inclusive cálculos no teto `MAX_CALCULATIONS` e recusa fail-closed acima dele) e rejeita colisão de ID/CNJ (409), injeção financeira (403) e remoção de `audit` (403) |
| Tarefas e chave legada Wave 4 | `task_context_brief` mascara campos sensíveis sob `segredoJustica`/`nivelSigilo > 0` (`B-1`); `task_duplicate_review` isola tarefas privadas/workspaces, recusa fusão cruzada e mantém `scope`/`privateOwnerUserId`/`workspaceId` coerentes em `audit_entries` (`B-2`); `task_assignees` normaliza/deduplica sem pânico sob Unicode arbitrário; projeção da chave legada `"publications"` bloqueia `secretary`, privados alheios, outra equipe (`enforced`), cascata de processo/termo privado e formato malformado (`core_wave4_props.rs`) |

### `atrium-storage`

| Área | Propriedade verificada |
|---|---|
| Ciclo do store | instalação nova (`NEW_INSTALL`/`degraded`), gravação, `READY`, reabertura com a mesma revisão |
| Revisão otimista | revisão velha e revisão ausente conflitam (409) sem lost update |
| Cifra em disco | `app-state.json` (0600) não contém o texto em claro; chave errada vai a `RECOVERY_REQUIRED`/`FALHA_DESCRIPTOGRAFIA` sem apagar o original |
| Backup | criar, restaurar e recusar ciphertext/checksum/workspace adulterados sem alterar o estado vigente; estado inválido e schema futuro são recusados |
| Quarentena | JSON inválido e bytes não UTF-8 são preservados exatamente em `recovery/`; escrita fica bloqueada (423) |
| Schema futuro | `FUTURE_SCHEMA_ERROR` com `foundVersion`/`expectedVersion` e gravação bloqueada |

### `atrium-calculos`

| Área | Propriedade verificada |
|---|---|
| Decimal | parse/format roundtrip em 18 casas, formato brasileiro de 2 casas volta ao arredondado, parsing arbitrário nunca panica, aritmética exata de dinheiro e divisão por zero tipada |
| Calendário | todas as funções públicas com strings arbitrárias nunca panicam; datas bissextas, mês anterior/seguinte e duração 30/360 conhecidas |
| Fator previdenciário | alfa 0,31 homem / 0,26 mulher; mulher 60a/360m/Es24 => `0.5454`; tempo efetivo igual ao tempo (sem +5 anos); combinações inválidas são erro |
| Cível/LC142 | smoke de não pânico e determinismo com casos sintéticos (válidos e inválidos); `build_previdenciario_calculation` e `calculate_case` (LC 142) determinísticos e sempre com `legal_validation_performed = false`; `coeficiente_progressivo` monotônico |
| PDF/XLSX/Fábrica/CNIS | `extrair_texto_pdf_base64*`, `analisar_pdf_cnis_base64*`, `avaliar_qualidade_texto`, `matriz_de_base64`, `parse_cnis_xlsx_base64` (ZIP STORED sintético em Rust puro), `read_fabrica_envelope`, `describe_fabrica_error`, `validar_indice`/`validar_tipo_documento`, `map_fabrica_cnis_result` e `parse_cnis_extrato` sem pânico sob entradas malformadas/adversariais (`calculos_wave2_props.rs`) |
| Wave 4 + Polish (`memorial`, `conferencia_indices`, `lc142_persistence`) | escaping XSS e CSP `script-src 'none'` no HTML, determinismo byte-a-byte, aborto em `max_bytes_html` dentro de loops (`I-2`), `format_br_decimal_str` sem `+.` nem `-0` espúrio, fator previdenciário no memorial com alfa `0,31`/`0,26` e `acrescimo_mulher_anos == 0.0`, fronteira `9999-12..=9999-12` + lacunas determinísticas + fator ATRIUM zero sem divisão por zero, `preparar_registro_lc142` aceito por `validate_calculation_record` (`I-1`), `reconstruir_cenario` restaurando snapshot quando `null` (`I-5`) e invariância de `hash_ordenado` à permutação de chaves JSON (`calculos_wave4_props.rs`) |

### `atrium-judicial`

| Área | Propriedade verificada |
|---|---|
| Parsers/normalizadores | texto/HTML, CNJ, datas, DJEN, DataJud, eproc, Domicílio, PJe, mascaramento e sanitização de erro recebem strings/bytes/HTML/JSON arbitrários e nunca entram em pânico |
| Guarda PJe | default-deny para POST desconhecido (`blocked_unknown_mutation_risk`), bloqueio de token mutante, aceita GET em origem confiável, recusa método/origem inválidos e exige flag para o helper local |
| Domicílio | `dataFinalCiencia` vira `noticeDeadlineAt` e `prazo` vira referência da fonte; cada um isolado não inventa o outro; nunca cria `deadline`/`fatalDeadline`; lote conta recebidas/normalizadas/ignoradas |
| Sigilo | mascaramento de nome/documento não preserva o valor bruto; sinal de sigilo distingue nível 0 |

### `atrium-ui` (host)

| Área | Propriedade verificada |
|---|---|
| Escaping | `escape_html` neutraliza `<`, `>`, `"`, `'` e só deixa entidades conhecidas; payloads sintéticos não viram `<script>` no HTML |
| Renderização | todas as 10 telas (8 do escopo Basic + Acesso/Credenciais) × temas × estados de carga (inclusive erro/409/401) renderizam sem pânico e de forma determinística; a tela ativa é conferida por `aria-current="page"` e pelo `<h1 id="page-title">` do conteúdo principal; coleções vazias também |
| Instalação nova | `NEW_INSTALL` com integridade ok é sucesso (`ApiReady`, "instalação nova"), sem banner de degradação |
| Fallback demo | API indisponível mantém a demonstração identificada e registra o motivo, sem presumir sucesso |
| Segredo | busca de Processos não casa nome bruto nem parcial sob segredo; número/área continuam pesquisáveis |
| Contratos Wave 2 | `CredentialMetadata` (aliases sem `duplicate field`), `PublicationDto` legado/mutado, `sanitize_qr_data_url` (aceita apenas `png`/`jpeg`/`gif`/`webp` em base64 estrito), `parse_totp_verify_response` fail-closed, `parse_collector_diagnose_response` (recusa HTML bruto), `parse_revoke_trusted_device`, `map_state_mutation_error`/ETag e redação de `Debug` em segredos (incluindo `otpauth_uri`/`totp_uri`/`qr_payload`) (`server_ui_wave2_props.rs`) |
| Conta/MFA/admin Wave 3 | contrato HTTP ponta a ponta em memória (`atrium-server` + DTOs reais de `atrium-ui`): setup → login (`mfaEnabled`) → `mfa/enroll` → `mfa/verify` → `step-up` → `mfa/rotate` (sem avançar 30s) → `password/change` → `password/forgot` (anti-enumeração + throttle por IP) → `password/reset` (`newPassword` e alias `password`) → convites/revogação/`invite/accept` → troca `lawyer` ↔ `staff` → `ownership/transfer` (revogando `keller_trusted`); persistência `sessions.enc.json` fail-closed e parsers/redação Wave 3 (`server_account_wave3_props.rs`) |
| Deep-link/memorial/auditoria Wave 5 | round-trip determinístico de `format_deep_link_query`/`parse_deep_link` para as 10 telas e `AccountTab`, rejeição fail-closed sem pânico, sanitização idempotente de `sanitize_memorial_filename` (`[a-zA-Z0-9._-]`, `.html`, sem traversal/controles), redação em `Debug` de `CredentialAuditEntry`, `QrInspectRequest`, `QrAccountInfo`, `CalculationMemorialRequest` e `CalculationMemorialResponse`, e rejeição de `ok: false` nos parsers Wave 5 (`ui_wave5_props.rs`; os 8 testes de `ui_props.rs` permanecem intactos) |

### `atrium-storage` (Wave 3)

| Área | Propriedade verificada |
|---|---|
| `WorkspaceRegistry` | validação estrita de IDs, isolamento entre workspaces, persistência atômica (0600, sem `.tmp-` residuais), reabertura via novo handle e bloqueio de symlink (`storage_wave3_props.rs`) |
| `CollectorQueueStore` | enfileiramento, idempotência, lease exclusivo por portal/workspace, retry/backoff com `Retry-After` e `FailedPermanent`, expiração de lease (token antigo → 409) e concorrência multi-handle real com 6 threads (`storage_wave3_props.rs`) |
| `DocumentsStore` e `CommunicationsStore` | AES-256-GCM em disco, blobs versionados (`DOCUMENT_BLOB_SCHEMA`), rejeição de chave errada/workspace adulterado/symlinks, limites de cota, dedup/paginação e redação de `Debug`/erros (`storage_wave3_props.rs`) |

### `atrium-judicial` (Wave 3)

| Área | Propriedade verificada |
|---|---|
| BER PKCS#12 (`a1.rs`) | proptest/fuzz de envelopes BER adversariais (indefinido `0x80`, `0x24`/`0xa0`, EOC faltando/extra, profundidade excessiva, comprimentos gigantes) com zero pânico/OOM/vazamento de senha ou bytes; roundtrip de PFX sintético BER válido (`0x24` com MAC e `0x24`+`0xa0` chunked `-nomac`) (`judicial_wave3_props.rs`) |
| `sidecar.rs` e `collector_runner.rs` | normalização adversarial de URL/path (`%25`, NFD, camelCase, snake_case, `%00`, traversal, verbos mutantes), rejeição de hosts não-loopback, 0 hits em bloqueio read-only, redação recursiva de `DomicilioIntimation`/`collection.items` e preservação de `next_djen_marker` sob truncamento (`judicial_wave3_props.rs`) |

## Fuzz determinístico (`qa-fuzz`)

Sem `libfuzzer`/AFL: um RNG SplitMix64 reproduzível gera as entradas e as
mutações. As iterações rotacionam uniformemente pelas **vinte seções**:

1. **aes-gcm/json** — roundtrip, determinismo de nonce explícito,
   unicidade de nonce de produção, mutação de um byte em `iv`/`tag`/`ciphertext`,
   chave errada, campos inválidos e parsing/decrypt de envelopes JSON
   arbitrários (`AesGcmPayload`, `StateEnvelope`, `LegacyTenantStateEnvelope`,
   `VersionedEnvelope`, `EncryptedBackup`) sem pânico;
2. **static-path** — resolução de estáticos com caminhos adversariais
   contra a árvore sintética, conferindo raiz/allowlist/conteúdo privado;
3. **tokens-schema** — revisão/ETag/base64url e validação de schema;
4. **core-json** — CNJ, sanitização/validação de estado JSON arbitrário
   (schema futuro recusado, sem chave perigosa sobrevivente), máscara de
   segredo e busca determinística;
5. **storage-backup** — workspace/nome de arquivo arbitrários, parsing e
   decifragem de backup JSON, criação/roundtrip/adulteração de backup sintético
   e migração cuja saída precisa validar no schema 12;
6. **calculos-parse** — decimal parse/format, calendário e fator
   previdenciário (alfa coerente com o sexo, sem +5 anos);
7. **judicial-parsers** — parsers/normalizadores judiciais com texto,
   HTML e JSON arbitrários; Domicílio sem converter ciência em prazo; guard
   PJe nega POST mutante;
8. **ui-render** — render de todas as 10 telas (`all()` + `extras()`) com
   texto arbitrário escapado, sem `<script>` injetado, `NEW_INSTALL` como sucesso;
9. **core-projection** — isolamento multi-principal em 6 papéis e 2 modos
   (`enforced`/`shadow`), validade sob `validate_state`, roundtrip preservando
   100% dos registros ocultos e recusa 409 em colisão de ID oculto;
10. **security-vault** — parsing adversarial de `otpauth://`/QR, abertura
    de bytes arbitrários como cofre/registro, isolamento de `workspaceId` e
    rotação de chave (`reencrypt_credential_envelope`);
11. **calculos-wave2** — PDF texto base64 e XLSX base64 adversariais com
    limites de tamanho/páginas, além de Fábrica/CNIS sem pânico;
12. **ui-contracts** — `CredentialMetadata`, `PublicationDto`, QR data URL
    estrita, `parse_totp_verify_response`, diagnóstico, trusted device e erros
    ETag/409 sem pânico;
13. **judicial-ber-pfx** — envelopes BER PKCS#12 adversariais (`0x80`, `0x24`,
    `0xa0`, EOC faltando/extra, profundidade excessiva, comprimentos gigantes)
    em `inspect_a1_pfx` sem pânico e sem vazamento de senha;
14. **judicial-sidecar** — validação loopback de URLs/origens e guarda read-only
    PJe (`%25`, NFD, camelCase, snake_case, `%00`, traversal, verbos mutantes);
15. **storage-wave3** — entradas adversariais em `WorkspaceRegistry`,
    `CollectorQueueStore`, `DocumentsStore` e `CommunicationsStore` com
    roundtrip cifrado, idempotência e redação de `Debug` em diretório temporário
    isolado;
16. **ui-wave3-contracts** — parsers Wave 3 da UI (`parse_mfa_*`,
    `parse_step_up_response`, `parse_password_change_response`, `parse_admin_*`,
    `parse_create_invite_response`, `parse_ownership_transfer_response`,
    `parse_cnis_import_response`) sem pânico e com recusa fail-closed de `ok: false`;
17. **otpauth-migration** — URIs `otpauth-migration://offline?data=...` válidas
    (round-trip multi-conta e sigilo em `Debug`/`Display`/`Serialize`) e
    malformadas/adversariais (varint 11+, wire types 3/4/6/7, campo 0, limites,
    HOTP/MD5/SHA256/8 dígitos, controles em `data=`);
18. **calculos-memorial-xss** — memoriais HTML CSP-safe sob XSS e `max_bytes_html`,
    `format_br_decimal_str` (sem `+.` nem `-0` espúrio) e `conferencia_indices`
    (fronteira `9999-12`, lacunas e fator zero);
19. **core-tasks-wave4** — `task_assignees`, `task_context_brief` (sigilo),
    `task_duplicate_review` (isolamento privado/workspace + auditoria) e projeção
    da chave legada `"publications"`;
20. **ui-wave5-deeplink** — parsers de deep-link SPA, sanitização de `filename`
    e parsers JSON Wave 5 (`memorial`, `inspect-qr`, `audit`).

Em falha (ou pânico) o harness imprime seed, iteração, seção, entrada e motivo,
e sai com código diferente de zero. O resumo final traz a contagem por seção e
**contadores de cobertura** (24 no total: `fator_previdenciario_ok`, `mask_secret_checked`,
`workspace_path_rejected`, `file_name_rejected`, `backup_tamper_rejected`,
`pje_get_allowed`, `pje_blocked_mutation`, `ui_rendered`,
`projection_roundtrip_ok`, `projection_attack_blocked`, `vault_rotated_ok`,
`pdf_or_xlsx_ok`, `ui_contract_checked`, `ber_pfx_rejected`,
`sidecar_url_blocked`, `sidecar_guard_blocked`, `storage_wave3_checked`,
`ui_wave3_checked`, `migration_roundtrip_ok`, `migration_rejected`,
`memorial_xss_checked`, `conferencia_checked`, `core_wave4_checked`,
`ui_wave5_checked`) que provam que os blocos de invariantes foram efetivamente
alcançados (todos `> 0` em `--seed 1` e `--seed 42`).

## Benchmarks (`qa-bench`)

Microbenchmarks (59 no total) com aquecimento e iterações configuráveis, sem
rede externa e sem `panic!` (`measure_ok`/`measure_true` propagam `Result`):
AES-256-GCM 1 KiB/64 KiB (encrypt/decrypt), SHA-256, token base64url,
`Revision` (gerar/parse), ETag, TOTP verify, hash/consumo de código de
recuperação, throttle (registrar + checar), resolução de estáticos (permitido e
travessia negada), validação de schema, sanitização/validação de estado,
privacidade (pendências e acesso a particular), busca full-text, CNJ
(descrever/formatar), calendário (somar dias e derivar publicação), fator
previdenciário, workspace resolve, migração no-op, backup cifrado
(decrypt/parse), parser DJEN, parser DataJud, render do Dashboard; na Wave 2:
projeção/mesclagem em estado grande (`core_projection_large`,
`core_projection_merge_large`), cofre judicial (`vault_seal_bytes`,
`vault_open_bytes`, `vault_reencrypt`), extração sintética PDF/XLSX
(`calc_pdf_extract_synthetic`, `calc_xlsx_parse_synthetic`), motor
previdenciário/LC 142 (`calc_previdenciario_build`, `calc_lc142_case`) e
parsers de contrato da UI (`ui_parse_credentials`, `ui_parse_diagnose`,
`ui_parse_state_large`); e na Wave 3: BER PKCS#12 chunked `0x24`/`0xa0`
(`judicial_inspect_a1_pfx_ber`), ciclo da fila (`storage_queue_cycle`),
put/get cifrado de documentos (`storage_docs_put_get_enc`), guarda read-only +
redação `DomicilioIntimation` via loopback (`judicial_sidecar_guard_redact`),
seal/open de `sessions.enc.json` (`security_sessions_seal_open`); e na Wave 4:
`security_parse_otpauth_migration_multi`, `calculos_memorial_previdenciario_html`,
`calculos_conferencia_indices_60m`, `core_task_duplicate_review_batch` e
`ui_wave5_deeplink_and_filename_sanitize`.

Saída em tabela legível ou `--json`; `--small` = 100 iterações e 5 de
aquecimento. Todas as fixtures novas são pré-validadas semanticamente antes da
medição e qualquer `Err`/`false` retorna erro limpo (zero `panic!`). Números do
perfil `dev` (debug, sem otimização) não representam a produção — use
`--release` para criptografia. Os resultados observados são registrados no
relatório da frente (`<workspace>/entregas/atrium-rust/QA-WAVE4-RELATORIO.md`,
além do histórico em `QA-WAVE3-RELATORIO.md`, `QA-WAVE2-RELATORIO.md` e `QA2-RELATORIO.md`).

## Estrutura

```text
crates/atrium-qa/
├── Cargo.toml
├── README.md
├── src/
│   ├── lib.rs                      # geradores, fixture e tipos de apoio
│   ├── rng.rs                      # SplitMix64 determinístico
│   ├── corpus.rs                   # caminhos/envelopes/schema/texto/JSON sintéticos
│   ├── static_fixture.rs           # árvore de estáticos + invariantes de resolução
│   ├── wave2_fixtures.rs           # fixtures sintéticas da Wave 2 (ZIP STORED/PDF/cofre/projeção)
│   ├── wave3_fixtures.rs           # fixtures sintéticas da Wave 3 (BER PKCS#12/sidecar/UI/Domicílio)
│   ├── wave4_fixtures.rs           # fixtures sintéticas da Wave 4 (protobuf migration/memorial/conferência/core/UI W5)
│   └── bin/
│       ├── qa-fuzz.rs
│       └── qa-bench.rs
└── tests/
    ├── security_props.rs           # proptest/invariantes de atrium-security
    ├── security_migration_props.rs # proptest/sigilo/fuzz estrutural de otpauth-migration
    ├── vault_props.rs              # cofre judicial (seal/open/rotação/redação/otpauth)
    ├── server_props.rs             # proptest/invariantes de atrium-server
    ├── server_config.rs            # parsing de ambiente (processo isolado)
    ├── http_contract.rs            # contrato HTTP com portas em memória
    ├── server_ui_wave2_props.rs    # cofre/diagnóstico HTTP + contratos/redação de atrium-ui
    ├── server_account_wave3_props.rs # fluxo completo conta/MFA/step-up/admin/sessions.enc.json + UI
    ├── core_props.rs               # estado/CNJ/privacidade/merge/busca do atrium-core
    ├── core_wave4_props.rs         # task_context_brief/task_duplicate_review/task_assignees/publications
    ├── projection_props.rs         # projeção multi-principal e guarda de escrita
    ├── storage_props.rs            # store/backup/quarentena do atrium-storage
    ├── storage_wave3_props.rs      # WorkspaceRegistry/CollectorQueueStore/DocumentsStore/CommunicationsStore
    ├── calculos_props.rs           # decimal/calendário/fator previdenciário
    ├── calculos_wave2_props.rs     # PDF/XLSX/Fábrica/CNIS/previdenciário/LC 142
    ├── calculos_wave4_props.rs     # memorial HTML/format_br_decimal_str/fator/conferência/lc142_persistence
    ├── judicial_props.rs           # parsers judiciais e guarda PJe
    ├── judicial_wave3_props.rs     # BER PKCS#12 + sidecar + collector_runner
    ├── ui_props.rs                 # escaping/render/estados da UI no host
    └── ui_wave5_props.rs           # deep-link SPA/filename/redação e parsers Wave 5
```

## Limites e lacunas

- APIs privadas de cada crate não são acessadas; quando uma verificação
  interna não é pública, o teste cobre o contrato público disponível e a
  lacuna fica registrada no relatório da frente.
- O fuzz é determinístico e baseado em invariantes, não em cobertura de código;
  `libfuzzer`/AFL e `cargo-fuzz` continuam opcionais para uma rodada futura.
- Sem oráculo JavaScript: os vetores de referência vêm dos testes/docs do
  próprio workspace; comparação direta com o Senda fica para quando o Node for
  aceitável no CI (hoje o produto é Rust puro).
- Sem testes de navegador/DOM real nem rede/portais externos; diagnósticos de
  coletores em `atrium-qa` exercitam `dry_run: true`.
- Benchmarks usam `std::time::Instant` (resolução de nanossegundos, mas ruído de
  máquina compartilhada); não substituem medições estatísticas do `criterion`.
- `scrypt` no perfil real é caro em debug: os testes usam perfil reduzido para
  as propriedades e uma única amostra do perfil de produção.
- O storage usa AES-GCM (rápido); os testes de backup/restauração usam
  diretórios temporários e chaves sintéticas, sem scrypt no caminho.
- `docs/TESTING.md` não é editado por esta frente (fora do escopo exclusivo);
  a atualização da frase sobre falta de fuzz/bench do cofre judicial fica
  pendente para sincronização de docs.
- A execução longa opcional no Colab segue o protocolo de `docs/COLAB.md`; o
  fuzz e os benchmarks são rápidos o suficiente para rodar localmente.
