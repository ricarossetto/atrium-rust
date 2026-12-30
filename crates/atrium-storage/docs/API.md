# API e integração — `atrium-storage`

Este documento descreve a API pública, o layout de dados, os formatos
compatíveis com o ATRIUM Senda (v3.5.1, schema 12), a matriz
de migrações e as limitações conhecidas.

- **Dependências:** `atrium-core`, `atrium-security`, `serde`, `serde_json`,
  `thiserror`; dev: `proptest`, `tempfile`. Todas pure Rust.
- **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace) e sem
  `unwrap()`/`expect()` em caminho de produção.
- **Tempo injetável:** `StorageClock` (`SystemClock` padrão, `FixedClock` em
  testes). Migrações, backups, quarentena e envelopes recebem o instante do
  relógio/contexto, sem ler o relógio do sistema em regras puras.

## 1. Layout de dados por workspace

`WorkspacePaths::resolve(data_directory, workspace_id)` normaliza o caminho
raiz lexicalmente (como `path.resolve` do Node) e aplica a mesma regra de
identificador do Senda:

`^ws-(?:default|[0-9a-f]{8}-[0-9a-f-]{27,})$` (hexadecimais aceitam
maiúsculas/minúsculas).

- `ws-default` aponta diretamente para `DATA_DIR`.
- Demais workspaces apontam para `DATA_DIR/workspaces/<workspaceId>`; o
  caminho é verificado para não escapar de `DATA_DIR/workspaces/`.
- Identificador inválido ⇒ `StorageError::InvalidWorkspaceId` (HTTP 400,
  `Identificador de escritório inválido.`); caminho fora da fronteira ⇒
  `StorageError::InvalidWorkspacePath` (400).

```text
<DATA_DIR>/                                  # workspace ws-default
  app-state.json                             # StateEnvelope cifrado (0600)
  runtime.json
  backups/
    atrium-backup-<timestamp>.atrium-backup
    safety-snapshot-pre-restore-<timestamp>-<sufixo>.atrium-backup
  migrations/pre-migration/
    pre-migration-<timestamp>.atrium-backup
  recovery/
    app-state-corrupt-<timestamp>.json
  documents/
  feedback/
  workspaces/<workspaceId>/                  # demais workspaces (mesmo layout)
```

Acessores: `WorkspacePaths::{data_directory, workspace_directory,
app_state_file, runtime_file, backups_dir, migrations_root_dir,
pre_migration_dir, recovery_dir, documents_dir, feedback_dir,
ensure_workspace_dir, ensure_backups_dir, ensure_pre_migration_dir,
ensure_recovery_dir}`. Utilitários: `validate_file_name`,
`resolve_child_file`, `backup_file_path`, `pre_migration_file_path`,
`recovery_file_path`.

### Escrita atômica e permissões

- Temporário no mesmo diretório (`<arquivo>.tmp-<12 hex>`), aberto com
  `create_new` e modo **0600**, `sync_all`, renomeação atômica (no Windows,
  tentativas curtas de 25/50/100/200/400 ms para `EPERM`/`EBUSY`/`EACCES`,
  como `lib/atomic-rename.mjs`), `fsync` do diretório pai best-effort no Unix;
  temporário removido em qualquer falha.
- Diretórios criados/garantidos pelo store são ajustados para **0700** no
  Unix (`ensure_private_dir`). Arquivos de backup, snapshot, quarentena,
  pré-migração e estado são 0600.
- O envelope é gravado com formatação indentada (2 espaços), como
  `JSON.stringify(envelope, null, 2)`; o JSON interno cifrado é compacto.

## 2. API pública

### `StateStore` (alias `WorkspaceStore`)

```rust
let paths = WorkspacePaths::resolve(&data_dir, "ws-default")?;
let store = StateStore::new(paths, encryption_key, "3.5.1")?
    .with_clock(Arc::new(SystemClock))
    .with_limits(StorageLimits::default());
```

| Método | Descrição |
|---|---|
| `for_workspace(data_dir, workspace_id, key, app_version)` | Resolve o workspace e cria o store. |
| `init()` | Boot: `NEW_INSTALL`, leitura/decifragem, validação, backup pré-migração + migração 1→12 e quarentena. Retorna `InitOutcome { status, state, revision, updated_at, recovery_details, migration }`. |
| `load()` | Lê o estado vigente (`Option<LoadedState>`); executa `init` sob demanda se ainda não inicializado; estado corrompido/ilegível (inclusive em recuperação por JSON/UTF-8/decifragem/validação/migração) ⇒ `StateUnreadable` (500); bloqueio operacional de recuperação (falha de backup/save pré-migração) ⇒ `RecoveryRequired` (423); schema futuro ⇒ 422. |
| `save(&state, expected_revision: Option<&str>)` | Se o store ainda está `INITIALIZING` (ou `NEW_INSTALL` com arquivo em disco), executa o boot (`init_locked`: backup pré-migração, migração, quarentena) antes de comparar revisão; valida, aplica defaults, compara revisão e grava atomicamente; retorna `SaveOutcome { revision, updated_at, schema_version, data_version }`. |
| `health()` | Snapshot `StoreHealth` com `store_status()` (`INITIALIZING`/`NEW_INSTALL`/`READY`/`RECOVERY_REQUIRED`/`FUTURE_SCHEMA_ERROR`) e `store_integrity()` (`ok`/`degraded`), além de `recovery_details` e `last_migration_at`. |
| `paths()`, `data_directory()`, `workspace_id()`, `app_version()`, `limits()` | Metadados do store. |
| `acquire_instance_lock()` | Adquire o lock de instância do diretório raiz via `atrium-security`; retorna `WorkspaceLock`. |
| `list_recovery_files()` | Lista arquivos preservados em `recovery/`. |
| `build_backup_payload(...)`, `create_backup(...)`, `list_backups()`, `read_backup_file(...)`, `restore_backup_text(...)`, `restore_backup_payload(...)`, `restore_backup_file(...)` | Fluxo de backup `.atrium-backup`. |
| `list_pre_migration_backups()`, `restore_pre_migration_backup(...)` | Backups automáticos pré-migração. |

`StateStore` mantém um mutex por **diretório de workspace** num registro
global do processo (duas instâncias distintas para o mesmo caminho
compartilham a mesma fila), serializando `init`, `load`, `save`, criação de
backup e restauração. A seção crítica cobre leitura da revisão atual,
verificação de conflito, snapshot pré-restauração e escrita atômica.

### `StateStore::init` — fluxo de boot

1. `app-state.json` ausente ⇒ `StoreStatus::NewInstall`, integridade
   `degraded`.
2. JSON inválido ou **bytes não UTF-8** ⇒ quarentena em
   `recovery/app-state-corrupt-<timestamp>.json` (`motivo =
   ARQUIVO_JSON_CORROMPIDO`), preservando os bytes originais exatamente (sem
   perda), status `RECOVERY_REQUIRED`, saúde `degraded`/escrita bloqueada; o
   arquivo original não é apagado.
3. Envelope desconhecido/shape inválido ou falha de decifragem/chave errada ⇒
   quarentena (`FALHA_DESCRIPTOGRAFIA`), status `RECOVERY_REQUIRED`.
   Erros reais de E/S na leitura (permissão/diretório no lugar do arquivo)
   continuam propagando (`Io`, 500), mas a saúde é pré-marcada
   `RECOVERY_REQUIRED`/`degraded` (nunca fica `INITIALIZING`/`ok`); falha de
   E/S ao escrever a quarentena também mantém a saúde `RECOVERY_REQUIRED`.
4. Schema declarado no envelope ou no payload `> 12` ⇒ status
   `FUTURE_SCHEMA_ERROR`, `recoveryDetails { reason: FUTURE_SCHEMA,
   foundVersion, expectedVersion, message }` (sem quarentena; arquivo
   preservado). `load`/validação/`save` de entrada futura/restauração de backup
   futuro retornam `FutureSchema` (HTTP 422).
5. Schema do payload `< 12` ⇒ grava primeiro o backup automático
   `migrations/pre-migration/pre-migration-<timestamp>.atrium-backup` (0600,
   envelope bruto anterior); falha nesse backup ⇒ `RECOVERY_REQUIRED`
   (`PRE_MIGRATION_BACKUP_FAILED`) sem tocar no estado. Depois executa as
   migrações; erro ⇒ quarentena (`MIGRATION_FAILED`) e
   `RECOVERY_REQUIRED`. Sucesso ⇒ grava com a revisão anterior (ou
   `updatedAt`) e regrava no `StateEnvelope` atual; falha ao gravar ⇒
   `RECOVERY_REQUIRED` (`STARTUP_MIGRATION_SAVE_FAILED`).
6. Schema 12 ⇒ valida com `atrium_core::validate_state`; erro ⇒ quarentena
   (`VALIDATION_FAILED`) e `RECOVERY_REQUIRED`; sucesso ⇒ `READY` (o arquivo
   não é reescrito no boot).
7. Envelopes aceitos: `StateEnvelope` (atual) e
   `LegacyTenantStateEnvelope` (shape do `TenantContext`: `version` = schema,
   `revision` hex de 12 bytes opcional com fallback `updatedAt`). Após migrar
   um tenant legado, o estado é regravado no `StateEnvelope` atual. **Estado em
   texto puro não é suportado pelo Senda** e vira quarentena
   (`FALHA_DESCRIPTOGRAFIA`).

### `StateStore::save`

0. **Inicialização implícita:** se a saúde ainda está `INITIALIZING` (ou
   `NEW_INSTALL` com `app-state.json` presente), o `save` executa `init_locked`
   sob o mesmo mutex antes de qualquer comparação: estado antigo é migrado com
   backup pré-migração/quarentena e a revisão avança; um `expected_revision`
   antigo conflita 409 com `current_revision` (não há sobrescrita sem
   migração). O servidor deve continuar chamando `init()` no boot antes de
   abrir rotas; este comportamento é uma rede de segurança do contrato.
1. Bloqueia com 423 (`RecoveryRequired`) se o store está em
   `RECOVERY_REQUIRED`/`FUTURE_SCHEMA_ERROR` no disco.
2. Exige objeto JSON (`Estado da aplicação inválido.`, 400); schema de entrada
   `> 12` ⇒ `FutureSchema` (422).
3. Normaliza `appVersion` (do store), `schemaVersion = 12`,
   `dataVersion = 12`; valida com `atrium_core::validate_state(Some(12))`
   (erros de entrada viram `InvalidState` 400; chaves perigosas
   `__proto__`/`constructor`/`prototype` são rejeitadas) e aplica
   `apply_safe_defaults`.
4. Limite de transporte (`StorageLimits::max_state_bytes`, padrão
   **16.000.000** bytes do `MAX_CLIENT_STATE_BYTES` do Senda) verificado sobre o
   JSON compacto do estado; exceder ⇒ `PayloadTooLarge` (413,
   `Carga maior que o limite permitido.`), antes de conflito de revisão e sem
   gravar nada.
5. Lê o estado atual (fora de modo degradado). Conflito otimista: havendo
   revisão vigente, `expected_revision` precisa ser exatamente igual; ausência
   (`None`) ou divergência ⇒ `RevisionConflict { current_revision }` (409,
   `Os dados foram atualizados em outra aba ou pelo importador. Recarregue a
   Central antes de salvar.`), sem tocar no disco. Sem estado vigente, qualquer
   `expected_revision` é aceito.
6. Preserva entradas de `audit` do estado atual ausentes no novo estado (por
   `id` ou `at`), ordena por `at` decrescente e corta em 1000 entradas, como
   `saveAppStateDirectUnlocked`.
7. Gera `Revision::generate()` (18 bytes base64url, 24 caracteres), cifra com
   `StateEnvelope::encrypt` (AES-256-GCM, nonce novo) e grava atomicamente;
   atualiza saúde para `READY`.

### `atrium-core` / sanitização

`atrium-storage` reexporta `AppState`, `validate_state`,
`validate_state_current`, `sanitize_state`, `sanitize_value`,
`ValidatedState`. O store valida e rejeita chaves perigosas no estado de
entrada; a sanitização de coleções antes de persistir (cortar arrays em
10.000 itens, remover chaves perigosas) permanece disponível para a fronteira
HTTP chamar antes do `save`, espelhando `sanitizeArray` nas rotas do Senda.

## 3. Migrações determinísticas 1→12

`run_state_migrations(initial_state, app_version, now_iso)` executa os passos
até o schema 12, valida com `atrium_core::validate_state(Some(12))` e aplica
`apply_safe_defaults`. Os passos individuais são públicos e recebem
`MigrationContext::new(app_version, now_iso)`:

| Passo | Função | Comportamento principal |
|---|---|---|
| 1→2 | `migrate_1_to_2` | `terms` vira array; defaults de `id`/`name`/`registration`; `oabUf` extraída de `registration` quando ausente/`UF` (regex de UFs delimitadas); `oabNumber` extraído dos dígitos exceto `000000`; `active` (`!== false`) e `primary` booleanos. |
| 2→3 | `migrate_2_to_3` | Normaliza `djen → djen-cnj` e `datajud → datajud-cnj`; garante as 5 fontes oficiais (`external-calendar`, `djen-cnj`, `datajud-cnj`, `a1`, `inpi-rpi` com `lastCheck: null`); remove fontes sem `id` e duplicatas mantendo a primeira. |
| 3→4 | `migrate_3_to_4` | `requisitionAmount` recebe `rpvAmount ?? economicValue ?? null` quando ausente; `feeStatus`/`requisitionStatus` `pago`/`quitado` viram `repassado`. |
| 4→5 | `migrate_4_to_5` | Completa tarefas (`id`, título, status `triagem`, prioridade `normal`, responsável `Advogado`, `createdAt`) e agenda (`id`, título `Compromisso`, data do contexto); IDs determinísticos (`task-<now_ms>-<6hex>`, `agenda-<now_ms>-<6hex>`). |
| 5→6 | `migrate_5_to_6` | Remove `settings.geminiApiKey` do estado; garante `settings` objeto e arrays `contacts`, `customPrompts`, `customLinks`, `intimations`. |
| 6→7 | `migrate_6_to_7` | Garante `configuration` objeto; inicializa os 13 catálogos (`taskDefinitions`, `actionGroups`, `actionTypes`, `stages`, `goals`, `origins`, `partners`, `inboxSections`, `notificationAssignments`, `integrations`, `sourceProducts`, `users`, `monitoredTerms`) como arrays; `audit`, `migrationHistory`; `dataVersion = 7`. |
| 7→8 | `migrate_7_to_8` | Deriva `treatmentStatus` de `status` (`arquivada → discarded`, `prazo`/`tarefa → treated`, demais `untreated`), com `discardedBy`/`treatedBy = "Sistema (Migração)"` e timestamps `null` (não fabrica datas); completa campos de triagem; `linkedTaskIds` a partir de `linkedTaskId`/`taskId`; `dataVersion = 8`. |
| 8→9 | `migrate_8_to_9` | Limpa `treatedAt`/`discardedAt` fabricados (`Sistema (Migração)` e valor igual a `publishedAt`); preserva timestamps humanos; `dataVersion = 9`. |
| 9→10 | `migrate_9_to_10` | Garante `documents = []`, `settings` objeto e `documentNamingTemplate` string (vazio se inválido); `dataVersion = 10`. |
| 10→11 | `migrate_10_to_11` | Backfill de publicações duplicadas via `atrium_core::merge` (`group_auto_merge`, `choose_keeper`, `merge_pair`): perdedor vira alias reversível (`mergedInto`, `mergedAt`, `mergeReason`, `sourceAliases`), nada é removido fisicamente; tarefas (`intimationId`/`sourceIntimationId`/`publicationId`) são reapontadas e vinculadas ao keeper; conflito de tratamento só com timestamps cruzados presentes (`treatedAt` × `discardedAt`), como no Senda — status `treated` × `discarded` com timestamps nulos é fundido; conflitos/escopo geram auditoria determinística (`aud-merge-conflict-<sha256[:24]>`); fusões geram `aud-merge-*` com ator `Sistema (Migração)`; campos de tipos divergentes são normalizados antes de `Publicacao`; `dataVersion = 11`. |
| 11→12 | `migrate_11_to_12` | Para intimações DJEN (`type == "djen"` ou `externalId` com prefixo `djen:`/`intimation:djen:`), preserva `disponibilizadoEm` e deriva `publishedAt` como primeiro dia útil seguinte com `atrium_core::calendar::derive_publication_date`; demais fontes não são tocadas; `dataVersion = 12`. |

Detalhes do executor:

- Schema `> 12` ⇒ `StorageError::FutureSchema { found, current: 12 }` (422) com
  a mensagem `Estes dados foram criados por uma versão mais nova do ATRIUM
  (schema X > 12). Atualize o ATRIUM para abrir este banco de dados.`.
- Versão inválida/estado não objeto ⇒ `CorruptedState` (500) com mensagens do
  Senda (`Estado inicial inválido para migração.`,
  `Versão de schema inválida ...`).
- Ao final grava `appVersion`, `schemaVersion = 12`, `dataVersion = 12`,
  `migratedAt` e, se houve passos, acrescenta
  `migrationHistory.{from, to, at, applied}`. Reexecutar sobre o schema 12 é
  no-op (`migrated = false`, mesmos dados).
- **Determinismo e `now_iso`:** instantes vêm de `now_iso`/`MigrationContext`;
  sufixos aleatórios do JS viram hashes determinísticos do contexto/índice.
  `MigrationContext::now_date` extrai a data `AAAA-MM-DD` com `get(..10)` e
  checagem ASCII (sem pânico de fronteira UTF-8 para `now_iso` multibyte ou
  inválido), caindo em `"1970-01-01"` quando a data não é válida.
- **Backfill 10→11 — alinhamento de tratamento e registros legados:** o
  wrapper de storage aplica a regra do Senda (`treatmentConflict` só com
  timestamps cruzados preenchidos) antes de chamar `atrium_core::merge`; como o
  `atrium_core::merge::merge_pair` ainda trata `treated × discarded` por status
  como conflito (outro crate não é editado), no caso sem timestamps o wrapper
  retenta a fusão com status neutralizados e reaplica a escolha de tratamento
  do Senda (`applyTreatment`). Registros com campos de tipo divergente
  (`id` numérico, `linkedTaskIds` com não strings, `treatmentStatus`
  desconhecido etc.) são normalizados para o shape de `Publicacao` antes do
  parse (status desconhecido vira `in_review` para preservar o predicado
  “não pendente”); registros que continuam não sendo objeto/deserializáveis
  após essa normalização permanecem fora do backfill (limitação residual).
- `apply_safe_defaults` (público) garante `settings` com defaults de
  escritório/identidade, `documentLetterhead = null`, arrays
  `documents`/`documentTemplates`/`calculations`, normaliza
  `configuration.notificationAssignments.responsibles` (string separada por
  `,`/`;`, array limpo ou vazio), injeta `INPI / RPI Marcas` quando há
  integrações sem INPI/RPI/marcas e cria termo/fontes padrão quando vazios,
  sem sobrescrever dados existentes.

## 4. Backups `.atrium-backup`

Formato padrão `atrium-encrypted-backup-v2` (AAD de `workspaceId`), criado por
`atrium_security::create_encrypted_backup`; backups legados do Senda no
formato `atrium-encrypted-backup-v1` são aceitos na leitura com aviso de
auditoria registrado em `RestoreOutcome::legacy_v1_warning`:

```json
{
  "format": "atrium-encrypted-backup-v2",
  "createdAt": "2026-01-01T00:00:00.000Z",
  "createdBy": "advogada.teste",
  "appVersion": "3.5.1",
  "workspaceId": "ws-default",
  "purpose": "pre-restore-safety-snapshot",
  "sourceRevision": "<revisão>",
  "encryptedState": { "iv": "...", "tag": "...", "ciphertext": "..." },
  "checksum": "<sha256 hex do JSON compacto>"
}
```

- O JSON puro do estado é compacto, com inteiros no intervalo seguro do JS
  (`-9007199254740991..=9007199254740991`), sem `1.0`/expoente/frações que o
  `JSON.parse`/`JSON.stringify` do JS alterariam (validado por
  `validate_senda_compatible_json`). `1.0` ou inteiro `> 2^53-1` são recusados
  com `JSON do backup incompatível com JSON.parse/stringify do Senda: ...`
  (400). Decimais curtos como `0.1` são aceitos.
- `build_backup_payload(state, created_by, purpose, source_revision)` monta o
  payload sem tocar em disco (para a rota devolver `backupData`).
- `create_backup(created_by)` grava em `backups/atrium-backup-<timestamp>.atrium-backup`
  (0600) o estado vigente; em `NEW_INSTALL` usa o estado vazio oficial com
  defaults; em modo de recuperação/schema futuro recusa com 423. O JSON final
  (base64 + envelope, incluindo `\n`) é validado contra
  `StorageLimits::max_backup_bytes` antes de gravar; acima do limite ⇒
  `PayloadTooLarge` (413) sem criar arquivo. O mesmo limite vale para o backup
  pré-migração e para o snapshot de segurança pré-restauração. Retorna
  `BackupFileRecord`.
- `list_backups()` lista `.atrium-backup` em `backups/` (inclui snapshots
  pré-restauração), ordenados por nome; `read_backup_file(nome)` valida forma
  com `EncryptedBackup::parse_json` (mensagens do Senda).
- `restore_backup_text(json, actor)`, `restore_backup_payload(&backup, actor)`
  e `restore_backup_file(nome, actor)`:
  1. recusam texto acima de `StorageLimits::max_backup_bytes` (padrão
     **10.000.000**, limite de transporte do restore no Senda) com 413 antes
     de parsear;
  2. validam formato, payload, checksum malformado, vínculo divergente de
     `workspaceId` (`outro escritório`), decifragem (chave errada/adulteração ⇒
     `Falha ao descriptografar o backup...`) e checksum SHA-256 (`Falha de
     integridade...`) usando `atrium-security`;
  3. validam/migra o estado contido: schema futuro ⇒ `FutureSchema` (422);
     schema antigo ⇒ `run_state_migrations`; estado inválido ⇒
     `O estado contido no backup é inválido: ...` (400); falha de migração ⇒
     `O estado contido no backup não pôde ser migrado: ...` (400). **Backup
     sem `workspaceId`**: a validação de schema/estado ocorre antes da recusa
     `O arquivo de backup não declara o escritório de origem...`, preservando o
     422 de schema futuro e o 400 de estado inválido (ordem do Senda);
  4. só então adquirem a seção crítica do workspace, leem o estado atual,
     criam o snapshot `safety-snapshot-pre-restore-<timestamp>-<8hex>.atrium-backup`
     com `purpose = pre-restore-safety-snapshot` e `sourceRevision` da revisão
     atual (quando há estado legível), e gravam o estado restaurado com a
     revisão atual capturada (escrita atômica, nova revisão). Em modo de
     recuperação/schema futuro com arquivo legível, os bytes brutos do
     `app-state.json` também são copiados para `recovery/` antes da gravação
     degradada; estado ausente/ilegível não gera snapshot e a saúde volta a
     `READY`.
  5. Qualquer recusa ocorre antes de qualquer escrita: bytes, revisão e
     snapshots permanecem intactos.
- `restore_pre_migration_backup(nome, actor)` aceita o envelope bruto gravado
  em `migrations/pre-migration/` (decifra, migra de volta ao schema 12 e grava
  com snapshot de segurança) ou um `.atrium-backup` padrão (valida workspace e
  integridade). Nomes com travessia/separadores ⇒ `InvalidFileName` (400);
  arquivo ausente ⇒ `BackupNotFound` (400). O limite `max_backup_bytes`
  (padrão 10.000.000) também se aplica a esse caminho, inclusive para o
  envelope bruto pré-migração; acima do limite ⇒ `PayloadTooLarge` (413) sem
  alterar o estado.

## 5. Recuperação e observabilidade

- `StoreStatus`: `INITIALIZING`, `NEW_INSTALL`, `READY`, `RECOVERY_REQUIRED`,
  `FUTURE_SCHEMA_ERROR`. `StoreStatus::as_str()` devolve exatamente os textos
  de `storeStatus`; `integrity()` devolve `ok` para `READY`/`INITIALIZING` e
  `degraded` nos demais (`NEW_INSTALL` incluído), igual a `/api/health` do
  Senda.
- `StoreHealth::{store_status, store_integrity, is_ready, is_write_blocked}`
  espelham o contrato de `/api/health`.
- `RecoveryDetails` serializa em `camelCase` (`reason`, `file`, `error`, `at`,
  `foundVersion`, `expectedVersion`, `message`), omitindo campos ausentes.
  Motivos (`health::reasons`): `ARQUIVO_JSON_CORROMPIDO`,
  `FALHA_DESCRIPTOGRAFIA`, `PRE_MIGRATION_BACKUP_FAILED`, `MIGRATION_FAILED`,
  `STARTUP_MIGRATION_SAVE_FAILED`, `VALIDATION_FAILED`, `FUTURE_SCHEMA`.
- Quarentena: o conteúdo bruto é copiado para
  `recovery/app-state-corrupt-<timestamp>.json` (0600, atômico, sem
  sobrescrever quarentena anterior no mesmo instante via sufixo), o arquivo
  original corrompido **não** é apagado e a escrita fica bloqueada (423) até
  restauração explícita de backup. `list_recovery_files()` lista os arquivos.
  Bytes inválidos em UTF-8 são copiados sem perda.
- **Corrupção descoberta em runtime:** se o arquivo for corrompido depois do
  boot, `load()`/`save()` devolvem `StateUnreadable` (500; em UTF-8 inválido
  não vira `Io`) sem alterar saúde nem criar quarentena, como o
  `readAppStateEnvelope` do Senda; um novo `init()` (restart) ou a restauração
  de backup reclassificam/quarentenam e retornam a saúde a `READY`. Em
  recuperação por estado corrompido, `load()` devolve `StateUnreadable`; em
  recuperação operacional (`PRE_MIGRATION_BACKUP_FAILED`/
  `STARTUP_MIGRATION_SAVE_FAILED`) devolve `RecoveryRequired` (423).

## 6. Limites de payload/estado

- `MAX_STATE_PAYLOAD_BYTES = 16_000_000`: teto do JSON compacto do estado em
  `save` (transporte do flush `/api/state` do Senda); exceder ⇒
  `PayloadTooLarge` (413) sem gravação parcial. O estado acima do antigo teto
  de 3 MB é aceito normalmente.
- `MAX_BACKUP_RESTORE_BYTES = 10_000_000`: teto do texto JSON de backup na
  restauração/leitura limitada (limite de transporte da rota de restore).
- `StorageLimits { max_state_bytes, max_backup_bytes }` permite ajustar ambos
  (testes/configuração).
- Limites de conteúdo (coleções ≤ 100.000 itens, cálculos ≤ 200 registros de
  150.000 caracteres, despesas recorrentes ≤ 200, regras de importação ≤ 150,
  chaves perigosas) vêm de `atrium_core::validate_state`.

## 7. Lock de instância única

`WorkspaceLock` encapsula `atrium_security::InstanceLock`:

- `WorkspaceLock::acquire(data_directory)` / `acquire_with_options(...)`
  usam a trava exclusiva do SO em `<raiz de dados>/atrium-instance.lock`, liberada no
  encerramento forçado, e mantêm `temp_dir()/atrium-instance-<16 hex>.lock` para a
  exclusão com a beta.1, a beta.2 e o Senda. Falha fechada com
  `InstanceLockUnverifiable`, `InstanceLockUnavailable` ou
  `InstanceLocked { holder_pid }`, conforme a política do crate de segurança. Backup,
  restauração e listagens ignoram os arquivos da trava.
- `StateStore::acquire_instance_lock()` delega usando `data_directory()` (raiz
  de dados, compartilhada por todos os workspaces). Segundo store/processo no
  mesmo diretório falha com `InstanceLocked`; o guard libera no `Drop` ou por
  `release()`/`release_with_token(...)`; `Debug` redige o token.
- O servidor deve adquirir o lock antes de abrir sockets, registrar
  `[ATRIUM_INSTANCE_LOCKED]` e liberar em SIGINT/SIGTERM. Riscos operacionais
  (zumbi no Linux, takeover órfão, versão antiga com outro `%TEMP%`) estão
  documentados em `crates/atrium-security/docs/API.md`.

## 8. Erros tipados (`StorageError`)

| Variante | HTTP | Quando |
|---|---|---|
| `InvalidWorkspaceId` / `InvalidWorkspacePath` | 400 | Workspace fora do padrão ou fora de `workspaces/`. |
| `InvalidState` / `CorruptedState` | 400 / 500 | Estado de entrada inválido / estado de disco corrompido ou violação de domínio. |
| `FutureSchema { found, current }` | 422 | Schema > 12 (entrada, migração, disco ou backup). |
| `StateUnreadable` | 500 | Estado corrompido/ilegível no boot/recuperação ou após o boot (`O estado criptografado não pôde ser aberto.`). |
| `RecoveryRequired(Box<RecoveryDetails>)` | 423 | Escrita/operação bloqueada em modo de recuperação ou schema futuro. |
| `RevisionConflict { current_revision }` | 409 | Revisão esperada ausente/divergente; devolve a revisão vigente. |
| `PayloadTooLarge { limit_bytes }` | 413 | Estado/backup acima do limite de transporte. |
| `BackupInvalid(msg)` | 400 | Backup inválido/adulterado/outro escritório/schema inválido. |
| `BackupNotFound(name)` / `InvalidFileName(name)` | 400 | Arquivo ausente / nome com travessia ou extensão inválida. |
| `Core(CoreError)` / `Security(SecurityError)` | do erro interno | Encapsula erros de domínio/segurança não mapeados acima. |
| `Io { operation, message }` / `LockPoisoned` | 500 | Falha de E/S / mutex envenenado. |

Mensagens são em português do Brasil e reproduzem as do Senda nas fronteiras
equivalentes. `error_code()` devolve `None` para o 409 de `/api/state` (como o
Senda); rotas de processo podem usar `atrium_security::REVISION_CONFLICT_CODE`.

## 9. Limitações e diferenças documentadas

- **Estado em texto puro:** o Senda não lê `app-state.json` sem envelope
  cifrado; o arquivo em texto puro entra em quarentena
  (`FALHA_DESCRIPTOGRAFIA`). O suporte legado é apenas o envelope do
  `TenantContext` (`LegacyTenantStateEnvelope`) e schemas antigos dentro do
  payload cifrado.
- **Segredo legado de IA (`settings.geminiApiKey`):** o passo 5→6 remove a
  chave do estado, mas a escrita do arquivo cifrado `ai-secrets.json` (e o
  formato `version: 2`/provedores) pertence ao servidor/segurança e não é
  feita por este crate. Se a gravação desse segredo falhar, o estado antigo
  permanece intacto (o servidor decide o bloqueio); aqui não há extração para
  arquivo separado.
- **`collapseDuplicateProcessRows`:** o Senda colapsa linhas duplicadas de
  processos durante o save; esse helper de domínio não está portado em
  `atrium-core` e não é aplicado aqui (o servidor pode chamar a deduplicação
  de domínio antes do `save`).
- **Sanitização/sobreposição de coleções e autoridade do cliente:** remoção de
  chaves perigosas por sanitização, filtragem por escopo privado/RBAC,
  preservação de coleções autoritativas (`documents`, `communications`,
  `officeExpenses`), merge de publicações por flush e auditoria de flush
  continuam no servidor; o store rejeita chaves perigosas via validação e
  reexporta `sanitize_state`/`sanitize_value`.
- **Máquina de estados de IA/feedback/runtime:** `runtime.json` e outros
  arquivos auxiliares apenas têm caminhos previstos em `WorkspacePaths`; a
  persistência/quarentena detalhada do runtime e o rebuild explícito ficam
  com o servidor. O `StateStore` cobre o `app-state.json`, backups,
  pré-migração e quarentena do estado.
- **Migrações e objetos JSON:** `settings`/`configuration` inválidos (inclusive
  arrays) são normalizados para `{}` em vez de deixar a validação falhar como
  o `typeof [] === 'object'` do JS; registros de publicação efetivamente
  fundidos no passo 10→11 passam pelo tipo `Publicacao` do core (campos
  desconhecidos preservados em `extra`, omissões de campos vazios/false
  normalizadas e campos de tipos divergentes normalizados conforme descrito
  acima), enquanto registros não afetados permanecem idênticos ao JSON de
  entrada. A regra de conflito de tratamento do Senda é aplicada por wrapper no
  storage; `atrium_core::merge::merge_pair` continua estrito para chamadas
  diretas (follow-up sugerido no core, sem edição de outro crate nesta entrega).
- **Symlinks (decisão documentada):** os caminhos de dados não recusam symlinks
  (`symlink_metadata`/`O_NOFOLLOW` não são usados), como no Senda; travessia por
  `..`, separadores, NUL e workspace fora do padrão é recusada, e o diretório
  de dados é 0700. Um symlink plantado pelo mesmo usuário no diretório de dados
  pode ser seguido; endurecimento com recusa de symlink fica como follow-up.
- **IDs de auditoria da migração 10→11:** o JS usa `Date.now()`/`randomBytes`
  para entradas de fusão; aqui os IDs são determinísticos a partir do
  contexto/índice, mantendo o mesmo formato e a deduplicação de conflitos por
  hash (`aud-merge-conflict-<sha256[:24]>`).
- **Backup pré-migração:** como no Senda, o arquivo
  `pre-migration-*.atrium-backup` contém o **envelope cifrado bruto** do
  estado anterior (não o formato `.atrium-backup` v2). A restauração
  dedicada reconhece esse envelope e também um `.atrium-backup` padrão.
- **Limite de restauração:** `max_backup_bytes` (padrão 10 MB, limite de
  transporte do restore no Senda) limita a leitura/restauração e também a
  criação de backups, snapshots de segurança e backups pré-migração. Um estado
  válido próximo de 16 MB gera backup em JSON acima de 10 MB; nesse caso o
  cofre falha fechado com `PayloadTooLarge` (413) sem gravar arquivo nem
  sobrescrever o estado. Ajuste `StorageLimits::max_backup_bytes` se precisar
  de backups maiores; isso vale também para `restore_pre_migration_backup`
  (`pre-migration-*.atrium-backup`).
- **Ordem de `audit`:** a ordenação usa timestamps ISO 8601 parseáveis; `at`
  numérico/ inválido cai em 0 (o Senda usa `new Date(valor || 0)`).
- **Clock:** `format_iso8601_ms` cobre o intervalo de datas do calendário
  civil implementado em `atrium-core` (anos positivos); não representa anos
  negativos/fora do calendário gregoriano usual.
- **Lock:** o `StateStore` não adquire o lock automaticamente; o servidor deve
  chamar `acquire_instance_lock()` no boot e manter o guard durante a vida do
  processo. A trava principal fica no diretório de dados; o lock em temp existe só
  para as versões antigas. Testes cobrem mesmo processo, lock órfão, takeover e **processo
  real** (`Command` do binário de teste segurando o lock).
