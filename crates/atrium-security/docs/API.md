# API e integração — `atrium-security`

Este documento descreve a API pública do crate, os formatos compatíveis com o
ATRIUM Senda (v3.5.1) e o encaixe previsto em `atrium-storage`
e `atrium-server`. Ele não substitui os specs do Senda; registra o que já está
pronto e o que pertence a outras camadas.

- **Estado:** pronto para consumo por `atrium-storage` e `atrium-server` nas
  primitivas abaixo; as rotas HTTP de gestão de conta, MFA, step-up,
  troca/redefinição de senha, convites, aprovação, papéis, transferência de
  titularidade e snapshot cifrado de sessões **ainda não estão ligadas** no
  `atrium-server` (estado na `main c1a0285`). Persistência de estado/backup e
  ledger de auditoria ficam fora deste crate.
- **Dependências:** todas pure Rust (`aes-gcm`, `sha2`, `sha1`, `hmac`,
  `scrypt`, `base64`, `rand`, `subtle`, `serde`, `serde_json`, `thiserror`,
  `zeroize`, `qrcode` com apenas `std`+`svg`; dev: `proptest`, `tempfile`).
  Nada exige compilador C.
- **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace) e sem
  `unwrap()`/`expect()` em caminho de produção.

## Resumo do que está pronto

| Área | Módulo | Situação |
|---|---|---|
| AES-256-GCM e envelopes | `crypto` | Pronto: payload interno, estado (inclusive legado sem `revision`), envelope legado de tenant explícito, envelope versionado (cofre v2), documentos, backup `.atrium-backup` com contrato JSON Rust→Senda |
| Codificações | `encoding` | Pronto: base64 padrão, base64url sem padding, base32 RFC 4648, hex minúsculo |
| Erros tipados | `error` | Pronto: `SecurityError` com `status_code()` e `error_code()` |
| Tokens e revisão/ETag | `tokens` | Pronto: tamanhos do Senda, `Revision`, conflito 409, ETag escopado por principal |
| Senha e scrypt | `password` | Pronto: scrypt N=32768/r=8/p=1/keylen=64, salt 16 B, política de força; ajuda de chave de workspace (extensão) |
| Recuperação de MFA | `recovery` | Pronto: 8 códigos `DDDDD-DDDDD`, HMAC-SHA256 com salt de 16 B obrigatório, consumo único, normalização de espaços |
| Sessão/CSRF/step-up | `session` | Pronto: token 32 B, CSRF 24 B, TTLs 8 h/30 min/10 min, `step_up_valid_at` fail-closed contra skew futuro/zero, `revoke_all_for_user_in_workspace`, dispositivo confiável 48 B + `add_trusted_device` com cota, cookies, token de setup HMAC e `Debug` redigido |
| TOTP RFC 6238 | `totp` | Pronto: HMAC-SHA1, 6 dígitos, 30 s, janela ±1, `TotpReplayGuard` monotônico |
| RBAC | `rbac` | Pronto: 26 permissões, 9 papéis de fábrica, papéis próprios por workspace, titularidade, escalonamento, Secretaria legada |
| Throttle persistente | `throttle` | Pronto: 3 barreiras, backoff progressivo, hidratação/serialização e leitura/escrita de `security.json` |
| Lock de instância | `instance_lock` | Pronto: trava exclusiva do SO no diretório de dados, lock compatível com beta.1/beta.2/Senda no temporário, recuperação segura contra reutilização de PID, takeover e liberação segura |
| Credenciais judiciais | `judicial_credentials` | Pronto: modelo A1/PFX + senha + OAB/UF + TOTP/otpauth/otpauth-migration, envelope AES-256-GCM vinculado a schema/workspace, cofre por workspace, rotação por re-encrypt, QR SVG puro, redação de segredos |
| Migração Google Authenticator | `otpauth_migration` | Pronto: decodificador pure-Rust do protobuf `MigrationPayload` (`otpauth-migration://offline?data=...`), sem novas dependências, limites anti-DoS, `Zeroizing` e redação completa |
| Tokens com domínio (interno) | `domain_token` | Pronto (privado ao crate): HMAC-SHA256 com prefixo de domínio `<domínio>.<base64url(JSON)>.<base64url(MAC)>`, segredo ≥ 32 B, teto de tamanho, comparação em tempo constante e `Zeroizing` |
| MFA de conta | `mfa` | Pronto (primitiva; HTTP pendente): ativação/rotação (`begin_mfa_enroll`, `rotate_mfa_totp`, `confirm_mfa_enroll`), desativação, regeneração de códigos e verificação de segundo fator |
| Provas de step-up | `step_up` | Pronto (primitiva; HTTP pendente): 5 escopos (`vault:write`, `account:mfa`, `account:password`, `office:ownership`, `backup:restore`), emissão/verificação/consumo com `StepUpReplayCache` limitado e `hydrate` validado |
| Gestão de contas e convites | `account` | Pronto (primitiva; HTTP pendente): `WorkspaceAccounts`, troca/redefinição de senha uniforme, convites (`MAX_TOTAL_INVITES = 512`), aprovação/suspensão/reativação, alteração de papel com RBAC estrito, transferência de titularidade com step-up e getters de persistência |
| Snapshot cifrado de sessões | `session_snapshot` | Pronto (primitiva; HTTP/disco pendentes): envelope AES-256-GCM `atrium-sessions-snapshot-v1`, teto `MAX_SNAPSHOT_BYTES = 4 MiB`, precedência de `WorkspaceMismatch` e descarte seletivo na hidratação |
| Testes | `src/*` e `tests/*` | Pronto: vetores Node/RFC, tamper/chave errada/nonce, proptest, concorrência, persistência, `Debug` redigido, legado sem `revision`, contrato JSON de backup e `tests/account_security.rs` (regressões R1/R2 e matriz 5-way de confusão de domínio) |

Nada neste crate abre rotas HTTP, lê cookies/headers, grava ledger de
auditoria, migra schema de estado ou entrega e-mails de redefinição/convite.
As primitivas puras de gestão de conta, MFA, step-up, convites e snapshot de
sessões ficam aqui; o `atrium-server` as liga às rotas HTTP e ao disco.

## Formatos compatíveis com o Senda

### 1. Payload AES-256-GCM interno (`AesGcmPayload`)

Formato exato de `SecurityManager.encrypt`/`decrypt` (`lib/security.mjs`),
codificado em JSON com base64 padrão (com padding) e sem AAD:

```json
{
  "iv": "<base64 de 12 bytes>",
  "tag": "<base64 de 16 bytes>",
  "ciphertext": "<base64 do texto cifrado>"
}
```

- Chave: exatamente 32 bytes; `EncryptionKey::from_base64` lê
  `AUTH_ENCRYPTION_KEY` (base64 padrão). `Debug` nunca mostra a chave e a
  memória é zerada com `zeroize`.
- Nonce: 12 bytes novos de `OsRng` em `encrypt_bytes`/`encrypt_text`/
  `encrypt_json`/`encrypt_document_bytes`; `encrypt_with_nonce` existe só para
  vetores determinísticos e está documentado como uso restrito a testes.
- `decrypt_bytes`/`decrypt_text` devolvem sempre `SecurityError::DecryptionFailed`
  para chave errada, tag/ciphertext/iv adulterados ou tamanho inválido, sem
  diferenciar a etapa.
- `decrypt_json<T>` valida JSON depois de abrir; JSON inválido é
  `SecurityError::InvalidInput("Conteúdo descriptografado não é JSON válido.")`.
- `EncryptionKey::from_base64` e `parse_session_secret` decodificam em cópia
  `Zeroizing` (zerada ao sair de escopo) e `parse_session_secret` devolve
  `Zeroizing<Vec<u8>>`.
- Higiene de `Debug`: `EncryptionKey`, `GeneratedRecoveryCodes`
  (`codes`/salt/hashes), `Session` (`csrf_token`), `CreatedSession` (`token` e
  sessão), `SessionStore` (apenas quantidade), `TrustedDevice` (hashes de
  token/UA) e `InstanceLock` (`token`) redigem os segredos; não há impressão de
  códigos, tokens, CSRF ou hashes em `format!("{:?}", ...)`.

Vetor de referência do Node está nos testes (`crypto::tests::vetor_node_aes_256_gcm`):
chave `00..1f`, nonce `00..0b`, texto `"estado sintetico atrium"`.

### 2. Envelope de estado (`StateEnvelope`)

Espelha `saveAppStateDirectUnlocked` de `server.mjs`:

```json
{
  "version": 1,
  "schemaVersion": 12,
  "appVersion": "3.5.1",
  "algorithm": "aes-256-gcm",
  "revision": "<24 caracteres base64url>",
  "encrypted": { "iv": "...", "tag": "...", "ciphertext": "..." },
  "updatedAt": "2026-01-01T00:00:00.000Z"
}
```

- `StateEnvelope::encrypt` recebe o JSON já serializado, `schemaVersion`,
  `appVersion`, `Revision` e `updatedAt` fornecido pelo chamador.
- `decrypt` confere `version == 1` e `algorithm == "aes-256-gcm"` antes de
  abrir (erros `UnsupportedEnvelopeVersion`/`UnsupportedAlgorithm`, HTTP 400).
- `revision` tem `#[serde(default)]`: envelopes sem esse campo desserializam
  com `revision == ""`; `revision_or_updated_at()` reproduz o fallback de
  leitura do Senda (`envelope.revision || envelope.updatedAt || null`) e
  devolve `updatedAt`. `revision_value()` nesse caso retorna `InvalidRevision`
  (não há revisão de 18 bytes para conflito otimista).
- O Senda usa `revision: randomBytes(18).toString('base64url')` (24
  caracteres). Gravação, conflito e validação de schema do corpo ficam em
  `atrium-storage`/`atrium-core`.

**Shape legado do `TenantContext`** (`lib/tenant/tenant-manager.mjs`): arquivos
`app-state.json` criados pelo `TenantManager` gravam
`{ "version": 12, "encrypted": ..., "updatedAt": "...", "revision": "<24 hex>" }`
— `version` é `CURRENT_SCHEMA_VERSION` (não 1), `revision` são 12 bytes em
hexadecimal, e **não há** `schemaVersion`, `appVersion` nem `algorithm`. Esse
shape é suportado por tipo explícito, não pelo `StateEnvelope`:

- `LegacyTenantStateEnvelope { version, encrypted, updated_at, revision }`
  (Serde lê `updatedAt`; `revision` é opcional com fallback para `updatedAt`).
- `validate()` recusa `version == 0` (`InvalidInput`) e `revision` presente que
  não tenha 24 caracteres hexadecimais (12 bytes; `InvalidRevision`).
- `schema_version()` expõe a versão do schema para `atrium-storage` comparar
  com a versão corrente (migração/422); `decrypt(&key)` valida a forma e
  descriptografa. `revision_or_updated_at()` devolve a revisão hex opaca (o
  Senda não valida seu formato) ou `updatedAt`.
- `StateEnvelope` **continua recusando** esse shape (faltam campos
  obrigatórios); o storage deve escolher explicitamente entre
  `StateEnvelope` (formato do servidor) e `LegacyTenantStateEnvelope` (tenant
  legado) e, após migrar, regravar no formato atual. O fallback de `revision`
  ausente vale para os dois tipos.

### 3. Envelope versionado (`VersionedEnvelope`)

Usado por runtime, documentos, e-mail, segredos, IA e cofre judicial:

```json
{ "version": 1, "algorithm": "aes-256-gcm", "encrypted": { ... } }
```

O cofre judicial legado do Senda (`lib/judicial/credential-manager.mjs`)
grava `version: 2`, `algorithm: "aes-256-gcm"`, `updatedAt` ISO e `encrypted`
e continua legível com `VersionedEnvelope::with_updated_at(2, payload,
"2026-...")`; `new(1, payload)` omite `updatedAt`; `validate(expected_version)`
e `decrypt_text/decrypt_bytes` exigem a versão esperada. O módulo novo
`judicial_credentials` usa um envelope próprio com `schema` e `workspaceId`
(seção 14) e **não** regrava automaticamente arquivos legados do Senda. Ao
ler arquivos do Senda, o servidor deve passar a versão esperada do arquivo
(1 ou 2) e mapear `DecryptionFailed` para a mensagem da fronteira (`O conteúdo
documental criptografado não pôde ser aberto.`, `Falha ao abrir as credenciais
judiciais criptografadas.`, `O estado criptografado não pôde ser aberto.`).

### 4. Documentos, e-mail e arquivos de segredo

- **Documentos** (`document-storage-provider.mjs`): o texto puro cifrado é
  `base64(binário)` e o arquivo é `{ "version": 1, "algorithm": "aes-256-gcm",
  "encrypted": payload }`. Use `encrypt_document_bytes` /
  `decrypt_document_bytes`; o formato é base64 duplo, como no Senda.
- **E-mail/segredos** (`email-service.mjs`, `server.mjs`): mesmo envelope
  versionado 1 com `encrypted` contendo JSON. Use `encrypt_json` /
  `decrypt_json` + `VersionedEnvelope`.
- **Cofre judicial legado** (`credential-manager.mjs`): `version: 2` com
  `updatedAt`; um arquivo por escritório (`judicial-integrations.json`),
  escrita atômica 0600 fica a cargo do chamador (o Senda serializa mutações
  por arquivo). O cofre novo em Rust está na seção 14.

### 5. Backup `.atrium-backup` (`EncryptedBackup`)

Formato padrão emitido (`atrium-encrypted-backup-v2`, com `workspaceId` e
`format`/algoritmo autenticados via AAD AES-256-GCM); backups legados do
Senda (`atrium-encrypted-backup-v1`, sem AAD) continuam aceitos na leitura
com aviso de auditoria na restauração:

```json
{
  "format": "atrium-encrypted-backup-v2",
  "createdAt": "2026-01-01T00:00:00.000Z",
  "createdBy": "titular.sintetico",
  "appVersion": "3.5.1",
  "workspaceId": "ws-sintetico",
  "purpose": "pre-restore-safety-snapshot",
  "sourceRevision": "<revisão>",
  "encryptedState": { "iv": "...", "tag": "...", "ciphertext": "..." },
  "checksum": "<sha256 hex de 64 caracteres do JSON puro>"
}
```

- `purpose` e `sourceRevision` são opcionais e omitidos quando `None`; na
  criação, `createdBy` vazio vira `"system"` e `purpose`/`sourceRevision`
  vazios são normalizados para `None`/omitidos, como `createdBy || 'system'` e
  o spread condicional do Senda. `checksum` é opcional na leitura
  (`Option<String>`, ausente aceito como backup legado sem verificação; string
  presente precisa ser 64 hex).
- `EncryptedBackup::parse_json` valida a forma e reproduz as mensagens do
  Senda: `Formato de arquivo de backup inválido.`, `Formato ou versão do
  arquivo de backup não é suportado.`, `Payload criptografado do backup é
  inválido ou está ausente.`, `Checksum do backup possui formato inválido.`.
- `EncryptedBackup::decrypt` / `decrypt_encrypted_backup` reproduzem:
  `Falha ao descriptografar o backup. Verifique se a chave do escritório é a
  mesma.`, `Falha de integridade: o checksum do backup não confere.`, `Este
  arquivo de backup pertence a outro escritório e não pode ser restaurado
  neste ambiente.`, `O arquivo de backup não declara o escritório de origem e
  não pode ser restaurado.`.
- `create_encrypted_backup` valida o contrato JSON Rust→Senda com
  `validate_senda_compatible_json`, calcula o SHA-256 hex do texto puro e cifra
  com nonce novo. O texto precisa ser um **objeto JSON compacto** (sem espaços
  fora de strings) e cada número precisa sobreviver a `JSON.parse`/`JSON.stringify`:
  - inteiros entre `-9007199254740991` e `9007199254740991`
    (`MAX_SAFE_JS_INTEGER`); acima de 2^53−1 perdem precisão no `JSON.parse`;
  - `1.0`/`-0.0` (integrais com ponto) e notação exponencial (`1e2`, `1e-7`,
    `1e21`) são recusados, porque o JS muda o texto (`1.0` → `1`, `1e2` →
    `100`);
  - frações decimais simples na forma mais curta (ex.: `1.5`, `0.1`) são
    aceitas; `1.50` ou frações que o `parse` arredonda são recusadas. Frações
    fora de `1e-6 <= |x| < 1e21` (onde o JS usa expoente) devem viajar como
    strings decimais.
  - chaves de objeto que pareçam índices de array (`"0"`, `"1"`, ...) são
    reordenadas pelo JS antes dos demais nomes e devem ser evitadas no estado
    persistido.
- **Checksum/leitura:** o Senda recalcula o checksum sobre
  `JSON.stringify(JSON.parse(texto))`; aqui a conferência é sobre os bytes
  exatos descriptografados. Backups criados pelo Senda (`JSON.stringify(state)`)
  coincidem com os bytes exatos. Para o caminho Rust→Senda, o contrato acima é
  validado na criação; ainda assim, o storage deve preservar o mesmo objeto
  serializado até a gravação. Bytes com formatação diferente (por exemplo JSON
  indentado ou números fora do contrato) podem falhar no Senda e são recusados
  na conferência por bytes.
- **JSON inválido após decrypt:** `EncryptedBackup::decrypt` faz o parse JSON
  logo após a decifragem (antes do checksum), como o `try { decrypt;
  JSON.parse }` do Senda; texto que não é JSON válido retorna
  `Falha ao descriptografar o backup. Verifique se a chave do escritório é a
  mesma.`, sem vazar detalhe e sem cair em erro de integridade.
- **Fora deste crate:** validação de schema/estado (`validateAppState`), 422 de
  schema futuro, migrações 1→12 e regravação do estado restaurado com
  `currentEnv.revision`.

### 6. Revisão, conflito e ETag

- `Revision::generate()`: 18 bytes de `OsRng` em base64url sem padding (24
  caracteres). `Revision::parse` valida forma exata (sem padding, 18 bytes,
  re-codificação igual); `FromStr`/Serde usam essa validação.
- `check_expected_revision(Some(current), expected)` devolve
  `RevisionConflict` (409) quando falta ou diverge; sem revisão atual aceita
  qualquer valor. `check_expected_revision_str` cobre o texto cru do corpo
  HTTP (ausente, vazio ou divergente conflitam).
- `principal_tag(...)` usa exatamente
  `workspaceId:username:accessMode:officeRoleId:isPrincipal(1|0):teamIds:permissions`
  com `teamIds` na ordem recebida e permissões ordenadas.
- `state_etag(revision, principal_tag)` = aspas + primeiros 32 hex de
  `sha256("<revision>:<principalTag>")`. `etag_matches(if_none_match, etag)`
  aceita igualdade forte e `W/<etag>`, como `state-routes.mjs`. O servidor deve
  enviar `Vary: Cookie` e só responder 304 para o mesmo principal.
- Revisão de conflito (409) usa a mensagem do Senda:
  `Os dados foram atualizados em outra aba ou pelo importador. Recarregue a
  Central antes de salvar.`. `SecurityError::error_code()` devolve `None` para
  `RevisionConflict` (o 409 de `/api/state` não tem código no Senda); rotas de
  acesso a processo que precisem do `409 REVISION_CONFLICT` usam a constante
  `REVISION_CONFLICT_CODE`.

### 7. Senhas e scrypt

- `ScryptParams::SENDA_PASSWORD`: `N=32768` (`log_n=15`), `r=8`, `p=1`,
  `key_len=64`; validação rejeita parâmetros inválidos e memória estimada
  acima de 64 MiB (limite `maxmem` do Node no Senda).
- `hash_password(senha, salt_base64)` = base64 de
  `scrypt(senha, bytes(salt_base64), 64, ...)`. Salt: 16 bytes em base64
  (`generate_salt_base64`). `verify_password` compara em tempo constante e
  devolve `false` para salt/hash malformados.
- `validate_password_strength`: 10–128 unidades UTF-16 (como
  `String.length` no JS) e ao menos 3 entre minúsculas, maiúsculas, dígitos e
  símbolos; mensagens iguais às do Senda (`A senha deve ter entre 10 e 128
  caracteres.`, `Combine ao menos três grupos: ...`).
- `derive_key_scrypt(password, salt, &params)` é genérico.
  `derive_workspace_key(password, salt_base64)` deriva uma chave AES-256 com
  N=32768/r=8/p=1/keylen=32/salt — **extensão documentada**: o Senda não deriva
  a chave do estado por scrypt; `AUTH_ENCRYPTION_KEY` já chega pronta (32 B em
  base64). Não use essa extensão para abrir arquivos existentes do Senda.
- `EncryptionKey::parse_session_secret` valida `AUTH_SESSION_SECRET` em
  base64url com pelo menos 32 bytes (mensagem do Senda) e devolve
  `Zeroizing<Vec<u8>>`. `InvalidEncryptionKey` usa a mensagem do Senda:
  `AUTH_ENCRYPTION_KEY deve conter exatamente 32 bytes em base64.`.

### 8. Tokens e tamanhos do Senda

`random_token_base64url(n)` usa `OsRng` e base64url sem padding.

| Bytes | Caracteres | Uso no Senda |
|---|---|---|
| 12 | 16 | id aleatório de dispositivo confiável (`TRUSTED_DEVICE_ID_BYTES`) |
| 16 | 22 | salt de senha/recuperação; token local do `InstanceLock` (extensão do crate, não emitido pelo Senda como arquivo) |
| 18 | 24 | revisão do estado, nonce de setup |
| 24 | 32 | token CSRF, nonce de convite |
| 32 | 43 | token de sessão, token do coletor, token de redefinição de senha |
| 48 | 64 | token de dispositivo confiável |

O token de setup assinado não é um aleatório de tamanho fixo: é
`base64url(JSON).base64url(HMAC-SHA256(segredo, corpo))` (seção 9), com nonce de
18 bytes (cadastro) ou 24 bytes (convite).

`sha256_base64url`, `sha256_hex` e comparações em tempo constante (`subtle`)
estão expostos; `constant_time_eq` devolve `false` para comprimentos
diferentes.

### 9. Sessão, CSRF, dispositivo confiável e setup

`Session` serializa com os nomes do Senda (`id`, `username`, `role`,
`officeRoleId`, `workspaceId`, `permissions`, `isPrincipal`, `teamIds`,
`csrfToken`, `createdAt`, `lastSeenAt`, `expiresAt`, `mfaVerified`,
`trustedDevice`, `stepUpAt`), em milissegundos Unix.

- `SessionStore::create`: token 32 B e CSRF 24 B novos; guarda a sessão
  chaveada por `sha256(token)` base64url; o token em claro não fica no mapa.
- Validade absoluta 8 h (`SESSION_MAX_AGE_MS`), inatividade 30 min
  (`SESSION_IDLE_MS`), step-up 10 min (`STEP_UP_TTL_MS`). Sessão vencida ou
  ociosa é removida no acesso sem distinguir o motivo.
- `authenticate(token, now_ms)` atualiza `lastSeenAt`; `require_csrf(token,
  Some(header), now_ms)` autentica primeiro (401 `Unauthenticated`, mensagem
  `Faça login para acessar a Central.`) e depois confere o CSRF em tempo
  constante (403 `CsrfInvalid`, mensagem `Validação de segurança da sessão
  ausente ou inválida.`). `assert_csrf` valida só o token contra a sessão.
- `mark_step_up`, `step_up_valid`, `Session::step_up_valid_at` (exige
  `at > 0 && now_ms >= at && now_ms - at <= STEP_UP_TTL_MS`, fail-closed contra
  skew futuro/zero), `revoke`, `revoke_all_for_user`,
  `revoke_all_for_user_in_workspace(workspace_id, username, except_token)`
  (limpa apenas as sessões do usuário dentro do `workspace_id` informado,
  preservando outros workspaces mesmo com o mesmo `username`), `cleanup`,
  `snapshot`/`restore_snapshot` (pares `[chave, sessão]`; sessão vencida não
  volta). Para snapshot versionado e cifrado com checagem de workspace, limites
  e descarte seletivo na hidratação, ver a seção 19 (`session_snapshot`).
- Dispositivo confiável: `create_trusted_device` cria token 48 B, id 12 B,
  `sha256(token)` e `sha256(User-Agent normalizado)` — corte em **500 unidades
  UTF-16** (`encode_utf16().take(500)`) seguido de `trim`, como
  `String(value).slice(0, 500).trim()` no Node, preservando o hash inclusive
  com emoji no limite — validade 30 dias. O hash é comparado em tempo constante
  contra token+UA.
- Cota de dispositivos: `create_trusted_device` **não** altera a lista; o
  chamador deve usar `add_trusted_device(&mut devices, ...)` (recomendado, faz
  criação + push + `retain_trusted_devices` atomicamente, como
  `createTrustedDevice` no Senda) ou chamar `retain_trusted_devices` após
  inserir. A retenção descarta expirados e mantém no máximo 10 no total
  (`TRUSTED_DEVICES_MAX`, os mais recentes no fim do vetor). Instantes aqui são
  ms Unix; o Senda grava `createdAt` ISO e `expiresAt` número — o servidor
  converte na fronteira de `security.json`.
- **Snapshot — subconjunto do formato do Senda:** `Session` serializa os campos
  listados acima e `TrustedDevice` serializa `id`, `tokenHash`,
  `userAgentHash`, `username`, `workspaceId`, `createdAt` (ms) e `expiresAt`.
  Campos extras do snapshot do Senda (`displayName`, `memberKind`,
  `workspaceName`, `onboarding`, `email`, `phone`, `avatar`, `oab`, `oabUf`,
  `judicialMonitoringEnabled` em sessão; `displayName`, `role`, `email`,
  `phone`, `avatar` em dispositivo) são ignorados na leitura e não são
  reproduzidos na escrita Rust→Senda; o servidor/`atrium-storage` deve
  recompor esses campos ao persistir, ou aceitar o subconjunto como gap
  documentado.
- Cabeçalhos de cookie prontos: `session_cookie_header(token, secure)`,
  `clear_cookie_header`, `clear_session_cookie_headers`,
  `trusted_device_cookie_header`, `clear_trusted_device_cookie_header`.
  Nomes: `keller_session` (emitido), `atrium_session` (legado aceito na
  leitura) e `keller_trusted`. Flags: `HttpOnly; SameSite=Strict; Path=/;
  Max-Age=...` e `; Secure` conforme configuração. Sessão/CSRF continuam
  resolvidos no backend; o crate não lê cookies nem headers.
- Token de setup: `SetupTokenPayload { nonce, expiresAt, purpose? }`,
  `sign_setup_token(secret, payload)` gera
  `base64url(JSON).base64url(HMAC-SHA256(segredo, corpo))`;
  `verify_setup_token` confere assinatura em tempo constante, nonce exato,
  expiração exata e finalidade (quando informada/fraca), além de
  `Date.now() < expiresAt`. `sign_setup_token_with_env_secret` valida o
  segredo base64url ≥32 B.

### 10. TOTP RFC 6238 e códigos de recuperação

- `generate_totp_secret`: 20 bytes aleatórios em base32 maiúsculo sem padding
  (32 caracteres), como o Senda.
- `hotp(secret, counter, digits) -> Result<String>` e
  `generate_totp(secret_base32, counter) -> Result<String>`; `totp_counter_at(now_ms)`
  usa passo de 30 s. `hotp` foi generalizado para os vetores de 8 dígitos do
  Apêndice B da RFC 6238 (SHA-1); o ATRIUM usa 6.
- `match_totp_step` tenta 0, −1, +1 (ignorando passo negativo), em comparação
  de tempo constante; `verify_totp` é a janela ±1 pura.
- `TotpReplayGuard { last_used_step }` (serializa como `totpLastUsedStep`, só
  quando presente) recusa código com passo menor ou igual ao último consumido
  e só avança depois de aceitar. `verify_and_consume` devolve o passo aceito;
  `check` pré-checa sem consumir. Persista o guard junto ao usuário (em
  `security.json`/estado de usuário) para sobreviver ao reinício. O erro de
  código inválido/replay é `SecurityError::InvalidInput` (400) nesta primitiva;
  a rota de login do Senda devolve 401 uniforme `Usuário ou senha inválido.` e
  as rotas de MFA/step-up devolvem 401/403 conforme o fluxo — o servidor deve
  remapear o status/mensagem conforme a rota.
- Códigos de recuperação: `generate_recovery_codes` gera 8 códigos
  `DDDDD-DDDDD` com salt novo de 16 B em base64 e hashes
  `base64url(HMAC-SHA256(salt, código))`; os códigos em claro só existem no
  retorno e `Debug` de `GeneratedRecoveryCodes` redige códigos/salt/hashes.
  `hash_recovery_code` exige salt decodificado de exatamente 16 bytes (salt
  vazio, inválido ou de outro tamanho retorna erro tipado).
  `consume_recovery_code(code, salt, &mut hashes)` aplica
  `normalize_recovery_code` (remove todos os espaços, como o `cleanCode` do
  login do Senda), exige formato `\d{5}-\d{5}`, compara contra todos os hashes
  em tempo constante e remove o hit — o segundo uso falha. Código errado,
  formato inválido e salt ausente/errado devolvem `false` sem distinguir.
  `is_recovery_code_format`/`validate_recovery_code_format` mantêm a checagem
  estrita de bordas usada pelo `consumeRecoveryCode` de baixo nível.

### 11. RBAC (`rbac`)

- `OFFICE_PERMISSIONS` (26), `permission_catalog()` com rótulo/risco/nota em
  português (`critico`/`alto`/`medio`/`baixo`), `MEMBER_KINDS`.
- Nove papéis de fábrica (`factory_roles`, `factory_role_by_id`,
  `public_role_catalog`, `is_factory_office_role`): `office_principal`,
  `office_manager`, `partner`, `associate`, `contractor`, `paralegal`,
  `intern`, `finance`, `operations`, com `memberKinds` e
  `defaultPermissions` idênticos a `lib/office/role-catalog.mjs`.
- `legacy_role_to_office_role`: `master_admin → office_principal`,
  `admin → office_manager`, demais `→ associate`.
- `RoleCatalog` substitui o `Map` global do módulo JS por estado explícito:
  `register_roles` (substitui todos os próprios; filtra papel de fábrica,
  inativo, permissões fora do catálogo/`office.principal` e tipos inválidos),
  `register_workspace_roles`, `clear_custom_roles`, `custom_roles`,
  `role_by_id(role_id, workspace_id)` (fábrica em qualquer escopo; próprio
  exige workspace igual, senão `None`), `public_roles`,
  `resolve_permissions(role_id, overrides, workspace_id)`,
  `has_permission`, `default_member_kind`,
  `assert_member_kind_matches_role` (400 com mensagens do Senda),
  `assert_can_grant_role` (409 `RoleEscalation` / 400
  `Papel do escritório inválido.` com workspace).
- `is_office_principal_member`, `assert_principal_mutation_allowed` (409 com
  `PRINCIPAL_PROTECTION_MESSAGE` para status ≠ `active` ou papel ≠
  `office_principal`), `assert_no_exclusive_principal_permission`
  (`PrincipalTransferRequired`, 409, código `PRINCIPAL_TRANSFER_REQUIRED`).
- Predicado legado da Secretaria: `is_secretary_workspace_restricted` (titular,
  `admin`/`master_admin` ou `office.manage` não são restritos; papel
  `secretary` é restrito em `shadow` e `enforced`), com as listas
  `SECRETARY_RESTRICTED_COLLECTIONS`, `SECRETARY_REDACTED_PROCESS_FIELDS` e
  `SECRETARY_ALLOWED_SEARCH_TYPES`. A filtragem/redação do estado fica em
  `atrium-core`/servidor, que deve usar esse predicado.

Persistência dos papéis próprios (`officeRoles` em `security.json`, incluindo
`active`, `createdAt`, `updatedAt`) e validação de nome/duplicidade por
workspace ficam no servidor/storage; `CustomOfficeRole` já desserializa esses
campos. Registro de papéis do Senda é global; aqui a instância é explícita,
então o servidor deve manter um `RoleCatalog` por processo e recarregá-lo
quando `officeRoles` mudar.

### 12. Throttle de autenticação (`throttle`)

`LoginAttempts` espelha os `loginAttempts` de `security.json`:

```json
{
  "attempt:198.51.100.10:ana": { "count": 3, "resetAt": 1700000060000, "blockedUntil": 0, "strikes": 0 },
  "account:ana": { "count": 0, "resetAt": 1700000060000, "blockedUntil": 1700000900000, "strikes": 1 }
}
```

- Baldes (`login_bucket_spec`): `attempt` 5 falhas/15 min, `account` 10,
  `address` 20, `setup` 10, `mfa`/`factoryReset`/`passwordChange` 5; janela 15
  min, bloqueio base 15 min, máximo 60 min, backoff dobrando por `strikes` até
  4×. Prefixo desconhecido (inclusive `reauth:`) usa o balde `attempt`.
- `assert_allowed`/`assert_allowed_keys` podam e devolvem
  `SecurityError::Throttled { retry_after_secs }` (429; `retry_after_secs` =
  `ceil((blockedUntil - now)/1000)`, pronto para o cabeçalho `Retry-After`);
  `retry_after_secs` e `is_blocked` expõem a consulta.
- `register_login_attempt`/`record_failure`/`record_failures` incrementam;
  `clear`/`clear_keys` limpam. No login, o sucesso limpa `attempt` e `account`,
  mas não `address` (anti-spraying compartilhado) — quem orquestra o login no
  servidor deve seguir essa ordem, como em `SecurityManager.login`.
- Chaves prontas: `login_keys(remote_address, username)` devolve
  `attempt`/`account`/`address`; também há `reauth_key`, `setup_key`,
  `mfa_key`, `factory_reset_key`, `password_change_key`.
  `remote_address` é **sempre o endereço do socket** (`peer_addr`); o crate não
  lê headers e a integração nunca deve passar `X-Forwarded-For`,
  `CF-Connecting-IP` ou `X-Real-IP`.
- Persistência: `LoginAttempts::write_to_security_state(&mut Value)` e
  `hydrate_from_security_state(&Value, now_ms) -> (LoginAttempts, changed)`
  operam no objeto **completo** de `security.json`, lendo/gravando o campo
  `loginAttempts` e preservando os demais campos. Para um `Value` que já seja
  o mapa direto (`{ "attempt:...": {...} }`) use `hydrate_map(&Value, now_ms)`;
  passar o mapa direto a `hydrate_from_security_state` devolve mapa vazio e
  `changed = false` (contrato explícito, sem adivinhação).
  `load_login_attempts_from_security_file` /
  `save_login_attempts_to_security_file` leem/gravam o arquivo inteiro com
  temporário 0600 + rename; a gravação re-serializa o objeto inteiro em JSON
  indentado (ordem de chaves/formatação podem mudar, semanticamente os demais
  campos são preservados), faz `fsync` do arquivo e `fsync` do diretório
  best-effort no Unix, e não serializa escritas concorrentes de outros
  processos — o servidor/`atrium-storage` deve manter a fila/lock de arquivo em
  volta da leitura-modificação-gravação. A hidratação descarta registros
  inválidos e vencidos (`now >= resetAt && blockedUntil <= now`), como o Senda,
  e deve rodar antes do primeiro save. O servidor continua responsável por
  salvar após falha/limpeza.
- Limitações do mapa: `LOGIN_ATTEMPT_MAX_ENTRIES = 2000`; a poda nunca evicta
  entrada ainda bloqueada ou dentro da janela (mesma regra do JS). O teto
  efetivo depende das entradas expirarem pela primeira poda.

### 13. Lock de instância (`instance_lock`)

- `instance_data_lock_path(data_directory)`: `<dados>/atrium-instance.lock`, a trava
  principal, exclusiva do SO (`File::try_lock`). Não depende de `%TEMP%`, é liberada
  quando o processo morre e o arquivo nunca é apagado. Para que apagá-lo não permita
  uma segunda instância, no Unix o próprio diretório também é travado e no Windows o
  arquivo é aberto sem `FILE_SHARE_DELETE`.
- `<dados>/atrium-instance.pid` guarda o PID do dono só para a mensagem de recusa.
- `instance_lock_path(data_directory)`: `temp_dir()/atrium-instance-<16 hex>.lock`, com os
  primeiros dígitos do SHA-256 do caminho absoluto, com links simbólicos resolvidos e, no
  Windows, em minúsculas. É o único arquivo que a beta.1, a
  beta.2 e o Senda conhecem. `instance_takeover_path` acrescenta `.takeover`.
- `InstanceLock::acquire(data_directory)` / `acquire_with_options`:
  1. adquire a trava principal; ocupada = `InstanceLocked { holder_pid }` (ou
     `InstanceLockUnavailable` se não houver PID vivo gravado);
  2. cria o lock compatível (0600), com o PID seguido de um sufixo de espaços que as
     versões antigas ignoram;
  3. se ele já existir, decide sob o diretório `.takeover` (0700, até 40 tentativas de
     50 ms): sobra com o sufixo desta versão é recuperada mesmo com PID reutilizado, a
     menos que no Unix ainda esteja travada (`InstanceLocked`); PID
     antigo vivo = `InstanceLocked`; PID antigo morto = recuperado; conteúdo sem PID ou
     link = `InstanceLockUnverifiable`; takeover ocupado = `InstanceLockUnavailable`.
  Se o diretório temporário não aceitar gravação, vale só a trava principal.
- A vida de um PID antigo é verificada por `/proc/<pid>` no Linux, `kill -0` em outros
  Unix e `tasklist /FI "PID eq <pid>" /FO CSV /NH` no Windows; consulta que falha, sem
  resposta ou com qualquer linha de processo conta como vivo.
- `cleanup_dead_instance_lock(data_directory) -> Result<bool>`: remove a trava compatível
  deixada por processo morto, sem tocar em PID vivo, sob o `.takeover` (relê o conteúdo
  antes de apagar). Devolve `Ok(true)` se removeu e `Ok(false)` se não havia trava ou se
  o dono está vivo. Falha fechada: conteúdo inválido/vazio, link/junction, takeover
  ocupado ou erro de E/S retornam `Err` (`InstanceLockUnverifiable`,
  `InstanceLockUnavailable` ou `SecurityIo`) e preservam o arquivo. O instalador chama
  antes de instalar, reverter e desinstalar; erro aborta a operação antes de alterar
  estado, versão ativa ou arquivos.
- `instance_lock_is_live(data_directory) -> bool`: consulta falha fechada usada pelo
  `uninstall` para não apagar dados com o ATRIUM aberto. Devolve `true` para trava do SO
  no diretório de dados, PID compatível vivo, formato desta versão com trava do SO,
  conteúdo vazio persistente ou sem PID positivo, link/diretório no lugar do lock e
  erro de metadado/leitura; devolve `false` apenas quando o arquivo realmente não existe
  ou quando há prova de PID morto/formato desta versão sem trava do SO. A leitura de
  conteúdo vazio faz uma espera curta (3 tentativas de 10 ms) para cobrir a janela em
  que a versão antiga cria o arquivo e só depois grava o PID.
- As checagens de trava do SO (`is_locked`/`is_data_dir_lock_held`) também são falha
  fechada: apenas `try_lock() == Ok(())` conta como livre; `WouldBlock`, erro de trava e
  erro de abertura (fora `NotFound`) contam como travado.
- Guard: `pid()`, `owner()`, `token()` (16 bytes base64url, redigido em `Debug`),
  `lock_path()`, `takeover_path()`, `is_held()`, `release()`,
  `release_with_token(token)`. A liberação só remove o lock compatível se ele ainda for o
  deste processo, é idempotente e destrava explicitamente a trava principal, para que um
  processo filho em criação não a mantenha presa. `Drop` libera automaticamente. O
  servidor deve chamar `release()` em SIGINT/SIGTERM antes de encerrar.
- Backup, restauração e listagens acessam arquivos por nome e não incluem os da trava.
- Trocar o diretório de dados por outro com o servidor ativo (restauração de cópia) não
  libera uma segunda instância: no Unix o dono mantém também o lock compatível travado; no
  Windows o arquivo aberto sem `FILE_SHARE_DELETE` deve impedir a troca (não verificado em
  Windows real).
- Limites conhecidos:
  - **Versão antiga com outro `%TEMP%`:** não é detectada, porque ela não conhece a trava
    do diretório de dados.
  - **Sistema de arquivos que não trava diretórios (ex.: NFS):** fica só a trava do
    arquivo; apagá-lo com o servidor ativo abriria caminho a outra instância.
  - **Zumbi no Linux:** `/proc/<pid>` existe para processo zumbi, que conta como vivo em
    lock antigo.
  - **Takeover órfão:** queda entre criar e remover `<lock>.takeover` faz os próximos
    inícios falharem com `InstanceLockUnavailable`, como no Senda, se houver um lock a
    recuperar. Remova o diretório depois de confirmar que não há instância ativa.
  - **`/proc` com `hidepid=2`:** PID de outro usuário pode parecer inexistente em lock
    antigo; o modo 0600 normalmente impede a leitura e a aquisição falha fechada.

### 14. Credenciais judiciais (`judicial_credentials`)

Cofre de credenciais judiciais por workspace: certificado A1/PFX + senha, OAB/UF, nome do
titular opcional, segredo TOTP e/ou URI `otpauth://`/payload de QR, com
metadados não sensíveis do certificado. Nenhum certificado, senha ou segredo
real é embutido no crate: testes usam apenas PFX/senhas/segredos sintéticos.

**Modelo e validação**

- `JudicialCredential` (criado por `JudicialCredential::create(NewJudicialCredential)`):
  `id`, `label`, `portal`, `oab_number`, `oab_uf`, `holder_name`,
  `certificate` (`CertificateCredential`), `totp` (`TotpCredential`),
  `metadata` (`CertificateMetadata`), `created_at` e `updated_at` (ISO 8601).
  Exige ao menos certificado ou TOTP e normaliza todos os campos na criação,
  no `save` e ao abrir o envelope.
- `portal`: allowlist `SUPPORTED_PORTALS = ["domicilio", "eproc", "pje",
  "tjrs"]`, normalizada para minúsculas; qualquer outro valor é recusado.
- `oab_number`/`oab_uf`: par opcional (ambos vazios ou ambos preenchidos).
  Número com 3–12 dígitos após remover espaços/`.`/`-`/`/`; UF em
  `BRAZILIAN_UFS` (27 unidades). Número `000000` é aceito para dados
  sintéticos; a UI/servidor decide regras adicionais de negócio.
- `id`: 1–128 caracteres ASCII alfanuméricos ou `-_.:`, sem espaços nas bordas
  e sem `.`/`..`; `generate_credential_id()` cria `cred-<12 bytes base64url>`.
- `label`: 1–120 caracteres sem controle; `holder_name`: até 120 caracteres,
  vazio vira `None`; `created_at`/`updated_at`: subconjunto estrutural ISO 8601
  — `YYYY-MM-DD` ou `YYYY-MM-DDTHH:MM:SS[.fração até 9 dígitos][Z|±HH:MM]` —
  com faixas de mês (1–12), dia (1–31), hora (0–23), minuto/segundo (0–59),
  ano diferente de zero e até 64 caracteres; não valida calendário real nem
  fuso/ordenação temporal, e o relógio é fornecido pelo chamador.
- Limites: PFX não vazio e `<= MAX_PFX_BYTES` (1 MiB); senha até 1024 bytes
  UTF-8 **sem** byte nulo. Senha vazia é permitida para PFX sem senha; a
  validação criptográfica do PFX e da senha (sandbox A1) fica no
  servidor/portal, fora deste crate. Base64 inválido no upload
  (`CertificateCredential::from_pfx_base64`) é recusado; o tamanho máximo do
  texto base64 (~4/3 de `MAX_PFX_BYTES` + padding) é pré-checado antes de
  decodificar.
- OAB/UF e metadados são publicamente visíveis; `metadata` é
  `CertificateMetadata` (algoritmo, `not_before`, `not_after`, titular
  mascarado, emissor, fingerprint SHA-256 mascarado, `has_private_key`),
  validado em tamanho/conteúdo e nunca contém chave privada.

**Segredos e provas de não vazamento**

- `SecretString` e `SecretBytes` embrulham `Zeroizing<String>`/`Zeroizing<Vec<u8>>`,
  têm `Debug`/`Display`/`Serialize` como `<redigido>` e comparação em tempo
  constante (`constant_time_eq`). `CertificateCredential` e `TotpCredential`
  também redigem `Debug`/`Serialize`; `JudicialCredential` só serializa
  metadados/booleanos (`hasCertificate`, `hasTotp`) e marcadores redigidos.
- `JudicialCredentialVault::list_metadata()` devolve somente
  `CredentialMetadata` (sem PFX, senha, segredo TOTP ou URI com segredo);
  `Serialize` do cofre usa apenas `workspaceId` + lista de metadados.
  `Debug` do cofre mostra apenas workspace e quantidade.
- Mensagens de erro são sanitizadas em pt-BR e não ecoam portal, id, URI,
  segredo, senha ou conteúdo do PFX. `unwrap`/`expect` não existem no código de
  produção; `unsafe_code = "forbid"` continua valendo no workspace.
- Acesso ao segredo é explícito: `CertificateCredential::pfx()`/`password()`,
  `TotpCredential::secret_base32()`; use somente na fronteira do servidor/sandbox
  e nunca em logs, estado, resposta de API ou auditoria.

**Envelope e criptografia**

- Formato persistido (`JudicialCredentialEnvelope`):

```json
{
  "version": 1,
  "schema": "atrium-judicial-credentials-v1",
  "algorithm": "aes-256-gcm",
  "workspaceId": "ws-...",
  "updatedAt": "2026-01-01T00:00:00.000Z",
  "recordId": "cred-...",
  "encrypted": { "iv": "<base64 12 B>", "tag": "<base64 16 B>", "ciphertext": "<base64>" }
}
```

- `recordId` só existe no envelope de registro único (`seal_credential_record`);
  o cofre (`JudicialCredentialVault::seal`) o omite. `encrypted` é o payload
  interno do módulo `crypto` (AES-256-GCM com chave de 32 bytes do workspace e
  nonce novo de `OsRng` em cada selagem; `encrypt_bytes`/`decrypt_bytes`).
- O texto puro JSON contém `schema`, `workspaceId`, `kind`
  (`vault`/`credential`), `updatedAt` e `credentials`; no envelope de registro
  há exatamente uma credencial cujo `id` confere com `recordId`. PFX em base64,
  senha e segredo/URI TOTP existem apenas dentro do texto cifrado; o buffer
  descriptografado é `Zeroizing`, os campos sensíveis intermediários são
  zerados no drop e os temporários internos de normalização/URI TOTP (em
  `TotpCredential::validate`, `build_otpauth_uri_parts` e helpers de QR) usam
  `Zeroizing<String>`; as APIs públicas que devolvem `String` de URI/QR ficam
  sob controle do chamador.
- `validate_header()` confere versão `1`, schema, algoritmo `aes-256-gcm`,
  `workspaceId` válido/presente, timestamp, `recordId` e presença dos campos
  cifrados. Abrir confere o `workspaceId` do cabeçalho contra o workspace
  esperado **antes** de decifrar (e antes de recusar tipo de envelope
  cofre/registro, portanto workspace errado sempre vence com
  `CredentialWorkspaceMismatch`) e confere de novo o `workspaceId`, `schema`,
  `updatedAt` e `kind` do texto puro. Cofre/registro de outro workspace retorna
  `SecurityError::CredentialWorkspaceMismatch` (403). Chave errada, tag/IV/
  ciphertext adulterados ou base64 inválido nos campos cifrados retornam
  `SecurityError::DecryptionFailed` sem distinguir a etapa. JSON inválido do
  envelope (`from_json_bytes`/`from_json_str`) e plaintext autenticado porém
  estruturalmente inválido (JSON inválido, schema/`updatedAt`/`kind`/campos
  inconsistentes ou `recordId` divergente) retornam
  `SecurityError::InvalidCredential` (400) com mensagem genérica sem ecoar o
  conteúdo; versão/algoritmo errados usam
  `UnsupportedEnvelopeVersion`/`UnsupportedAlgorithm`; payload cifrado vazio
  usa `InvalidEnvelope` (400).
- `to_json_bytes()`/`from_json_bytes()` (limite de 64 MiB na leitura),
  `to_json_str`/`from_json_str` e os atalhos de cofre/registro em bytes
  permitem ao storage gravar o envelope sem
  acoplar este crate a disco. `save_credential_envelope_file`/
  `load_credential_envelope_file` são helpers opcionais de escrita atômica
  (temporário 0600 no mesmo diretório + json + `fsync` + rename + `fsync`
  best-effort do diretório), sem fila/lock entre processos: o chamador deve
  serializar mutações.
- **Rotação de chave:** `reencrypt_credential_envelope(&envelope, &old_key,
  &new_key, expected_workspace_id, updated_at)` abre com a chave antiga, exige
  o workspace e sela com a chave nova (nonce e `updatedAt` novos; funciona para
  cofre e registro). Depois valide a reabertura e substitua o arquivo
  atomicamente; a chave de workspace antiga deixa de abrir o novo envelope.
  A derivação/rotação da chave de workspace em si continua no servidor/storage
  (ex.: `derive_workspace_key`/`AUTH_ENCRYPTION_KEY`).

**APIs principais**

- `JudicialCredential::create`, `validate`, `metadata`; `CertificateCredential::new`,
  `from_pfx_base64`, `pfx`, `password`, `password_matches`;
  `TotpCredential::from_secret`, `from_otpauth_uri`, `from_qr_payload`,
  `generate_code`, `verify_and_consume`, `check`, `uri_for`, `qr_svg`,
  `qr_svg_for`; `generate_credential_id`.
- `parse_otpauth_uri`, `build_otpauth_uri`, `parse_totp_qr_payload`,
  `render_qr_svg`, `render_totp_qr_svg`, `render_totp_secret_qr_svg`.
- `JudicialCredentialVault::new(workspace_id)`, `save(credential, now_iso)`
  (insere/atualiza por id, preservando `created_at` na atualização),
  `get`, `get_mut`, `remove`, `contains`, `list_metadata`, `count`/`len`,
  `seal(key, updated_at)`, `seal_bytes`, `open(envelope, key,
  expected_workspace_id)`, `open_bytes`.
- `seal_credential_record`, `seal_credential_record_bytes`,
  `open_credential_record`, `open_credential_record_bytes`,
  `open_credential_record_for`, `reencrypt_credential_envelope`,
  `save_credential_envelope_file`, `load_credential_envelope_file`.

**TOTP, otpauth e QR**

- `build_otpauth_uri(issuer, account, secret)` gera
  `otpauth://totp/<emissor%3Aconta>?secret=<base32>&issuer=<emissor>&algorithm=SHA1&digits=6&period=30`
  (ordem de parâmetros do Senda e `encodeURIComponent` em rótulo/emissor,
  UTF-8 em percentual). O rótulo inclui `emissor:conta`; o gerador de
  enrollment do Senda usa apenas a conta no caminho e `issuer` como parâmetro
  — ambas as formas são URIs padrão aceitas pelo parser do Senda e pelo
  `parse_otpauth_uri` (não há promessa de igualdade byte a byte com o gerador
  de enrollment). `parse_otpauth_uri` aceita apenas `otpauth://totp/...`, segredo
  base32 (normalizado para maiúsculas, sem espaços/hífens/padding), emissor no
  parâmetro e/ou prefixo do rótulo (se ambos, precisam coincidir), e
  `algorithm=SHA1`, `digits=6`, `period=30` (padrões aplicados quando
  ausentes). Parâmetros desconhecidos, duplicados, esquema/tipo diferentes ou
  valores inseguros (ex.: `SHA256`, 8 dígitos, 60 s, `hotp`) são recusados sem
  ecoar valores. `TotpUri::to_uri()` devolve a forma normalizada e
  `TotpUri::qr_svg()`/`render_totp_qr_svg` geram o SVG da URI.
- `TotpCredential::from_secret` aceita 8–128 caracteres base32; integra com
  `totp::generate_totp` (SHA-1, 6 dígitos, passo 30 s) e
  `TotpReplayGuard::verify_and_consume` (anti-replay monotônico). Testes
  cobrem o vetor RFC 6238 (`287082` em 59 s) e o parser/builder.
- `parse_totp_qr_payload`/`TotpCredential::from_qr_payload` aceitam payload
  colado de QR: URI `otpauth://totp/...`, URI
  `otpauth-migration://offline?data=...` (formato protobuf `MigrationPayload`
  do Google Authenticator, detectado sem diferenciar maiúsculas/minúsculas; se
  houver exatamente 1 conta `TOTP` compatível com `SHA1`/6 dígitos, extrai o
  segredo em `SecretString` e a URI `otpauth://totp/...` normalizada; com
  múltiplas contas ou parâmetros incompatíveis, falha fechado com erro
  `InvalidCredential` sem ecoar segredos nem `data=`) ou segredo base32 direto
  (sem URI associada).
- Para fluxos com múltiplas contas no QR de exportação, use o módulo
  `otpauth_migration`: `parse_otpauth_migration_payload(uri)` (retorna
  `MigrationPayload` com `version`, `batch_size`, `batch_index`, `batch_id` e
  `entries`), `parse_otpauth_migration_uri(uri) -> Result<Vec<MigrationOtpEntry>>`,
  `select_migration_entry_by_index(entries, index)`,
  `select_migration_entry_by_issuer(entries, issuer)` e os métodos
  `MigrationOtpEntry::masked_name`/`masked_label`/`is_totp_compatible`/
  `to_totp_uri`/`to_totp_credential`. Limites: `MAX_MIGRATION_URI_BYTES` (8192),
  `MAX_MIGRATION_PAYLOAD_BYTES` (6144), `MAX_MIGRATION_ENTRIES` (32),
  `MAX_MIGRATION_UNKNOWN_FIELDS` (64) e segredo de 5 a 80 bytes
  (`MIN_MIGRATION_SECRET_BYTES..=MAX_MIGRATION_SECRET_BYTES`). Rejeita
  fail-closed: `MD5`, algoritmos/dígitos desconhecidos, `HOTP`,
  `OTP_TYPE_UNSPECIFIED`, wire types 3/4/6/7, varint truncado ou >10 bytes e
  overflow em campos length-delimited; `SHA256`, `SHA512` e 8 dígitos são
  recusados na conversão para `TotpCredential`/`TotpUri`. `Debug`, `Display` e
  `Serialize` sempre redigem o segredo e mascaram o nome da conta.
- QR SVG é puro Rust (`qrcode` com `std`+`svg`, sem C, nível de correção M,
  SVG inline com dimensão mínima de 240 px e zona silenciosa — o múltiplo de
  módulo pode resultar em ~240–265 px conforme o payload). A **decodificação**
  de imagem QR (PNG/câmera/colagem) exige dependência pesada e fica na
  UI/servidor; o crate só valida o payload textual colado. O SVG contém o
  segredo codificado: deve ser devolvido apenas uma vez à UI autenticada no
  cadastro, sem cache/log.

**Fluxo de integração (storage/servidor/UI)**

1. UI/servidor recebe upload A1/PFX (bytes ou base64), senha, portal, OAB/UF,
   nome do titular e segredo/URI/payload de QR; cria `CertificateCredential` e
   `TotpCredential` (para QR/URI, valide um código atual com `TotpReplayGuard`
   antes de gravar) e `JudicialCredential::create`.
2. Servidor abre o arquivo do cofre do workspace com
   `load_credential_envelope_file`/`from_json_bytes` →
   `JudicialCredentialVault::open(&envelope, &key, workspace_id)`. Cofre ausente
   inicia `JudicialCredentialVault::new(workspace_id)`; workspace errado falha
   fechado (`CredentialWorkspaceMismatch`). `EncryptionKey` vem de
   `AUTH_ENCRYPTION_KEY`/chave do workspace já existente; nunca fica no cofre.
3. Mutações (salvar/remover/rotacionar) rodam sob a fila/lock do storage:
   `save(credential, now_iso)`/`remove(id)` → `seal(&key, now_iso)` → escrita
   atômica 0600 (preferencialmente pelo `atrium-storage`) no arquivo do
   workspace. Nunca gravar PFX/senha/segredo em claro nem em backup não
   cifrado.
4. Leituras para UI usam somente `list_metadata()`/`CredentialMetadata`
   (inclusive `hasCertificate`/`hasTotp`/metadados mascarados); a UI nunca
   recebe PFX, senha ou TOTP de volta. A resolução de segredo para o coletor
   acontece no servidor no ponto de uso (`pfx()`, `password()`,
   `secret_base32()`/`generate_code`/`verify_and_consume`).
5. Remoção: `remove(id)` no cofre + `seal`/gravação atômica apaga o registro
   (o histórico/backup cifrado segue a política de retenção do storage);
   rotação: `reencrypt_credential_envelope` e substituição atômica.
6. Ledger de auditoria registra apenas ação/ator/id/rótulo/portal, nunca
   segredo; mensagens de fronteira sanitizadas (não logar `Debug` de segredos
   reais nem corpo de erro com payload).

**Limitações/gaps declarados**

- O crate não valida cadeia/ICP-Brasil, vigência real ou assinatura do PFX
  (isso é do sandbox A1/servidor, como em `a1-sandbox.mjs`); `metadata` é
  informado pelo chamador e deve ser preenchido só com dados mascarados.
- Não há decodificação de imagem QR; ela fica na UI/servidor. O módulo
  `otpauth_migration` decodifica `otpauth-migration://offline?data=...` em
  pure-Rust (seleção interativa de múltiplas contas fica na UI/CLI/servidor).
- O cofre novo usa envelope próprio (`schema` + `workspaceId`); a migração do
  `judicial-integrations.json` legado do Senda (`version: 2`) é manual e fica
  no servidor/storage (que pode abrir o legado com `VersionedEnvelope` e
  regravar no formato novo).
- Rotação de chave é re-encrypt do envelope; orquestração de múltiplos
  arquivos/backups e troca coordenada da chave de workspace ficam no
  servidor/storage.

### 15. Tokens HMAC com separação de domínio (`domain_token`, interno)

Módulo interno compartilhado por `mfa`, `step_up`, `account` e
`session_snapshot` para evitar confusão de tokens assinados com o mesmo
`AUTH_SESSION_SECRET` / `ATRIUM_SESSION_SECRET`:

- Formato: `<domínio>.<base64url(JSON)>.<base64url(HMAC-SHA256(segredo, "<domínio>.<corpo>"))>`.
- Prefixo de domínio incluído tanto no texto quanto na entrada do MAC:
  `atrium-mfa-enroll-v1`, `atrium-step-up-v1`, `atrium-pwd-reset-v1` e
  `atrium-invite-v1` (todos distintos do token legado de `session::sign_setup_token`).
- Exige segredo `>= 32` bytes (`InvalidSessionSecret`), teto de bytes antes do
  decode base64url, ausência de caracteres de controle/whitespace, comparação em
  tempo constante de prefixo e assinatura, recodificação exata de base64url e
  `Zeroizing` para buffers transitórios. Qualquer falha na verificação devolve
  `None` (fail-closed uniforme).

### 16. Ciclo de vida de MFA de conta (`mfa`)

Primitivas puras (sem I/O nem HTTP) para gerenciar ativação, rotação,
desativação e verificação de segundo fator por conta:

- Constantes: `MFA_ENROLL_TTL_MS` (10 min), `MFA_MAX_VERIFY_ATTEMPTS` (`5`),
  `MAX_MFA_TOKEN_BYTES` (`2048`), `MFA_TOKEN_DOMAIN` (`"atrium-mfa-enroll-v1"`),
  `DEFAULT_MFA_ISSUER` (`"ATRIUM"`).
- Tipos principais: `MfaEnrollPurpose` (`Activate`, `Rotate`),
  `MfaSecondFactor<'a>` (`Totp`, `RecoveryCode`, `Debug`/`Display` redigidos),
  `PendingMfaEnroll` (inclui `issued_at_ms`, `expires_at_ms`,
  `verification_attempts`, `encrypted_totp`, `nonce_hash`; `from_persisted`
  valida TTL e move `nonce_hash` para `Zeroizing`), `MfaConfig` (estado
  persistido por conta com `public_status()` → `PublicMfaStatus`),
  `MfaEnrollChallenge` (`expose_enroll_token`, `expose_manual_secret`,
  `expose_otpauth_uri`, `qr_svg()`) e `MfaActivationResult` (`recovery_codes`,
  `last_used_step`, `rotated`; `serialize_struct` com 4 campos).
- Funções:
  - `begin_mfa_enroll` — inicia primeira ativação ou reativação.
  - `rotate_mfa_totp` — valida `user_id`/`workspace_id` antes de consumir o
    segundo fator e mantém o MFA ativo até a confirmação (o novo segredo herda
    `totpLastUsedStep` anterior para monotonicidade).
  - `confirm_mfa_enroll` — confere domínio, finalidade, `issued_at_ms`/TTL
    (`is_valid_timestamp_pair`) e código TOTP com limite de tentativas.
  - `verify_mfa_second_factor` — aceita TOTP anti-replay ou código de
    recuperação de uso único.
  - `disable_mfa` e `regenerate_recovery_codes`.

### 17. Provas de step-up por escopo (`step_up`)

- Constantes: `STEP_UP_MAX_TTL_MS` (`STEP_UP_TTL_MS`, 10 min),
  `STEP_UP_RECOMMENDED_TTL_MS` (5 min), `STEP_UP_NONCE_BYTES` (`24`),
  `MAX_STEP_UP_TOKEN_BYTES` (`2048`), `MAX_STEP_UP_CONSUMED_ENTRIES` (`4096`),
  `STEP_UP_TOKEN_DOMAIN` (`"atrium-step-up-v1"`).
- `StepUpScope` (allowlist fechada): `vault:write` (`VaultWrite`),
  `account:mfa` (`AccountMfa`), `account:password` (`AccountPassword`),
  `office:ownership` (`OfficeOwnership`) e `backup:restore` (`BackupRestore`).
- Tipos: `StepUpContext<'a>` (`Debug` redige `session_id`), `StepUpProof`,
  `VerifiedStepUp` e `StepUpReplayCache` (`hydrate` descarta vencidos, recusa
  `expires_at_ms > MAX_SAFE_MS` ou acima de `STEP_UP_MAX_TTL_MS`, aplica teto e
  faz merge pelo maior `expires_at_ms`).
- Funções: `issue_step_up_proof`, `verify_step_up_proof`,
  `verify_step_up_proof_with_cache` e `consume_step_up_proof` (uso único ligado
  a sessão, usuário, workspace e escopo).

### 18. Gestão de contas, senhas, convites e titularidade (`account`)

- Constantes: `PASSWORD_RESET_DEFAULT_TTL_MS` (20 min),
  `PASSWORD_RESET_MAX_TTL_MS` (30 min), `MAX_PASSWORD_RESET_TOKEN_BYTES`
  (`2048`), `PASSWORD_RESET_TOKEN_DOMAIN` (`"atrium-pwd-reset-v1"`),
  `INVITE_DEFAULT_TTL_MS` (7 dias), `INVITE_MAX_TTL_MS` (30 dias),
  `MAX_INVITE_TOKEN_BYTES` (`2048`), `INVITE_TOKEN_DOMAIN`
  (`"atrium-invite-v1"`), `MAX_ACCOUNTS_PER_WORKSPACE` (`512`),
  `MAX_ACTIVE_INVITES` (`100`), `MAX_TOTAL_INVITES` (`512`),
  `MAX_PENDING_PASSWORD_RESETS` (`256`) e `PASSWORD_RESET_UNIFORM_MESSAGE`.
- Tipos: `AccountStatus`, `InviteStatus`, `PublicAccount`, `AccountRecord`,
  `PublicInvite`, `InviteRecord`, `PendingPasswordReset`,
  `IssuedPasswordReset`, `PasswordResetRequestOutcome` (resposta pública
  idêntica para conta ativa, inexistente, pendente, suspensa ou desativada),
  `IssuedInvite`, inputs/results tipados e `WorkspaceAccounts`.
- Operações de `WorkspaceAccounts`: `change_password`, `request_password_reset`,
  `confirm_password_reset`, `create_invite`, `accept_invite`, `revoke_invite`,
  `approve_account`, `suspend_account`, `reactivate_account`,
  `change_account_role` e `transfer_ownership` (exige step-up e titular único).
- Garantias de segurança e persistência:
  - Revogação de sessões em `change_password`, `confirm_password_reset`,
    `suspend_account`, `change_account_role` e `transfer_ownership` usa sempre
    `SessionStore::revoke_all_for_user_in_workspace`.
  - RBAC em `revoke_invite`, `approve_account`, `suspend_account`,
    `reactivate_account` e `change_account_role` exige `office.principal` para
    alvo legado `role == "admin"`.
  - `insert_account` recusa segundo titular (`PrincipalTransferRequired`);
    `AccountRecord::from_persisted` valida `office_role_id`, overrides,
    coerência de titularidade, tamanhos base64 de salt (16 B) e hash (64 B),
    `updated_at_ms >= created_at_ms` e `Zeroizing` em campos transitórios.
    Observação:
    `InviteRecord::from_persisted` checa `office_role_id != "office_principal"`
    sem chamar `validate_identifier` (a validação completa do papel ocorre em
    `accept_invite` via `RoleCatalog`).
  - `MAX_TOTAL_INVITES = 512` com poda que preserva convites pendentes ativos.
  - Getters explícitos de persistência: `accounts_for_persistence`,
    `invites_for_persistence`, `password_resets_for_persistence` e getters
    individuais de `AccountRecord` e `InviteRecord`.

### 19. Snapshot cifrado de sessões (`session_snapshot`)

- Constantes: `SESSIONS_SNAPSHOT_VERSION` (`1`),
  `SESSIONS_SNAPSHOT_SCHEMA` (`"atrium-sessions-snapshot-v1"`),
  `MAX_SNAPSHOT_BYTES` (`4 MiB`), `MAX_SNAPSHOT_CIPHERTEXT_BASE64_BYTES`
  (`4.193.280` B, múltiplo de 4), `MAX_SNAPSHOT_PLAINTEXT_BYTES` (`3.144.960` B
  ≈ 3 MiB), `MAX_SNAPSHOT_SESSIONS` (`1024`), `MAX_SNAPSHOT_TRUSTED_DEVICES`
  (`64`).
- Funções: `seal_sessions_snapshot`, `seal_sessions_snapshot_bytes`,
  `open_sessions_snapshot` e `open_sessions_snapshot_bytes`.
- Comportamento e invariantes:
  - Checagem `O(1)` de contagens (`sessions.len() > MAX_SNAPSHOT_SESSIONS * 4`
    e `trusted_devices.len() > MAX_SNAPSHOT_TRUSTED_DEVICES`) antes de clonar
    vetores; verifica `plaintext.len() <= MAX_SNAPSHOT_PLAINTEXT_BYTES` e
    `envelope.to_json_bytes()?` antes de retornar `Ok`.
  - Precedência estrita de `SecurityError::WorkspaceMismatch` (403,
    `WORKSPACE_MISMATCH`) sobre erros de formato compatível, tanto no cabeçalho
    quanto no payload e em cada sessão/dispositivo decifrado (sem AAD separado:
    os campos do cabeçalho são duplicados no plaintext autenticado e
    conferidos após decifrar).
  - Na hidratação (`open_sessions_snapshot`), mantém fail-closed global para
    `WorkspaceMismatch`, AEAD, cabeçalho, `payload.schema` e contagens, mas
    descarta seletivamente sessões/dispositivos individuais expirados, ociosos,
    corrompidos (incluindo `step_up_at_ms` inválido/futuro e
    `TrustedDevice` acima de 30 dias) ou duplicados, contabilizando em
    `discarded_sessions` e `discarded_trusted_devices`.

## Integração por crate

### `atrium-storage`

Fluxo de estado (`app-state.json`):
1. Ler o arquivo JSON. Se tiver `schemaVersion`/`algorithm`/`appVersion`, usar
   `StateEnvelope` (que aceita `revision` ausente com fallback para
   `updatedAt`); se tiver o shape do `TenantContext` (`version` = schema,
   `revision` hex de 12 B, sem esses campos), usar `LegacyTenantStateEnvelope`
   e `validate()`. `decrypt(&key)` devolve o JSON; chave errada/adulteração ->
   erro genérico e a camada de armazenamento aplica a mensagem `O estado
   criptografado não pôde ser aberto.`/estado de recuperação.
2. Validar/migrar o estado em `atrium-core` (schema 12; schema futuro 422,
   inclusive comparando `LegacyTenantStateEnvelope::schema_version()`) e
   aplicar defaults/auditoria — fora deste crate. Depois de migrar um tenant
   legado, regravar no formato `StateEnvelope` atual.
3. Antes de gravar, `check_expected_revision(current, expected)`; conflito =
   `SecurityError::RevisionConflict` (409) sem tocar em disco. A revisão hex
   do envelope legado é opaca (string) para o Senda; não é uma `Revision` de
   18 bytes base64url.
4. `Revision::generate()` + `StateEnvelope::encrypt(&key, &json,
    schema_version, app_version, revision, updated_at)` e escrita atômica
   (temporário 0600 + rename), responsabilidade de `atrium-storage`.
5. ETag: `principal_tag` + `state_etag`; comparar `If-None-Match` com
   `etag_matches` e responder `Vary: Cookie`, `Cache-Control: no-cache,
   private`.

Backup:
1. `create_encrypted_backup(&key, &json_bytes, BackupMetadata { ... })`: o
   `json_bytes` precisa passar em `validate_senda_compatible_json` (objeto
   compacto, sem `1.0`/expoente, inteiros seguros, frações decimais simples na
   forma curta e sem chaves numéricas que o JS reordene); metadados vazios são
   normalizados. A
   validação é feita dentro de `create_encrypted_backup` e o erro é
   `InvalidInput` com a mensagem `JSON do backup incompatível com
   JSON.parse/stringify do Senda: ...`.
2. Leitura: `EncryptedBackup::parse_json(texto)` →
   `decrypt(&key, Some(&workspaceId))` (que já exige JSON válido e retorna
   falha de descriptografia se o texto aberto não for JSON) → validação/migração
   do estado em `atrium-core` (422 para schema futuro) → `save` com a revisão
   atual capturada dentro da fila de mutações (regra do Senda). Lembre que o
   `decrypt` daqui não valida schema; o vínculo de escritório é verificado
   por `decrypt` e deve ser chamado com o workspace de destino.
3. Snapshot pré-restauração: mesmo formato com `purpose:
   Some("pre-restore-safety-snapshot")` e `source_revision`.

Documentos/cofre/e-mail: `VersionedEnvelope` (`version 1` ou `2`) +
`encrypt_document_bytes`/`encrypt_json`, com escrita atômica 0600 no storage.
Cofre judicial novo: `judicial_credentials::JudicialCredentialVault` +
`JudicialCredentialEnvelope` (seção 14), com escrita atômica 0600 e fila de
mutações no storage.

### `atrium-server`

- Boot: `InstanceLock::acquire(&data_dir)` antes de abrir sockets; em
  `InstanceLocked`, registrar o PID no log como `[ATRIUM_INSTANCE_LOCKED]
  pid=<pid>` e encerrar; em SIGINT/SIGTERM chamar `release()`.
- Segredos: `EncryptionKey::parse_session_secret` e
  `EncryptionKey::from_base64` na inicialização, falhando fechado com as
  mensagens do Senda.
- Autenticação: usar `SessionStore` em memória; sessão restaurada de snapshot
  só após `decrypt_json` e `restore_snapshot`; cookies com os helpers;
  mutações autenticadas usam `require_csrf` (401/403); `verify_totp` +
  `TotpReplayGuard` por usuário/passo persistido; `consume_recovery_code`
  contra hashes+sal de 16 B do usuário; `add_trusted_device`/
  `find_trusted_device` para `keller_trusted` (a cota de 10 só é aplicada se
  `create_trusted_device` for seguido de `retain_trusted_devices` ou se usar o
  `add_trusted_device`); `sign_setup_token`/`verify_setup_token` para
  cadastros/convites; remapear o erro do TOTP para 401/403 conforme a rota.
- Snapshot de sessões/dispositivos: o servidor deve recompor os campos do
  Senda omitidos por `Session`/`TrustedDevice` (seção 9) ou persistir o
  subconjunto assumindo esse gap; `TrustedDevice::created_at_ms` precisa ser
  convertido para ISO em `security.json`.
- Throttle: antes do login, `assert_allowed_keys` nas três chaves de
  `login_keys` (endereço real do socket); em falha de credencial/MFA,
  `record_failures` e persistir `security.json`; em sucesso, limpar
  `attempt`+`account` (não `address`) e persistir; mapear
  `SecurityError::Throttled` para 429 com `Retry-After:
  retry_after_secs`. Após reinício, hidratar pelo arquivo antes de qualquer
  save.
- RBAC: construir `RoleCatalog` com `officeRoles` do workspace; sessão recebe
  `resolve_permissions(office_role_id, permissionOverrides, workspace_id)`;
  guardas de rota usam `has_permission`, `assert_can_grant_role`,
  `assert_principal_mutation_allowed` e
  `assert_no_exclusive_principal_permission`, mapeando
  `PrincipalProtected`/`PrincipalTransferRequired`/`RoleEscalation` para 409
  (e `error_code()` quando couber). Para a Secretaria, aplicar o predicado
  `is_secretary_workspace_restricted` + listas de redação no filtro de
  estado/busca.
- Erros HTTP: `SecurityError::status_code()` dá o código base (401, 403, 409,
  429, 400, 500) e `error_code()` os códigos de contrato
  (`ROLE_ESCALATION`, `PRINCIPAL_TRANSFER_REQUIRED`, `STEP_UP_REQUIRED`,
  `WORKSPACE_MISMATCH`); `AccountConflict(String)` mapeia para 409 sem código
  fixo; rotas de acesso a processo podem usar `REVISION_CONFLICT_CODE`
  (`REVISION_CONFLICT`) para `RevisionConflict`, lembrando que o 409 de
  `/api/state` não tem código.

## O que falta (fora deste crate)

- `atrium-server`: ligar as rotas HTTP para os módulos já prontos neste crate
  (`mfa`, `step_up`, `account`, `session_snapshot`): endpoints de MFA de conta,
  step-up, troca/redefinição de senha, convites, aprovação, papéis,
  transferência de titularidade e persistência/hidratação atômica `0600` de
  sessões (cruzando sessões hidratadas com contas suspensas/alteradas no boot,
  throttle persistido, entrega de e-mail fora-de-banda e equalização de
  latência).
- Ledger de auditoria (`specs/audit-policy.md`), minimização/redação de
  detalhes e paginação/exportação: pertencem ao servidor/`atrium-core`; este
  crate não cria eventos de auditoria.
- Migração/hidratação de `security.json` legado (usuário mestre sem lista
  `users`, `mfaEnabled` ausente etc.) e bridge de `loginAttempts` com os
  demais campos do arquivo em um único save serializado.
- Snapshot de sessão/dispositivo em formato exato do Senda (campos extras
  omitidos por `Session`/`TrustedDevice`, ver seção 9) e conversão de
  `TrustedDevice.createdAt` para ISO; enquanto isso, o storage/servidor deve
  recompor os campos ao persistir.
- Cofre judicial: rotas HTTP/CLI, validação pure-Rust do PFX, metadados
  mascarados e decodificador `otpauth-migration://` (em `atrium-security`) já
  estão implementados; permanecem fora deste crate decodificação de imagem QR
  (UI), fluxo de seleção de múltiplas contas `otpauth-migration://` na
  UI/CLI/servidor, subcomando HTTP/CLI de rotação de chave e migração do
  arquivo legado do Senda para o envelope `judicial_credentials`.
- Risco residual do RNG: `random_bytes` usa `OsRng::fill_bytes` (a biblioteca
  `rand 0.8` pode entrar em pânico se o RNG do SO falhar); as funções de
  criptografia são fallíveis (`Result`), mas a geração síncrona de tokens/
  revisões/salts não propaga esse erro. Baixa probabilidade; se houver
  requisito de ausência absoluta de pânico, migrar para `try_fill_bytes` com
  erro tipado (mudança de assinatura).
