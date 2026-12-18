# API e integração — `atrium-security`

Este documento descreve a API pública do crate, os formatos compatíveis com o
ATRIUM Senda (main `d1b2aa7`, v3.5.1) e o encaixe previsto em `atrium-storage`
e `atrium-server`. Ele não substitui os specs do Senda; registra o que já está
pronto e o que pertence a outras camadas.

- **Estado:** pronto para consumo por `atrium-storage` e `atrium-server` nas
  primitivas abaixo; persistência de estado/backup, rotas HTTP, fluxo de
  redefinição de senha e ledger de auditoria ficam fora deste crate.
- **Dependências:** todas pure Rust (`aes-gcm`, `sha2`, `sha1`, `hmac`,
  `scrypt`, `base64`, `rand`, `subtle`, `serde`, `serde_json`, `thiserror`,
  `zeroize`; dev: `proptest`, `tempfile`). Nada exige compilador C.
- **Sem `unsafe`** (`unsafe_code = "forbid"` no workspace) e sem
  `unwrap()`/`expect()` em caminho de produção.

## Resumo do que está pronto

| Área | Módulo | Situação |
|---|---|---|
| AES-256-GCM e envelopes | `crypto` | Pronto: payload interno, estado, envelope versionado (cofre v2), documentos, backup `.atrium-backup` |
| Codificações | `encoding` | Pronto: base64 padrão, base64url sem padding, base32 RFC 4648, hex minúsculo |
| Erros tipados | `error` | Pronto: `SecurityError` com `status_code()` e `error_code()` |
| Tokens e revisão/ETag | `tokens` | Pronto: tamanhos do Senda, `Revision`, conflito 409, ETag escopado por principal |
| Senha e scrypt | `password` | Pronto: scrypt N=32768/r=8/p=1/keylen=64, salt 16 B, política de força; ajuda de chave de workspace (extensão) |
| Recuperação de MFA | `recovery` | Pronto: 8 códigos `DDDDD-DDDDD`, HMAC-SHA256 com salt, consumo único |
| Sessão/CSRF/step-up | `session` | Pronto: token 32 B, CSRF 24 B, TTLs 8 h/30 min/10 min, dispositivo confiável 48 B, cookies e token de setup HMAC |
| TOTP RFC 6238 | `totp` | Pronto: HMAC-SHA1, 6 dígitos, 30 s, janela ±1, `TotpReplayGuard` monotônico |
| RBAC | `rbac` | Pronto: 26 permissões, 9 papéis de fábrica, papéis próprios por workspace, titularidade, escalonamento, Secretaria legada |
| Throttle persistente | `throttle` | Pronto: 3 barreiras, backoff progressivo, hidratação/serialização e leitura/escrita de `security.json` |
| Lock de instância | `instance_lock` | Pronto: caminho por hash do data dir, exclusivo, takeover, PID órfão, liberação segura por PID/token |
| Testes | `src/*` e `tests/*` | Pronto: vetores Node/RFC, tamper/chave errada/nonce, proptest, concorrência, persistência |

Nada foi feito para rotas HTTP, parsing de cookies/headers, ledger de auditoria,
migração/validação de schema de estado, restauração de backup com migração
(422 de schema futuro), fluxo completo de redefinição de senha (token/hash/
revogação de sessões) ou snapshot de sessões em arquivo. Ver “O que falta”.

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
- `revision_or_updated_at()` reproduz o fallback de leitura do Senda
  (`envelope.revision || envelope.updatedAt || null`) para estados legados sem
  revisão.
- O Senda usa `revision: randomBytes(18).toString('base64url')` (24
  caracteres). Gravação, conflito e validação de schema do corpo ficam em
  `atrium-storage`/`atrium-core`.

### 3. Envelope versionado (`VersionedEnvelope`)

Usado por runtime, documentos, e-mail, segredos, IA e cofre judicial:

```json
{ "version": 1, "algorithm": "aes-256-gcm", "encrypted": { ... } }
```

O cofre judicial (`lib/judicial/credential-manager.mjs`) grava
`version: 2`, `algorithm: "aes-256-gcm"`, `updatedAt` ISO e `encrypted`.
`VersionedEnvelope::with_updated_at(2, payload, "2026-...")` reproduz esse
formato; `new(1, payload)` omite `updatedAt`; `validate(expected_version)` e
`decrypt_text/decrypt_bytes` exigem a versão esperada. Ao ler arquivos do
Senda, o servidor deve passar a versão esperada do arquivo (1 ou 2) e mapear
`DecryptionFailed` para a mensagem da fronteira (`O conteúdo documental
criptografado não pôde ser aberto.`, `Falha ao abrir as credenciais judiciais
criptografadas.`, `O estado criptografado não pôde ser aberto.`).

### 4. Documentos, e-mail e arquivos de segredo

- **Documentos** (`document-storage-provider.mjs`): o texto puro cifrado é
  `base64(binário)` e o arquivo é `{ "version": 1, "algorithm": "aes-256-gcm",
  "encrypted": payload }`. Use `encrypt_document_bytes` /
  `decrypt_document_bytes`; o formato é base64 duplo, como no Senda.
- **E-mail/segredos** (`email-service.mjs`, `server.mjs`): mesmo envelope
  versionado 1 com `encrypted` contendo JSON. Use `encrypt_json` /
  `decrypt_json` + `VersionedEnvelope`.
- **Cofre judicial** (`credential-manager.mjs`): `version: 2` com `updatedAt`;
  um arquivo por escritório (`judicial-integrations.json`), escrita atômica
  0600 fica a cargo do chamador (o Senda serializa mutações por arquivo).

### 5. Backup `.atrium-backup` (`EncryptedBackup`)

Formato exato de `createEncryptedBackupPayload`/`decryptAndValidateBackup`:

```json
{
  "format": "atrium-encrypted-backup-v1",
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

- `purpose` e `sourceRevision` são opcionais e omitidos quando `None`;
  `checksum` é opcional na leitura (`Option<String>`, ausente aceito como
  backup legado sem verificação; string presente precisa ser 64 hex).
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
- `create_encrypted_backup` calcula o SHA-256 hex do texto puro e cifra com
  nonce novo.
- **Diferença documentada:** o Senda recalcula o checksum sobre
  `JSON.stringify(JSON.parse(texto))`; aqui a conferência é sobre os bytes
  exatos descriptografados. Para JSON gerado por `JSON.stringify`/`serde_json`
  sem espaçamento extra os dois coincidem; bytes fora desse padrão são
  recusados (mais estrito).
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
  Central antes de salvar.`.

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
  base64url com pelo menos 32 bytes (mensagem do Senda).

### 8. Tokens e tamanhos do Senda

`random_token_base64url(n)` usa `OsRng` e base64url sem padding.

| Bytes | Caracteres | Uso no Senda |
|---|---|---|
| 16 | 22 | salt de senha/recuperação, id de dispositivo, token de setup desta crate (extensão) |
| 18 | 24 | revisão do estado, nonce de setup |
| 24 | 32 | token CSRF, nonce de convite |
| 32 | 43 | token de sessão, token do coletor, token de redefinição de senha |
| 48 | 64 | token de dispositivo confiável |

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
- `mark_step_up`, `step_up_valid`, `revoke`, `revoke_all_for_user` (limpa
  sessões do usuário, opcionalmente preservando a atual), `cleanup`,
  `snapshot`/`restore_snapshot` (pares `[chave, sessão]`; sessão vencida não
  volta). Para snapshot em arquivo: `encrypt_json` do vetor em
  `sessions.snapshot.json` (0600); na leitura `decrypt_json::<Vec<(String,
  Session)>>` e `restore_snapshot`; o arquivo vale uma vez e é apagado depois
  (regra do Senda fica no servidor).
- Dispositivo confiável: `create_trusted_device` cria token 48 B, id 12 B,
  `sha256(token)` e `sha256(User-Agent normalizado)` (corta em 500 caracteres
  e depois aplica `trim`, como o Senda), validade 30 dias. O hash é
  comparado em tempo constante contra token+UA. `retain_trusted_devices`
  descarta expirados e mantém no máximo 10 no total (`TRUSTED_DEVICES_MAX`,
  os mais recentes no fim do vetor). Instantes aqui são ms Unix; o Senda grava
  `createdAt` ISO e `expiresAt` número — o servidor converte na fronteira de
  `security.json`.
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
  `security.json`/estado de usuário) para sobreviver ao reinício.
- Códigos de recuperação: `generate_recovery_codes` gera 8 códigos
  `DDDDD-DDDDD` com salt novo de 16 B em base64 e hashes
  `base64url(HMAC-SHA256(salt, código))`; os códigos em claro só existem no
  retorno. `consume_recovery_code(code, salt, &mut hashes)` trims, exige
  formato `\d{5}-\d{5}`, compara contra todos os hashes em tempo constante e
  remove o hit — o segundo uso falha. Código errado, formato inválido e salt
  inválido devolvem `false` sem distinguir. `hash_recovery_code` é público
  para reimplementar a persistência.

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
  operam em um objeto de `security.json` preservando os demais campos.
  `load_login_attempts_from_security_file` / `save_login_attempts_to_security_file`
  leem/gravam o arquivo inteiro com temporário 0600 + rename (somente o campo
  `loginAttempts` muda). A hidratação descarta registros inválidos e vencidos
  (`now >= resetAt && blockedUntil <= now`), como o Senda, e deve rodar antes
  do primeiro save. O servidor continua responsável por serializar escritas
  concorrentes de `security.json` e por salvar após falha/limpeza.
- Limitações do mapa: `LOGIN_ATTEMPT_MAX_ENTRIES = 2000`; a poda nunca evicta
  entrada ainda bloqueada ou dentro da janela (mesma regra do JS). O teto
  efetivo depende das entradas expirarem pela primeira poda.

### 13. Lock de instância (`instance_lock`)

- `instance_lock_path(data_directory)`: `temp_dir()/atrium-instance-<16 hex>.lock`,
  onde os 16 hex são os primeiros dígitos de `sha256(caminho absoluto
  normalizado lexicalmente)`; `instance_takeover_path` acrescenta `.takeover`.
- `InstanceLock::acquire(data_directory)` / `acquire_with_options`:
  1. tenta `create_new` (0600) gravando o PID decimal; sucesso = lock obtido;
  2. se existe, cria o diretório `.takeover` (0700) com até 40 tentativas de
     50 ms para serializar a recuperação; takeover ocupado após as tentativas
     = `InstanceLockUnavailable` (falha fechada);
  3. lê o PID; conteúdo sem inteiro decimal positivo =
     `InstanceLockUnverifiable`;
  4. PID vivo = `InstanceLocked { holder_pid }` com a mensagem
     `ATRIUM já está em execução neste diretório de dados (PID <pid>).
     Encerrando para evitar perda de dados.`; PID morto = remove o lock órfão
     e recria exclusivamente.
- Vida do PID: Linux `/proc/<pid>` (permissão negada/erro inesperado = vivo);
  outros Unix `kill -0`; demais plataformas falham fechadas. O PID do próprio
  processo conta como vivo (exclusividade também dentro do mesmo processo).
- Guard: `pid()`, `owner()`, `token()` (16 bytes base64url), `lock_path()`,
  `takeover_path()`, `is_held()`, `release()`, `release_with_token(token)`.
  O arquivo grava **apenas o PID** para compatibilidade com o Senda; o token é
  uma capacidade local do guard que impede liberação por token errado. A
  liberação só remove o arquivo se o conteúdo ainda for o PID do guard e é
  idempotente; `Drop` libera automaticamente. O servidor deve chamar
  `release()` em SIGINT/SIGTERM/exit antes de encerrar.

## Integração por crate

### `atrium-storage`

Fluxo de estado (`app-state.json`):
1. Ler o arquivo JSON em `StateEnvelope`; usar `revision_or_updated_at()` e
   `decrypt(&key)`. Chave errada/adulteração -> erro genérico; a camada de
   armazenamento aplica a mensagem `O estado criptografado não pôde ser
   aberto.` e o estado de recuperação.
2. Validar/migrar o estado em `atrium-core` (schema 12; schema futuro 422) e
   aplicar defaults/auditoria — fora deste crate.
3. Antes de gravar, `check_expected_revision(current, expected)`; conflito =
   `SecurityError::RevisionConflict` (409) sem tocar em disco.
4. `Revision::generate()` + `StateEnvelope::encrypt(&key, &json,
    schema_version, app_version, revision, updated_at)` e escrita atômica
   (temporário 0600 + rename), responsabilidade de `atrium-storage`.
5. ETag: `principal_tag` + `state_etag`; comparar `If-None-Match` com
   `etag_matches` e responder `Vary: Cookie`, `Cache-Control: no-cache,
   private`.

Backup:
1. `create_encrypted_backup(&key, &json_bytes, BackupMetadata { ... })`.
2. Leitura: `EncryptedBackup::parse_json(texto)` →
   `decrypt(&key, Some(&workspaceId))` → validação/migração do estado em
   `atrium-core` (422 para schema futuro) → `save` com a revisão atual
   capturada dentro da fila de mutações (regra do Senda). Lembre que o
   `decrypt` daqui não valida schema; o vínculo de escritório é verificado
   por `decrypt` e deve ser chamado com o workspace de destino.
3. Snapshot pré-restauração: mesmo formato com `purpose:
   Some("pre-restore-safety-snapshot")` e `source_revision`.

Documentos/cofre/e-mail: `VersionedEnvelope` (`version 1` ou `2`) +
`encrypt_document_bytes`/`encrypt_json`, com escrita atômica 0600 no storage.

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
  contra hashes+sal do usuário; `create_trusted_device`/
  `find_trusted_device`/`retain_trusted_devices` para `keller_trusted`;
  `sign_setup_token`/`verify_setup_token` para cadastros/convites.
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
  (`ROLE_ESCALATION`, `PRINCIPAL_TRANSFER_REQUIRED`).

## O que falta (fora deste crate)

- `atrium-storage`: escrita atômica/fsync/rename, serialização de mutações e
  resposta 409, validação/migração de schema 1→12, 422 de schema futuro,
  backup com schema, quarentena/recuperação de estado corrompido, diretório
  por workspace e `security.json` completo (usuários, papéis próprios,
  dispositivos, tentativas, coletores).
- `atrium-server`: rotas HTTP, parsing de cookie/`X-CSRF-Token`, sessão
  restaurada de snapshot, ligação de conta/usuário/MFA, step-up de reauth com
  senha+TOTP, rate limits de redefinição de senha, fluxo de redefinição de
  senha (token 32 B persistido só como hash, expiração 30 min, uso único,
  revogação de sessões e dispositivos), smoke tests HTTP e CSP/cabeçalhos.
- Ledger de auditoria (`specs/audit-policy.md`), minimização/redação de
  detalhes e paginação/exportação: pertencem ao servidor/`atrium-core`; este
  crate não cria eventos de auditoria.
- Fluxo de MFA de contas (enroll/enable/disable/rotação legada com predicado
  `hasActiveMfa`): as primitivas criptográficas/TOTP/recuperação estão
  prontas, mas a máquina de estados de conta fica no servidor.
- Migração/hidratação de `security.json` legado (usuário mestre sem lista
  `users`, `mfaEnabled` ausente etc.) e bridge de `loginAttempts` com os
  demais campos do arquivo em um único save serializado.
