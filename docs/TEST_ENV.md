# Ambiente Isolado de Testes do Cofre Judicial (Item 43)

Este guia descreve como subir uma instância local isolada em `127.0.0.1`, cadastrar OAB, certificado digital A1 (PFX) + senha e QR/TOTP (mínimo TJRS: `tjrs`, `eproc`, `pje`, `domicilio`), executar diagnósticos **estritamente somente leitura** e apagar tudo ao final sem expor segredos.

> **Segurança**: nunca grave chaves, arquivos `.pfx`/`.p12`, senhas, segredos TOTP ou URIs `otpauth://` dentro do repositório git, em logs ou em linhas de comando visíveis (`ps` / histórico do shell).

---

## 1. Subir o ambiente isolado

```bash
bash scripts/start-test-env.sh
```

Opções úteis:
- `--dir /caminho/fora/do/repo`: diretório isolado (padrão: `/tmp/atrium-test-env`, modo `0700`);
- `--port 4179`: porta local em `127.0.0.1` (padrão: `4179`);
- `--no-build`: reaproveita `target/debug/atrium-server` se já compilado;
- `--init-only`: cria apenas o diretório `0700` e o arquivo `0600` de chaves sem iniciar o servidor.

O script gera `ATRIUM_ENCRYPTION_KEY` (32 bytes) e `ATRIUM_SESSION_SECRET` em `<DIR>/env.sh` com permissão `0600`, **sem imprimir os valores no terminal**. Se `crates/atrium-ui/dist` existir, a interface web também é servida.

Verificação rápida de saúde:

```bash
curl -s http://127.0.0.1:4179/api/health
```

---

## 2. Criar usuário administrador e autenticar

### Pela interface web
Acesse `http://127.0.0.1:4179`, conclua o cadastro inicial do administrador (duas etapas: dados + confirmação TOTP ou opção sem MFA) e entre com sua sessão.

### Via HTTP (`curl`)
Em outro terminal, defina a URL base e um cookie jar temporário com modo `0600`:

```bash
BASE="http://127.0.0.1:4179"
COOKIES="$(mktemp)"
chmod 600 "$COOKIES"

# Etapa 1: inicia o setup inicial sem colocar a senha na linha de comando (argv)
read -r -s -p "Senha forte do admin: " ADMIN_PASS && echo
ADMIN_PASS="$ADMIN_PASS" jq -n \
  '{username:"admin",displayName:"Administrador Local",email:"admin@example.test",password:env.ADMIN_PASS,oab:"000000",oabUf:"RS",enableMonitoring:true}' \
  | curl -sS -X POST "$BASE/api/auth/setup" \
      -H "Content-Type: application/json" \
      --data-binary @-
unset ADMIN_PASS
```

Copie o `setupToken` retornado na etapa 1 e conclua a etapa 2 (com código do autenticador ou `"skipMfa":true` apenas para ambiente local descartável):

```bash
read -r -s -p "Setup token: " SETUP_TOKEN && echo
read -r -s -p "Código 6 dígitos do autenticador: " SETUP_CODE && echo
SETUP_TOKEN="$SETUP_TOKEN" SETUP_CODE="$SETUP_CODE" jq -n \
  '{setupToken:env.SETUP_TOKEN,code:env.SETUP_CODE}' \
  | curl -sS -c "$COOKIES" -X POST "$BASE/api/auth/setup/verify" \
      -H "Content-Type: application/json" \
      --data-binary @-
unset SETUP_TOKEN SETUP_CODE
```

Guarde o `csrfToken` retornado em memória (apenas na variável do shell):

```bash
read -r -s -p "CSRF token: " CSRF && echo
```

---

## 3. Cadastrar OAB, Certificado A1 (PFX) e QR/TOTP no Cofre

Os dados ficam cifrados com AES-256-GCM em:
`<DIR>/data/workspaces/ws-default/judicial-credentials.json` (permissão `0600`, gravação atômica).

Ao enviar `pfxBase64` (ou `--pfx-file` na CLI), o servidor valida imediatamente o envelope PKCS#12 em pure Rust (`atrium-judicial::a1`, suporte DER e BER RFC 7292 incluindo comprimento indefinido `0x80` + terminador `EOC`, `OCTET STRING` construída `0x24` e `[0] IMPLICIT OCTET STRING` construída `0xa0`, teto de 1 MiB e orçamento `PfxBudget`) fora da thread async (`spawn_blocking`):
- confere a senha, a integridade do PFX, a presença e correspondência matemática da chave privada e do certificado folha, e a vigência (UTC);
- preenche automaticamente os metadados reais mascarados em `certificate` (`algorithm`, `notBefore`, `notAfter`, `holderMasked`, `issuer`, `fingerprintSha256Masked`, `hasPrivateKey`), ignorando metadados arbitrários enviados pelo cliente;
- recusa com `400 INVALID_CREDENTIAL` (sem ecoar senha, chave nem PFX) se a senha estiver errada, o arquivo estiver corrompido, sem chave privada ou se o certificado estiver **expirado** ou **ainda não vigente**.

### Via HTTP (`POST /api/judicial/credentials`)
Portais aceitos no cofre: `tjrs`, `eproc`, `pje`, `domicilio`.
Todas as rotas do cofre exigem sessão autenticada e papel administrativo (`master_admin`/`office_principal` ou permissão compatível do `RoleCatalog`). Mutações exigem `Content-Type: application/json`, `Origin`/`Sec-Fetch-Site` válidos quando presentes e `X-CSRF-Token`.

Envie o corpo via stdin (`--data-binary @-`) usando `jq --rawfile` e variáveis de ambiente (`env.*`), para nunca expor PFX, senha ou segredo TOTP em `argv`/`ps` nem esbarrar em `E2BIG`:

```bash
umask 077
PFX_TMP="$(mktemp)"
chmod 600 "$PFX_TMP"
base64 /caminho/privado/certificado.pfx | tr -d '\n' > "$PFX_TMP"

read -r -s -p "Senha do A1: " A1_PASS && echo
read -r -s -p "URI otpauth ou segredo base32 (opcional): " TOTP_VAL && echo

A1_PASS="$A1_PASS" TOTP_VAL="$TOTP_VAL" jq -n \
  --arg label "TJRS Principal" \
  --arg portal "tjrs" \
  --arg oab "000000" \
  --arg oabUf "RS" \
  --arg holder "Nome do Titular" \
  --rawfile pfx "$PFX_TMP" \
  '{label:$label,portal:$portal,oab:$oab,oabUf:$oabUf,holderName:$holder,pfxBase64:$pfx,certificatePassword:env.A1_PASS}
   + (if (env.TOTP_VAL // "") != "" then {qrPayload:env.TOTP_VAL} else {} end)' \
  | curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/credentials" \
      -H "Content-Type: application/json" \
      -H "X-CSRF-Token: $CSRF" \
      --data-binary @-

rm -f "$PFX_TMP"
unset A1_PASS TOTP_VAL
```

Também são aceitos `password`, `totpSecret`, `totpUri` (`otpauthUri`), `qrAccountIndex` (`0..N-1`, para escolher uma conta compatível de QR `otpauth-migration://` multi-conta) e `totpCode` (opcional, para validar um código inicial antes de gravar).

### Inspecionar QR `otpauth-migration://` multi-conta (sem expor segredos)

Antes de cadastrar uma exportação do autenticador com múltiplas contas, inspecione os índices e a compatibilidade sem exibir `secret`, Base32 ou URI bruta:

```bash
read -r -s -p "URI otpauth-migration://: " QR_URI && echo
QR_URI="$QR_URI" jq -n '{qrPayload: env.QR_URI}' \
  | curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/credentials/inspect-qr" \
      -H "Content-Type: application/json" \
      -H "X-CSRF-Token: $CSRF" \
      --data-binary @-
unset QR_URI
```

Em seguida, envie `qrAccountIndex` no `POST /api/judicial/credentials` (ou `--qr-account-index <INDICE>` na CLI) junto do mesmo payload QR. Índices fora da faixa, contas incompatíveis ou divergência entre `qrPayload` e `otpauthUri` falham fechados com `400 INVALID_QR_ACCOUNT_INDEX`.

### Listar credenciais (apenas metadados redigidos)

```bash
curl -sS -b "$COOKIES" "$BASE/api/judicial/credentials"
```

Nunca retorna bytes do PFX, senha, segredo base32 ou URI `otpauth://`.

### Testar código TOTP com anti-replay

```bash
read -r -s -p "Código TOTP atual (6 dígitos): " CODE && echo
CODE="$CODE" jq -n '{code: env.CODE}' \
  | curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/credentials/<CRED_ID>/totp/verify" \
      -H "Content-Type: application/json" \
      -H "X-CSRF-Token: $CSRF" \
      --data-binary @-
unset CODE
```

Retorna `{"valid":true}` ou `{"valid":false}`. Um código já consumido no mesmo passo é recusado.

### Via CLI (`atrium judicial credentials`)
Use com o servidor parado (a CLI adquire `WorkspaceLock` nas escritas e recusa operar se o servidor estiver ativo, exibindo `[ATRIUM_INSTANCE_LOCKED]`):

```bash
source /tmp/atrium-test-env/env.sh

cargo run -p atrium-cli --locked -- judicial credentials inspect-qr \
  --qr-payload-file /caminho/privado/otpauth-migration.txt --json

cargo run -p atrium-cli --locked -- judicial credentials add \
  --portal tjrs \
  --label "TJRS Principal" \
  --oab 000000 \
  --uf RS \
  --pfx-file /caminho/privado/certificado.pfx \
  --password-file /caminho/privado/senha.txt \
  --qr-payload-file /caminho/privado/otpauth-migration.txt \
  --qr-account-index 0

cargo run -p atrium-cli --locked -- judicial credentials list
```

Para URI única `otpauth://totp/...` (sem exportação multi-conta), use `--totp-uri-file /caminho/privado/otpauth.txt` sem `--qr-account-index` (a flag `--qr-account-index` exige `--qr-payload-file`, `--qr-payload-env` ou `--qr-payload-stdin`).

A CLI também disponibiliza `atrium judicial queue list|enqueue` (fila durável cifrada `collector-queue.enc.json`), `atrium key rotate` (rotação atômica multi-workspace de `ATRIUM_ENCRYPTION_KEY`, com `--dry-run` e rollback) e `atrium user list|unlock|reset-mfa` (recuperação local sob `WorkspaceLock`).

---

## 4. Diagnóstico estritamente somente leitura dos coletores

O diagnóstico **nunca** peticiona, **nunca** registra ciência e **nunca** altera estado em portais (`readOnly: true` em toda resposta). Ações mutantes (como `acao=registrar_ciencia`) são barradas por `ReadOnlyViolation` antes de sair da máquina.

Portais suportados: `tjrs`, `eproc`, `pje`, `djen`, `datajud`, `domicilio`.

Comportamento ativo neste ambiente em `127.0.0.1`:
- **`tjrs` / `eproc` (autenticado com `credentialId`)**:
  - em `dryRun: true`, valida cofre, decodificação pure-Rust do PFX, vigência e TOTP (se informado, sem consumir o passo) sem acessar a rede (`ok` se válido; `auth_required` se expirado ou TOTP inválido);
  - em `dryRun: false`, monta `ConcreteHttpClient` com mTLS a partir do A1/PFX em memória, usa o `totpCode` informado (ou gera o código em memória a partir do segredo TOTP do cofre, sem jamais expô-lo) e executa `diagnose_eproc_tjrs_read_only`;
  - inclui metadados mascarados do A1 em `credentialSummary.certificate` (zero senha, PFX, chave privada ou código TOTP).
- **`djen`**: executa `collect_djen_workspace_terms` (janela inicial de 60 dias / rotina de 2 dias sem marca d'água global, deduplicação e orçamento limitado de páginas/itens).
- **`datajud`**: executa `run_datajud_batch_collection` (teto de 250 processos por execução e refresh opcional único da chave pública em `401`/`403` quando `DATAJUD_API_KEY` está configurada).
- **`pje` e `domicilio`**: diagnóstico somente leitura com classificação honesta (`auth_required` quando exigir SSO/PJeOffice ou sessão em memória ausente).

### Via HTTP (`POST /api/judicial/collectors/diagnose`)

```bash
# Dry-run local (sem rede externa): valida cofre + PFX/A1 + vigência + TOTP
curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/collectors/diagnose" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"portal":"tjrs","credentialId":"<CRED_ID>","dryRun":true}'

# Diagnóstico ao vivo mTLS/TOTP somente leitura no eproc TJRS
# (opcionalmente inclua totpCode via env/jq sem gravar em argv/histórico)
curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/collectors/diagnose" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"portal":"tjrs","credentialId":"<CRED_ID>","dryRun":false}'

# DJEN somente leitura multi-página por OAB/UF (janela 60/2 dias sem marca d'água global)
curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/collectors/diagnose" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"portal":"djen","oabNumber":"000000","oabUf":"RS","dryRun":false}'

# DataJud somente leitura multi-lote (teto 250; requer DATAJUD_API_KEY no servidor)
curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/collectors/diagnose" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"portal":"datajud","cnj":"0001234-18.2024.8.21.0001","dryRun":false}'
```

### Via CLI (`atrium judicial diagnose`)

```bash
source /tmp/atrium-test-env/env.sh
# Dry-run local A1/TOTP
cargo run -p atrium-cli --locked -- judicial diagnose --portal tjrs --credential-id <CRED_ID> --dry-run --json

# Diagnóstico ao vivo mTLS/TOTP somente leitura no eproc TJRS
cargo run -p atrium-cli --locked -- judicial diagnose --portal tjrs --credential-id <CRED_ID> --json

# DJEN e DataJud somente leitura
cargo run -p atrium-cli --locked -- judicial diagnose --portal djen --oab 000000 --uf RS --json
cargo run -p atrium-cli --locked -- judicial diagnose --portal datajud --cnj 0001234-18.2024.8.21.0001 --json
```

### Fila durável de coleta (`POST /api/judicial/jobs`)

Para testar o agendamento persistido por workspace (`collector-queue.enc.json`, AES-256-GCM, `0600`) sem tocar em portais externos, crie um job com `dryRun: true` e execute-o:

```bash
curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/jobs" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"portal":"tjrs","dryRun":true}'

curl -sS -b "$COOKIES" "$BASE/api/judicial/jobs"

curl -sS -b "$COOKIES" -X POST "$BASE/api/judicial/jobs/<JOB_ID>/run" \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d '{"dryRun":true}'
```

Em `dryRun: true`, a fila não reserva lease, não conclui o job nem avança o marcador de janela de captura (`queueMutated: false`, `watermarkAdvanced: false`).

### Resultado de validação real (ambiente isolado) e bloqueio GeoIP

- **Certificado A1 ICP-Brasil + QR TOTP (local, `dryRun: true`):** os decodificadores pure-Rust BER PKCS#12 (RFC 7292 — envelopes com comprimento indefinido `0x80` + terminador `EOC`, `0x24` e `[0] IMPLICIT` `0xa0` em `crates/atrium-judicial/src/a1.rs`) e protobuf `otpauth-migration://` (`crates/atrium-security/src/otpauth_migration.rs`) foram validados em ambiente isolado com certificado A1 ICP-Brasil real e TOTP real no `dryRun: true` local. Nenhum dado pessoal, CPF, número de OAB, senha, segredo Base32, certificado ou caminho de cofre privado é registrado neste repositório.
- **Bloqueio GeoIP em VPS fora do Brasil:** chamadas ao vivo para TJRS (`eproc1g.tjrs.jus.br`) e DJEN (`comunicaapi.pje.jus.br`) originadas de VPS fora do Brasil retornam bloqueio GeoIP (`403` Cloudflare/CloudFront). A validação ao vivo estritamente somente leitura desses dois portais exige execução a partir de IP brasileiro. O DataJud CNJ responde normalmente.

### Interpretação honesta dos status
- `ok`: validação/consulta somente leitura concluída com sucesso;
- `config_missing`: faltam parâmetros obrigatórios (ex.: `DATAJUD_API_KEY`, CNJ, OAB/UF, credencial ausente ou credencial sem PFX para mTLS);
- `auth_required`: certificado A1 expirado/inválido, código TOTP ausente/inválido/rejeitado pelo portal, ou portal exigindo sessão autenticada (ex.: Domicílio sem Bearer/tenantId ou PJe SSO);
- `captcha_required`: desafio CAPTCHA detectado (nunca contornado automaticamente);
- `rate_limited`: portal respondeu HTTP 429;
- `unavailable`: erro de rede/TLS/política, resposta inesperada ou ação mutante bloqueada por `ReadOnlyViolation`;
- `not_implemented_live`: fluxos autenticados ainda não habilitados ao vivo neste runtime (ex.: PJe SSO/PJeOffice ou eproc fora do TJRS).

---

## 5. Conferir a trilha de auditoria sem segredos

Via arquivo local:

```bash
cat /tmp/atrium-test-env/data/workspaces/ws-default/judicial-credentials-audit.jsonl
```

Via HTTP administrativo (resposta com `Cache-Control: no-store`, leitura anti-symlink limitada a 2 MiB e filtros estritos `limit` `1..=200`, `credentialId` e `action`):

```bash
curl -sS -b "$COOKIES" "$BASE/api/judicial/credentials/audit?limit=50"
```

Cada linha registra apenas `action`, `actor`, `credentialId` (quando aplicável), `portal`, `label` (quando aplicável), `outcome` e `timestamp`. Nenhum valor secreto é gravado.

---

## 6. Revogar credenciais e apagar todo o ambiente

### Remover uma credencial específica

Via HTTP:

```bash
curl -sS -b "$COOKIES" -X DELETE "$BASE/api/judicial/credentials/<CRED_ID>" \
  -H "X-CSRF-Token: $CSRF"
```

Via CLI (com servidor parado):

```bash
source /tmp/atrium-test-env/env.sh
cargo run -p atrium-cli --locked -- judicial credentials remove --id <CRED_ID>
```

### Apagar todo o diretório isolado e chaves

Pare o servidor (`Ctrl+C`), remova o cookie jar e execute `--wipe`:

```bash
rm -f "$COOKIES"
unset CSRF
bash scripts/start-test-env.sh --wipe --dir /tmp/atrium-test-env
```

O script exige o marcador `.atrium-test-env`, recusa remover enquanto houver instância ativa (lock em `${TMPDIR:-/tmp}/atrium-instance-*.lock`) e bloqueia caminhos do sistema, o repositório git, subdiretórios ou ancestrais dele.
