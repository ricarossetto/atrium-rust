# Roadmap — atrium-rust

Status: planejamento vivo (sem datas inventadas; ordenar por dependência e risco).

Base: `main` `a7d0ac1` (2026-12-19, após integração das **Ondas 1–5** e da suíte **E2E full-stack real**, Item 96) + relatórios/revisões em `<workspace>/entregas/atrium-rust/`.

## Princípios

- Não prometer funcionalidade não integrada/validada.
- Segurança e privacidade antes de conveniência.
- Nenhum dado real/segredo em repositório, CI ou fixtures.
- Portar por contratos observáveis do Senda (schema 12, envelopes, rotas, regras de prazo/privacidade).

## Fases concluídas na `main` `a7d0ac1`

### Fase A — Integração servidor/CLI, projeção por principal e gestão de conta
**Status: concluída no escopo das Ondas 1–5 (43 rotas HTTP).**
- Entregue: auth/setup em duas etapas, TOTP, trusted device, MFA (`enroll`/`verify`/`disable`/`rotate`), step-up, troca/redefinição de senha (`PasswordResetDelivery`), convites, administração de usuários/papéis/titularidade, snapshot cifrado `sessions.enc.json`, `GET/POST /api/state` projetado (incluindo endurecimento de `"publications"` legada), backups com step-up `backup:restore`, `/api/search` projetado/mascarado, comunicações, documentos e workspaces (`3b23abc`, `REV-SERVER-WAVE5-R2`).
- CLI operacional concluída: `state inspect|migrate`, `backup create|list|restore`, `key rotate` (multi-workspace atômico com rollback), `user list|unlock|reset-mfa`, `judicial credentials list|inspect-qr|add|remove|verify-totp`, `judicial queue list|enqueue` e `judicial diagnose` (`3d2f526`, `REV-CLI-OPS-R3`).
- **Pendência residual:** plugar um transporte SMTP externo real na porta `PasswordResetDelivery` (atualmente `NoopAuditPasswordResetDelivery`).

### Fase B — Clientes judiciais reais (read-only), BER PKCS#12, 21 portais e sidecar
**Status: entregue no código; validação ao vivo TJRS/DJEN depende de IP brasileiro.**
- Entregue: `ConcreteHttpClient` HTTPS (mTLS opcional), PKCS#12/PFX pure-Rust sob `PfxBudget` com suporte BER RFC 7292 (`0x80`+`EOC`, `0x24`, `0xa0`, `0e3f704`), **21 portais eproc**, cliente sidecar loopback estrito read-only (PJeOffice/Domicílio), orquestrador unificado `collector_runner`, DataJud (250 + refresh) e DJEN multi-página (`483bc7f`, `REV-JUDICIAL-SIDECAR-RUNNER-R2`).
- **Pendência legítima:** chamadas ao vivo para TJRS (`eproc1g.tjrs.jus.br`) e DJEN (`comunicaapi.pje.jus.br`) originadas de VPS fora do Brasil sofrem bloqueio GeoIP (`403` Cloudflare/CloudFront); executar validação ao vivo read-only a partir de IP brasileiro. DataJud CNJ responde normalmente.

### Fase C — Cofre de credenciais judiciais e QR migration
**Status: concluída no HTTP/CLI/UI.**
- Entregue: `otpauth_migration.rs` pure-Rust (`5acb433`), `POST /api/judicial/credentials/inspect-qr`, `qrAccountIndex`/`--qr-account-index`, `GET /api/judicial/credentials/audit` anti-symlink, `atrium key rotate` e trilha visual na `atrium-ui`.
- **Melhoria opcional futura:** migrar persistência do cofre judicial (`judicial-credentials*.json` / `.jsonl`) de `atrium-server/src/judicial_vault.rs` para `atrium-storage`.

### Fase D — UI real e E2E full-stack em Chromium headless
**Status: concluída e validada sob CSP real (Item 96, `f327863`).**
- Entregue: `8+2` variantes de `Screen`, `AccountTab::{Account,Admin,Backups}`, conta/MFA/admin/backups, mutações em `POST /api/state` (`If-Match`/ETag + rollback), busca global, fila/comunicações/docs/workspaces, CNIS/cálculos/memorial HTML seguro, seletor QR `otpauth-migration://`, auditoria, deep-links `pushState`/`replaceState`/`popstate`, `localStorage` restrito a `atrium_theme` e listeners `Closure<dyn Fn(Event)>`.
- Suíte `scripts/run-e2e-browser.sh` + `scripts/e2e-browser.mjs`: **7 etapas reais** (`0` mocks, `0` erros/violações/vazamentos).

### Fase E — QA ampliado (Wave 4)
**Status: concluída no host (`72edc90`, `REV-QA-WAVE4-R2`).**
- Entregue: **138 testes** em `atrium-qa` (**1.035 passed, 0 failed, 2 ignored** no workspace completo), `qa-fuzz` (**20 seções / 24 contadores**) e `qa-bench` (**59 benchmarks únicos**).
- **Escopo futuro:** rodar a suíte E2E Playwright no GitHub Actions, `libfuzzer`/AFL opcionais, oráculo JS e pin por SHA nas Actions.

### Fase F — Ambiente isolado com credenciais reais (Item 43)
**Status: validado localmente no `dryRun: true`; TJRS/DJEN ao vivo aguardam IP brasileiro.**
- Entregue: [`../scripts/start-test-env.sh`](../scripts/start-test-env.sh) e [`TEST_ENV.md`](TEST_ENV.md). Decodificadores BER PKCS#12 + `otpauth-migration://` validados em ambiente isolado com certificado A1 ICP-Brasil real e TOTP real no `dryRun: true` local (sem expor dados pessoais).

### Fase G — Desktop release (Tauri 2)
**Status: hardening/polish concluído (`af3d664`); empacotamento nativo pendente fora da VPS.**
- Entregue: `runtime_env.rs` (`fchmod`, `atomic_create_private_file`, 7 entradas de detecção), `open_private_append_log` anti-symlink/`O_NOFOLLOW` + redação na fronteira de linha, `ATRIUM_BOOT_TOKEN` em tempo constante, `build-ui.sh --sync-only` e `validate-config.sh`.
- **Pendência legítima:** build, empacotamento e assinatura nativa dos instaladores desktop (Windows `.msi`/`.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`) em runners com toolchain nativo de cada OS, além de updater Ed25519 próprio.

### Fase H — Paridade complementar de produto
**Pendências abertas (pós-Ondas 1–5):**
- Ativar `server_authoritative_documents` e `server_authoritative_communications` em `POST /api/state` quando desejado.
- Seleção multi-workspace em sessões além de `ws-default`.
- Famílias restantes do Senda: IA, e-mail completo, integrações Google/INPI, feedback/reset de fábrica e CORS configurável.

### Fase I — Paridade restante de cálculos
**Status: Wave 4 + Polish concluídos (`ed5abf6`, `REV-CALCULOS-POLISH`).**
- Entregue: XLSX/base64, PDF texto endurecido (`lopdf` sem `rayon`), Fábrica, `conferencia_indices`, LC 142 **34/34** (perfil/persistência/snapshot), fator previdenciário **`0,31`/`0,26` sem +5 anos** (divergência deliberada vs Senda legado), `sha256` FIPS 180-4 em streaming e `memorial` JSON + HTML CSP-safe.
- **Limitações remanescentes:** OCR (binários externos), `lerDocumento` multipart, métodos Fábrica restantes, `FabricaEnvelope.raw`, `timeoutMs`, `Image XObject` (`pdf-extract 0.12.1`), `DecodeParms` array/ref, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000`.

## Próximos passos legítimos

1. **Build/empacotamento/assinatura nativa dos instaladores Tauri 2** (Windows `.msi`/`.exe`, macOS `.dmg`, Linux `.AppImage`/`.deb`) em runners nativos e definição do updater Ed25519 próprio.
2. **Validação ao vivo somente leitura em TJRS/DJEN a partir de IP brasileiro** usando [`../scripts/start-test-env.sh`](../scripts/start-test-env.sh) e [`TEST_ENV.md`](TEST_ENV.md).
3. **Transporte SMTP externo real** plugado na porta `PasswordResetDelivery`.
4. Incluir `scripts/run-e2e-browser.sh` no GitHub Actions (com runner contendo Playwright/Chromium) e pinar Actions por SHA.
5. Avaliar prioridade de paridade residual (`server_authoritative_*` em `/api/state`, seleção multi-workspace em sessões, IA/Google/INPI, OCR/multipart em `atrium-calculos`).
