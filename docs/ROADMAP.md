# Roadmap — atrium-rust

Status: planejamento vivo (sem datas inventadas; ordenar por dependência e risco).

Base: `main` `c1a0285` (2026-12-19, após entregas das Ondas 1 e 2) + relatórios/revisões em `<workspace>/entregas/atrium-rust/`.

## Princípios

- Não prometer funcionalidade não integrada/validada.
- Segurança e privacidade antes de conveniência.
- Nenhum dado real/segredo em repositório, CI ou fixtures.
- Portar por contratos observáveis do Senda (schema 12, envelopes, rotas, regras de prazo/privacidade).

## Fases

### Fase A — Integração servidor/CLI, projeção por principal e gestão de conta
**Status na main `c1a0285`: fluxo principal e projeção por principal entregues; rotas HTTP de conta/backup pendentes.**
- Entregue: `StorageStateRepository`, `SecurityAuthService`, `CoreStateValidator`, `ATRIUM_ENCRYPTION_KEY` obrigatória, `ATRIUM_BOOT_TOKEN`/`bootToken` em `/api/health`, setup em duas etapas com TOTP/recuperação/trusted device/throttle persistido, estado cifrado com ETag/409/422/423, lock de instância, CLI (`state inspect/migrate`, `backup create/list/restore`), motor fail-closed `atrium-core::projection` (`4b9bb0c`, `REV-CORE-PROJECTION-R3`) **ligado em `GET/POST /api/state`** com ETag por principal (`Vary: Cookie`, `Cache-Control: no-cache, private`) e guarda `NEW_INSTALL` admin (`c1a0285`, `REV-SERVER-WIRE-ALL-R2`).
- Primitivas puras de gestão de conta prontas em `atrium-security` (`mfa.rs`, `step_up.rs`, `account.rs`, `session_snapshot.rs`, `domain_token.rs`, merge `7267c2c`, `REV-SECURITY-ACCOUNT-R2`; documentadas em [`../crates/atrium-security/docs/API.md`](../crates/atrium-security/docs/API.md)).
- **Escopo restante:** ligar no `atrium-server` as rotas HTTP de gestão de conta/MFA/step-up/troca-reset de senha/convites/aprovação/alteração de papel/transferência de titularidade/snapshot cifrado de sessões (com throttle persistido, entrega de e-mail fora-de-banda e equalização de latência); rotas HTTP de backup/restore (`/api/system/backup*`); administração de usuários/papéis/equipes; seleção multi-workspace no HTTP (`ws-default`); comandos `user`/`totp` de conta, senha e rotação de chaves na CLI.

### Fase B — Clientes judiciais reais (read-only), A1/mTLS e coletores
**Status na main `c1a0285`: A1/PFX pure-Rust, mTLS TJRS, DJEN multi-página e DataJud multi-lote entregues e ligados no servidor.**
- Entregue: `ConcreteHttpClient` HTTPS (com mTLS opcional via `A1Identity`), decodificador PKCS#12/PFX recursivo pure-Rust sob `PfxBudget` (`src/a1.rs`, sem `cc`/`ring`/`openssl-sys`/`rayon` em deps normais), `run_datajud_batch_collection` (teto 250 + refresh em `401`/`403`), `collect_djen_workspace_terms` (multi-página/orçamento) e `diagnose_eproc_tjrs_read_only` com `ReadOnlyViolation` (`a6ba07f`, `REV-JUDICIAL-A1-R3`), todos expostos via `POST /api/judicial/collectors/diagnose` (`c1a0285`).
- **Escopo restante:** fluxos autenticados ao vivo via navegador/sidecar para PJe SSO/PJeOffice `:8800`, Domicílio Eletrônico sem sessão Bearer/tenant em memória e portais eproc fora do TJRS; CAPTCHA assistido por humano; fila/agendamento durável; e validação manual ao vivo de Ricardo no TJRS com credenciais reais.
- **Critérios de aceite:** testes com fixtures/servidores mock; nenhum segredo/certificado real em repo; erros sensíveis redigidos; política read-only preservada.

### Fase C — Cofre de credenciais judiciais
**Status na main `c1a0285`: entregue no produto (HTTP/CLI/UI + validação A1/PFX pure-Rust).**
- Entregue: primitiva `judicial_credentials` em `atrium-security`; rotas `GET/POST /api/judicial/credentials`, `DELETE /api/judicial/credentials/{id}` e `POST /api/judicial/credentials/{id}/totp/verify` em `atrium-server` com RBAC, CSRF/`Origin`, validação pure-Rust `load_a1_identity` fora do `Mutex`, metadados mascarados, teto `413 VAULT_TOO_LARGE`, leitura sem TOCTOU, escrita atômica `0700`/`0600` e trilha `judicial-credentials-audit.jsonl` (`fe27a82` + `c1a0285`); subcomandos `atrium judicial credentials` e `diagnose`; cliente/tela em `atrium-ui` (`6d79b73`).
- **Escopo restante:** decodificação de imagem QR na UI; subcomando HTTP/CLI de rotação de chave (`reencrypt_credential_envelope`); visualização de `judicial-credentials-audit.jsonl` na UI; migração opcional da persistência para `atrium-storage`; uso controlado com credenciais reais (Fase F).

### Fase D — UI real (auth, estado, credenciais, diagnóstico)
**Status na main `c1a0285`: entregue no escopo operacional e cofre/diagnóstico.**
- Entregue: setup em duas etapas (`bootstrapToken` opcional em memória, `recoveryCodes` exibidos uma vez), `trustedDevice` (`trustBrowser` + revogação com CSRF), mutações reais em `POST /api/state` com `If-Match`/ETag e tratamento/rollback de `409`/`422`/`423`, cofre judicial alinhado (`tjrs`/`eproc`/`pje`/`domicilio`, `holderName`, `totp/verify`) e painel de diagnóstico somente leitura (`6d79b73`, `REV-UI-OPS-VAULT-R2`, `ui-ops-vault-browser.json`).
- **Escopo restante:** decodificação de imagem QR na UI; telas de gestão de conta/MFA/senha/usuários (após rotas HTTP da Fase A); consumo de rotas dedicadas de domínio; `history.pushState`/deep-link; cobertura de navegador sob CSP no CI.

### Fase E — QA ampliado e CI/Colab final
**Status na main `c1a0285`: expandido para Wave 2 e entregue no host.**
- Entregue: `atrium-qa` cobre projeção, cofre judicial, cálculos PDF/XLSX/Fábrica e contratos server/UI (com PFX EC P-256 sintético gerado em runtime em `c1a0285`), `qa-fuzz` (**12 seções**, 13 contadores) e `qa-bench` (**49 benchmarks**) (`1d25c7f`, `REV-QA-WAVE2`).
- **Escopo restante:** testes de DOM/navegador no CI, `libfuzzer`/AFL opcionais, oráculo JS quando o Node for aceitável no CI, benchmarks estatísticos (`criterion`) se necessário e execução Colab reprodutível de builds pesados.

### Fase F — Ambiente de testes com credenciais reais (controlado)
**Status na main `c1a0285`: infraestrutura pronta; validação ao vivo pendente.**
- Entregue: [`../scripts/start-test-env.sh`](../scripts/start-test-env.sh) e [`TEST_ENV.md`](TEST_ENV.md) (`fe27a82`, atualizados em `c1a0285` para A1/PFX real, mTLS/TOTP TJRS, DJEN multi-página e DataJud multi-lote, sem segredos em `argv` e limpeza `--wipe` segura).
- **Escopo restante:** validação manual ao vivo de Ricardo no TJRS com certificado A1 + senha + OAB + TOTP reais seguindo [`TEST_ENV.md`](TEST_ENV.md); evidência final sem dados pessoais/segredos.

### Fase G — Desktop release
**Status na main `c1a0285`: bootstrap seguro e isolamento concluídos; build nativo/release pendentes.**
- Entregue: diretório de dados isolado `atrium-rust`, bootstrap atômico `0700`/`0600` (`runtime.env`) de `ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET`, `ATRIUM_BOOT_TOKEN` efêmero CSPRNG validado em tempo constante em `/api/health`, resolução de `ATRIUM_STATIC_DIR`, `SecretRedactor` nos logs e [`../desktop/README.md`](../desktop/README.md) sincronizado (`4ccea70`, `REV-DESKTOP-KEYS`).
- **Escopo restante:** build/testes Tauri completos em runners nativos com GTK/WebKit2GTK (Linux), MSVC/WebView2 (Windows) e Xcode (macOS); empacotamento automático do diretório gerado `desktop/ui-dist` em release; assinatura de instaladores e updater Ed25519 próprio (sem reaproveitar chave/endpoints do Senda).

### Fase H — Paridade ampla de produto
**Objetivo:** cobrir famílias restantes do Senda conforme prioridade.
**Depende de:** Fase A (rotas de conta/backup) e Fase B (fluxos autenticados adicionais).
**Escopo:** rotas dedicadas de `documents`/`communications` (`server_authoritative_documents` e `server_authoritative_communications`), busca (`/api/search`), importação, sync, e-mail, IA, integrações Google/INPI, admin/diagnóstico/feedback/reset de fábrica, consolidação dedicada de publicações/tarefas e CORS configurável.
**Critérios de aceite:** por família: spec mapeada, testes, revisão independente, docs atualizadas.

### Fase I — Paridade restante de cálculos
**Status na main `c1a0285`: XLSX/base64, PDF texto endurecido, Fábrica e CNIS oficial integrados (`cb265b1`, `REV-CALCULOS2-R8`).**
- Entregue: leitura XLSX em base64 (`calamine`), extração textual de PDF endurecida (`lopdf` sem `rayon` + pré-contagem linear de 200.000 tokens + `Content::decode` direto + 100.000 operações + 4.096 operandos/op), contratos da Fábrica de Cálculos, CNIS oficial, LC 142 **34/34** e fator previdenciário `0,31`/`0,26` sem +5 anos.
- **Escopo restante:** `lerDocumento` multipart/FormData, métodos Fábrica não portados, `FabricaEnvelope.raw`, `timeoutMs`, OCR (binários externos), geração de PDF/relatórios, e acompanhamento das limitações documentadas (`Image XObject` em `pdf-extract 0.12.1`, `DecodeParms` array/ref, `BitsPerComponent < 8`, `MAX_XREF_ENTRIES = 16 000`).

## Itens imediatos (próxima rodada recomendada)

1. Executar a validação manual ao vivo de Ricardo no TJRS usando [`../scripts/start-test-env.sh`](../scripts/start-test-env.sh) e [`TEST_ENV.md`](TEST_ENV.md), registrando evidência sem segredos.
2. Ligar no `atrium-server` (e na `atrium-ui`) as rotas HTTP para gestão de conta/MFA/step-up/troca-reset de senha/convites/aprovação/papéis/transferência de titularidade e snapshot cifrado de sessões reaproveitando as primitivas já aprovadas em `atrium-security` (`7267c2c`).
3. Expor `/api/system/backup*`, administração de usuários/papéis, rotas dedicadas de `documents`/`communications` e famílias restantes do Senda (incluindo `/api/search` e seleção multi-workspace).
4. Implementar os fluxos autenticados ao vivo via navegador/sidecar para PJe SSO/PJeOffice `:8800`, Domicílio Eletrônico sem sessão em memória e portais eproc fora do TJRS, além de decodificação de imagem QR na UI.
5. Rodar build/testes Tauri completos em runners nativos (Linux GTK/WebKit2GTK, Windows MSVC/WebView2, macOS Xcode) e definir empacotamento UI, assinatura e updater Ed25519.
6. Avançar em cobertura de navegador sob CSP no CI e nos itens restantes de `atrium-calculos` (métodos Fábrica pendentes, multipart, `Image XObject`).
