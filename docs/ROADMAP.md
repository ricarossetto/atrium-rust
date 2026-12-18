# Roadmap — atrium-rust

Status: planejamento vivo (sem datas inventadas; ordenar por dependência e risco).

Base: `main` 2dd844b + relatórios/revisões em `<workspace>/entregas/atrium-rust/`.

## Princípios

- Não prometer funcionalidade não integrada/validada.
- Segurança e privacidade antes de conveniência.
- Nenhum dado real/segredo em repositório, CI ou fixtures.
- Portar por contratos observáveis do Senda (schema 12, envelopes, rotas, regras de prazo/privacidade).

## Fases

### Fase A — Integração servidor/CLI com storage + security + core
**Status na main `2dd844b`: entregue no fluxo principal.** `StorageStateRepository`, `SecurityAuthService` e `CoreStateValidator` substituíram os adaptadores de referência no servidor; `ATRIUM_ENCRYPTION_KEY` passou a ser obrigatória; `ATRIUM_BOOT_TOKEN`/`bootToken` foi implementado em `/api/health`; setup em duas etapas com TOTP/recuperação/trusted device/throttle persistido; estado cifrado AES-256-GCM com ETag/409/422/423; migrações/quarentena/backup na CLI; lock de instância e marcadores de porta/lock. Evidências: `INTEGRATION-RELATORIO.md`, `REV-INTEGRATION-R2.md`.
**Escopo restante:** rotas HTTP de backup/restore; administração de usuários/papéis/convites/MFA/step-up; `password/forgot|reset|change`; projeções por principal/escopo privado/`captureSuppressed` no `/api/state`; guardas finas de RBAC por rota; seleção multi-workspace no HTTP; persistência de sessões entre reinícios (se desejada); comandos `user`/`totp`/senha/rotação de chave na CLI; alinhar default HTTP de estado (10 MiB configurável) ao limite de 16 MB do storage quando fizer sentido.

### Fase B — Clientes judiciais reais (read-only), TLS/A1 e coletores
**Status na main `2dd844b`: parcialmente entregue.** O `ConcreteHttpClient` HTTPS (ureq 3 + rustls/rustls-rustcrypto, TLS verificado, allowlist fail-closed, redirects hop-a-hop, retry/`Retry-After`, redação) e os fluxos read-only concretos de eproc (chave pública), DataJud (`_search`), DJEN (página JSON), Domicílio/Central (listagem/ticket/API/HTML/coleta) e PJe (GET em rotas confirmadas sob guard default-deny) estão implementados e testados com servidor sintético local. Evidências: `JUDICIAL-NET-RELATORIO.md`, `REV-JUDICIAL-NET-R2.md`.
**Escopo restante:** fluxos autenticados A1/TOTP/navegador/sidecar (eproc autenticado, PJe autenticado/PJeOffice, obtenção de sessão PDPJ/Bearer/tenant), CAPTCHA assistido por humano, orquestração multi-lote do DataJud (teto de 250 processos), coletor DJEN multi-página com fila durável e agendamento, runner durável do Domicílio, sidecar TJRS/Omni, smoke live somente leitura em ambiente isolado, e exposição/orquestração via `atrium-server` (rotas `/api/judicial/*`).
**Critérios de aceite:** testes com fixtures/servidores mock; nenhum segredo/certificado real em repo; erros sensíveis redigidos; política read-only preservada.

### Fase C — Cofre de credenciais judiciais
**Status na main `2dd844b`:** primitiva portada para `atrium-security` (`judicial_credentials`: cofre por workspace, A1/PFX + senha, OAB/UF/titular, TOTP/otpauth/QR SVG, envelope AES-256-GCM, rotação por re-encrypt) com revisão independente; tela/contrato de credenciais implementado em `atrium-ui` (404 honesto enquanto o servidor não expõe rotas).
**Objetivo:** operar o cofre no produto, sem expor segredos.
**Escopo restante:** persistir pelo `atrium-storage` (envelope JSON, escrita atômica `0600`); rotas HTTP/CLI de cadastro/consulta/rotação/revogação com RBAC por usuário; referência opaca na UI/CLI (a UI já tem a tela); auditoria e backup/restore sem vazar segredo; validação real do PFX no sandbox A1; uso no ambiente controlado de credenciais reais.
**Critérios de aceite:** testes de criptografia/controle de acesso; workspace errado nunca abre; backup/restore preserva envelope sem vazar segredo; RBAC aplicado; nenhum segredo em logs/estado exportado.

### Fase D — UI real (auth, estado, credenciais, fluxos)
**Status na main `2dd844b`: parcialmente entregue.** A UI tem telas de Acesso e Credenciais, sessão real (login/TOTP/logout/CSRF em memória), setup em duas etapas (`POST /api/auth/setup` → desafio `setupToken`/`manualSecret`/`otpauthUrl`/`expiresAt`/`qrDataUrl?` → `POST /api/auth/setup/verify` com TOTP ou `skipMfa`), `bootstrapToken` opcional apenas em memória (distinto de `ATRIUM_BOOT_TOKEN`/`bootToken` do desktop/health), `recoveryCodes` exibidos uma vez, pré-visualização demo do desafio, coleções reais de `/api/state` e fallback sintético identificado. Evidências: `UI-REAL-RELATORIO.md`, `REV-UI-REAL-R2.md`, `ui-real-browser.json`, `UI-SETUP-RELATORIO.md`, `REV-UI-SETUP.md`, `ui-setup-browser.json`.
**Escopo restante:** trusted device/revogação na UI (`trustedDevice` é desserializado nas respostas e `LoginRequest` prevê `trustBrowser`, mas a tela não oferece confiar no navegador nem chama `/api/auth/trusted-device/revoke`); carregar/consumir rotas reais de mutação com revisão/If-Match e tratamento de 401/403/409/423/429 quando existirem; rotas de domínio e HTTP do cofre no servidor (tela de credenciais operacional quando as rotas existirem); MFA de conta/recuperação/alteração de senha e projeção por principal no `/api/state`; `history.pushState`/deep-link; cobertura HTTP/navegador sob CSP no CI; manter regras de privacidade/prazo/tratamento no backend.
**Critérios de aceite:** testes host + smoke wasm; estados de erro/conflito visíveis; nenhuma regra de permissão/prazo/persistência duplicada no cliente; acessibilidade básica preservada.

### Fase E — QA ampliado e CI/Colab final
**Status na main `2dd844b`: entregue no host.** `atrium-qa` cobre `atrium-security`, `atrium-server`, `atrium-core`, `atrium-storage`, `atrium-calculos`, `atrium-judicial` e UI host com proptest, fuzz determinístico (8 seções e contadores de cobertura) e microbenchmarks. Evidências: `QA2-RELATORIO.md`, `REV-QA2-R2.md`.
**Escopo restante:** testes de DOM/navegador no CI, `libfuzzer`/AFL opcionais, oráculo JS quando o Node for aceitável no CI, benchmarks estatísticos (`criterion`) se necessário, cenários de concorrência 409 mais amplos e execução Colab reprodutível de builds pesados.
**Critérios de aceite:** suites verdes local/CI/Colab; evidências em `<workspace>/entregas/atrium-rust/`.

### Fase F — Ambiente de testes com credenciais reais (controlado)
**Objetivo:** validar integrações externas com segurança.
**Depende de:** Fases B–D, política de acesso.
**Escopo:** ambiente isolado, máquina/conta dedicada, cofre cifrado, OAB/A1/senha/QR-TOTP fornecidos fora do repo; logs redigidos; dados reais nunca commitados.
**Critérios de aceite:** checklist de segurança assinado; testes read-only; evidência sem segredos/dados pessoais.

### Fase G — Desktop release
**Status:** o contrato `ATRIUM_BOOT_TOKEN`/`bootToken` já está implementado e testado no `atrium-server`; a casca Tauri 2 não foi compilada na VPS (libs de sistema ausentes) e ainda não gera/injeta `ATRIUM_ENCRYPTION_KEY`/`ATRIUM_SESSION_SECRET`. O `desktop/README.md` precisa ser sincronizado.
**Objetivo:** empacotar app desktop com confiança.
**Depende de:** Fase A (servidor real), D (UI dist) e contrato estável.
**Escopo:** build Tauri Linux/Windows/macOS no Colab/runner com libs; shell gerar/injetar as chaves exigidas pelo servidor; empacotar `atrium-server` + UI dist; assinatura/updater próprios (sem reaproveitar chave/endpoints do Senda); smoke de abertura/health/token/porta ocupada.
**Critérios de aceite:** instaladores gerados, checksums/assinaturas, validação em runners por SO.

### Fase H — Paridade ampla de produto
**Objetivo:** cobrir famílias restantes do Senda conforme prioridade.
**Depende de:** Fases A–D.
**Escopo:** busca/rotas de domínio, importação, documentos, e-mail, integrações Google/INPI, admin/diagnóstico, relatórios, fluxos judiciais adicionais, projeção de privacidade/secretaria/financeiro no HTTP, merge/consolidação de publicações/tarefas no fluxo real, paridade de campos/UX.
**Critérios de aceite:** por família: spec mapeada, testes, revisão independente, docs atualizadas.

### Fase I — Paridade restante de cálculos
**Status:** `CALCULOS2-RELATORIO.md` descreve uma frente separada (branch `feat/calculos-parity` no worktree de origem) com leitura XLSX em base64, extração textual de PDF, contratos da Fábrica de Cálculos e CNIS oficial, **ainda não integrada à main `2dd844b`**.
**Objetivo:** incorporar e revisar essa paridade sem quebrar o crate puro atual.
**Escopo:** merge da frente, revisão independente, confirmar limites/segurança (XLSX/PDF malformados), documentar métodos Fábrica ainda não portados e lacunas (multipart, OCR, timeout/transporte), atualizar `NOTICE`/docs de dependências se aplicável e validar testes/oráculo LC 142.
**Critérios de aceite:** testes do crate verdes, revisão independente aprovada, docs/PARITY atualizada com o que entra e o que continua fora.

## Itens imediatos (próxima rodada recomendada)

1. Concluir as pendências da UI real: trusted device/revogação na tela, consumo de rotas reais de mutação com revisão/If-Match e cobertura de navegador sob CSP no CI (o setup em duas etapas com `bootstrapToken` opcional, `recoveryCodes` uma vez e preview demo já está entregue na main `2dd844b`, revisado em `REV-UI-SETUP.md`).
2. Expor no servidor as rotas do cofre judicial (`/api/judicial/credentials`), persistindo no `atrium-storage` com RBAC/auditoria/revogação, para ativar a tela já pronta da UI.
3. Implementar projeção do estado por principal/escopo privado/`captureSuppressed` e guardas finas de RBAC no `/api/state`/rotas antes de uso com dados reais de terceiros.
4. Expor backup/restore e administração de usuários/MFA/reset de senha no servidor/CLI e alinhar rotas restantes do Senda.
5. Integrar/avaliar a frente de cálculos (registrada no `CALCULOS2-RELATORIO.md`) e os fluxos judiciais autenticados/A1/browser/sidecar em ambiente controlado, sem dados reais no repo/CI.
6. Preparar o release desktop: injeção de chaves pelo shell, build Tauri em runner/Colab, empacotamento e updater/assinatura próprios.
