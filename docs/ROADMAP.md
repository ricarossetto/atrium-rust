# Roadmap — atrium-rust

Status: planejamento vivo (sem datas inventadas; ordenar por dependência e risco).  
Base: `main` 8bf624c + relatórios/revisões em `<workspace>/entregas/atrium-rust/`.

## Princípios

- Não prometer funcionalidade não integrada/validada.
- Segurança e privacidade antes de conveniência.
- Nenhum dado real/segredo em repositório, CI ou fixtures.
- Portar por contratos observáveis do Senda (schema 12, envelopes, rotas, regras de prazo/privacidade).

## Fases

### Fase A — Integração servidor/CLI com storage + security + core (prioridade máxima)
**Objetivo:** substituir adaptadores de referência do `atrium-server`/`atrium-cli` por implementações reais.  
**Depende de:** crates `atrium-core`, `atrium-security`, `atrium-storage` já portados (concluído).  
**Escopo:** wiring de `StateStore`/`StateRepository`; health com `storeStatus`/`storeIntegrity`/recovery; `POST/GET /api/state` com validação/sanitização/projeções do core; auth real (scrypt, TOTP, recovery, RBAC fino, throttle persistido, CSRF/sessão); lock de instância no boot; CLI `state inspect/migrate`, `backup create/restore`, `user/totp`; limites/erros alinhados (16 MB state, 10 MB backup).  
**Critérios de aceite:** testes de integração HTTP com diretório temporário; 401/403/409/413/422/423/500 corretos; backup/restore schema 12 compatível com Senda; sem segredos em logs; `cargo test --workspace` e `bash scripts/ci.sh` verdes.  
**Risco:** regressão de compatibilidade de formato; mitigação com fixtures sintéticas do Senda e revisões independentes.

### Fase B — Clientes judiciais reais (read-only), TLS/A1 e coletores
**Objetivo:** tornar operacionais os conectores judiciais com segurança.  
**Depende de:** Fase A (auth/storage/config) e da primitiva do cofre em `atrium-security` (Fase C parcial) para o ambiente controlado.  
**Escopo:** cliente HTTP/TLS hardened; suporte A1 (PKCS#12) onde exigido; coletores DJEN/DataJud/eproc/PJe/Domicílio somente leitura; normalização para o formato do core; rate limit/backoff/auditoria; sem escrita/ciência/peticionamento.  
**Critérios de aceite:** testes com fixtures/servidores mock; nenhum segredo/certificado real em repo; erros sensíveis redigidos; política read-only preservada.

### Fase C — Cofre de credenciais judiciais
**Status:** primitiva portada para `atrium-security` (`judicial_credentials`, main 8bf624c) com revisão independente: cofre por workspace, A1/PFX + senha, OAB/UF/titular, TOTP/otpauth/QR SVG, envelope AES-256-GCM e rotação por re-encrypt.  
**Objetivo:** operar o cofre no produto, sem expor segredos.  
**Depende de:** Fase A (`atrium-security` integrado ao servidor/CLI) e Fase B (requisitos dos conectores).  
**Escopo restante:** persistir pelo `atrium-storage` (envelope JSON, escrita atômica `0600`); rotas de cadastro/consulta/rotação/revogação com RBAC por usuário; referência opaca na UI/CLI; auditoria e backup/restore sem vazar segredo.  
**Critérios de aceite:** testes de criptografia/controle de acesso; workspace errado nunca abre; backup/restore preserva envelope sem vazar segredo; RBAC aplicado; nenhum segredo em logs/estado exportado.

### Fase D — UI real (auth, estado, credenciais, fluxos)
**Objetivo:** sair da demo para operação real com backend.  
**Depende de:** Fases A–C.  
**Escopo:** login/setup/CSRF/sessão; carregar coleções reais de `/api/state` (projeções autorizadas); mutações com revisão/If-Match e tratamento de 401/403/409/423; gestão de fontes/credenciais sem expor segredo; manter regras de privacidade/prazo/tratamento no backend.  
**Critérios de aceite:** testes host + smoke wasm; estados de erro/conflito visíveis; nenhuma regra de permissão/prazo/persistência duplicada no cliente; acessibilidade básica preservada.

### Fase E — QA ampliado e CI/Colab final
**Objetivo:** aumentar confiança antes de integrações sensíveis.  
**Depende de:** código integrado das fases anteriores.  
**Escopo:** proptest/fuzz/bench para core, cálculos, judicial e parser de estado; cenários de concorrência 409; golden fixtures Senda; execução Colab reprodutível.  
**Critérios de aceite:** suites verdes local/CI/Colab; evidências em `<workspace>/entregas/atrium-rust/`.

### Fase F — Ambiente de testes com credenciais reais (controlado)
**Objetivo:** validar integrações externas com segurança.  
**Depende de:** Fases B–D, política de acesso.  
**Escopo:** ambiente isolado, máquina/conta dedicada, cofre cifrado, OAB/A1/senha/QR-TOTP fornecidos fora do repo; logs redigidos; dados reais nunca commitados.  
**Critérios de aceite:** checklist de segurança assinado; testes read-only; evidência sem segredos/dados pessoais.

### Fase G — Desktop release
**Objetivo:** empacotar app desktop com confiança.  
**Depende de:** Fase A (servidor real), D (UI dist) e contrato estável.  
**Escopo:** build Tauri Linux/Windows/macOS no Colab/runner com libs; empacotar `atrium-server` + UI dist; assinatura/updater próprios (sem reaproveitar chave/endpoints do Senda); smoke de abertura/health/token/porta ocupada.  
**Critérios de aceite:** instaladores gerados, checksums/assinaturas, validação em runners por SO.

### Fase H — Paridade ampla de produto
**Objetivo:** cobrir famílias restantes do Senda conforme prioridade.  
**Depende de:** Fases A–D.  
**Escopo:** busca/rotas de domínio, importação, documentos, e-mail, integrações Google/INPI, admin/diagnóstico, relatórios, fluxos judiciais adicionais, paridade de campos/UX.  
**Critérios de aceite:** por família: spec mapeada, testes, revisão independente, docs atualizadas.

## Itens imediatos (próxima rodada recomendada)

1. Integrar `atrium-server` ao `StateStore` + `atrium-security` + validação do `atrium-core` (Fase A).
2. Expor backup/restore/migrate na CLI usando storage real.
3. Fazer UI consumir `/api/state` real (somente leitura autenticada) antes de mutações.
4. Integrar o cofre de credenciais (Fase C) ao servidor/CLI/UI antes de clientes autenticados reais.
