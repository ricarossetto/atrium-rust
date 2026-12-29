# atrium-ui — interface Rust/WASM do ATRIUM (escopo Basic)

Interface do ATRIUM em Rust para `wasm32-unknown-unknown`, sem Node e sem JavaScript próprio no produto. O escopo **Basic** cobre as nove telas: Visão geral, Processos, Publicações, Tarefas (Lista e Kanban), Agenda, Contatos, Financeiro, Cálculos e Integrações/Fontes. Fora do escopo básico, há a tela de **Acesso** (sessão, MFA, step-up e troca de senha, com as abas administrativas internas **Administração** — usuários, convites, papéis e titularidade — e **Backups** — snapshots e restauração com confirmação, preservando as 10 variantes públicas de `Screen`), a tela administrativa de **Credenciais judiciais** (com leitura/colagem local de imagem QR em Rust puro, com `rqrr`) e a importação CNIS (XLSX/PDF/CSV/texto) + execução de cálculos no servidor na aba **Cálculos**, alimentando as telas com as coleções reais de `GET /api/state` quando há sessão e mantendo a demonstração sintética identificada como fallback quando não há backend, sessão ou estado.

## UI alternativa Beta (acabamento do conceito F)

A interface atual continua sendo a **padrão** e permanece 100% intacta por default. Existe uma **UI alternativa Beta** opt-in, desligada por padrão, que aplica somente a camada de acabamento/motion do conceito F (tokens da paleta escura/clara do AcertaPrev, Inter + Playfair já embutidas offline, revelação discreta de tema, números em odômetro com largura estável, estado ocupado dos botões, `<details>` em Fold, animação curta das abas existentes e atalho de busca `Ctrl/⌘ K` ou `/` no campo atual) sobre a mesma estrutura, navegação, telas, fluxos e textos do ATRIUM.

### Como ativar

- Abra a aplicação com `?ui=beta` na URL (ex.: `http://127.0.0.1:8080/?ui=beta`). O parâmetro é removido da URL e a preferência fica gravada em `localStorage` na chave `atrium_ui_mode` com o valor `beta`.
- Também é possível definir manualmente `localStorage.setItem("atrium_ui_mode", "beta")` antes de carregar a página.
- Na UI Beta aparece o botão **Voltar ao padrão** na barra superior; ele desliga o modo na hora.

### Como desativar / reverter

- Clique em **Voltar ao padrão** na barra superior da UI Beta.
- Ou abra a aplicação com `?ui=padrao` (também aceitos `?ui=default`, `?ui=off` e `?ui=v2`): o parâmetro remove a chave `atrium_ui_mode` e volta à interface padrão.
- Ou remova a chave manualmente (`localStorage.removeItem("atrium_ui_mode")`).
- Reverter todo o recurso no código é apagar o bloco `UI alternativa Beta` no fim de `styles.css`, o campo `ui_beta`/`toggle_ui_beta` e este opt-in; a UI padrão não depende de nenhum desses elementos.

A preferência é local, não dispara `Store` nem requisição, e não guarda segredos. Com `prefers-reduced-motion: reduce`, todas as animações da UI Beta (odômetro, Fold, abas, ThemeReveal e estado ocupado) são desligadas; a troca de tema cai para troca direta e o foco visível de 2 px continua em todos os controles, inclusive `<summary>`. Na busca, `Esc` fecha a busca mobile e devolve o foco ao controle anterior (ou a `#page-title`, se ele não existir mais); o estado ocupado é marcado no botão que originou a ação (por exemplo, **Ler código**), não em outro botão do formulário. O link direto tolera o parâmetro `ui` mesmo quando a URL não pode ser limpa, e o Fold só anima na abertura real. O menu de acessibilidade e os fluxos existentes não mudam.

## Stack escolhida

**`wasm-bindgen` + `web-sys` puro, com renderização pura `App -> HTML`.**

- O estado (`App`) e os modelos vivem no host e são testados com `cargo test -p atrium-ui --locked`; a renderização é uma função pura (`render::render_app`) que devolve o HTML completo do shell e da tela ativa.
- O código de DOM, `fetch`, cookies, CSRF e listeners existe somente em `src/wasm.rs` sob `#[cfg(target_arch = "wasm32")]`, usando `wasm-bindgen`, `js-sys`, `wasm-bindgen-futures` e `web-sys`.
- Não foi adotado framework de componentes (Leptos/Yew/Dioxus): o escopo é entregue com menos dependências, sem proc macros extras de UI e com testes de estado/renderização no host sem DOM. A delegação de eventos usa `data-action`, `data-input`, `data-change`, `data-file` e `data-form`.
- Dependências são pure Rust (`serde`, `serde_json`, `wasm-bindgen`, `js-sys`, `web-sys`, `wasm-bindgen-futures`); não há crates que exijam compilador C. Base64 é codado no próprio crate (`api::encode_base64`), sem dependência nova.

## Arquitetura

| Arquivo | Papel |
|---|---|
| `src/model.rs` | Entidades (processo, publicação, tarefa, agenda, contato, fonte, cálculo salvo), formatação pt-BR/CNJ/moeda/data, cálculo demonstrativo em centavos (rejeita overflow e entradas inválidas) e dados sintéticos. Textos são próprios (`String`) para receber demo ou backend. |
| `src/state.rs` | Store único `App`, fluxo unidirecional, filtros/busca, privacidade da demonstração (particular/segredo também na busca de Processos), tema/densidade locais, 409/422/423/erro/401/403/429 e sondagem da API (`storeStatus`/`stateStatus`). Guarda sessão, CSRF, dispositivo confiável, desafio de setup em duas etapas e recoveryCodes apenas em memória, snapshots otimistas de `/api/state` para reversão em falha, rascunho de nova tarefa, gate administrativo, estado do cofre/verificação TOTP e diagnóstico dos coletores. |
| `src/render.rs` | Função pura `render_app(&App) -> String` com shell V2 e as 9 telas Basic + Acesso (setup em duas etapas, desafio TOTP, código/`skipMfa`, `trustBrowser`/revogação de dispositivo confiável, códigos de recuperação) + Credenciais (cofre, verificação TOTP e diagnóstico somente leitura dos coletores); escape HTML em todo texto dinâmico; QR só como data URL raster validada; ícones do sprite próprio; nenhuma regra de permissão/prazo duplicada; drawer móvel com `role="dialog"`, `aria-modal` e `inert` no fundo. |
| `src/api.rs` | DTOs serde tolerantes de `/api/health`, `/api/auth/status`, setup em duas etapas (`SetupRequest` com `bootstrapToken` opcional, `SetupChallenge` e `SetupVerifyRequest`), login (`trustBrowser`), revogação de dispositivo confiável, logout, `GET|POST /api/state` (schema 12, `If-Match`/ETag, `expectedRevision`, mutações JSON preservando campos brutos), cofre judicial (`tjrs`/`eproc`/`pje`/`domicilio`, `holderName`, `oabNumber`/`hasCertificate`, `totp/verify`) e diagnóstico somente leitura dos coletores; mapeamento de 400/401/403/404/409/422/423/429/5xx; payloads e desafios com `Debug` redigido; contrato documentado abaixo. |
| `src/wasm.rs` | Entrada `#[wasm_bindgen(start)]`, aplicação do HTML em `#app`, delegação de eventos, restauração de foco/seleção, trap de foco do drawer (`Tab`/`Shift+Tab`) e `Escape`, tema em `localStorage` (`atrium_theme`), `<meta name="theme-color">` e `fetch` com `credentials: same-origin`, `cache: no-store`, `X-CSRF-Token` nas mutações autenticadas e `If-Match` em `POST /api/state`. |
| `index.html` | Documento estático com `lang="pt-BR"`, viewport mobile, sprite SVG inline (sem `<script>` inline e sem handlers `on*`), links de favicon e links Trunk. |
| `styles.css` | Tokens semânticos V2 (`--v2-color-*`, `--v2-*`) light/dark, shell, primitivas, telas, acesso/cofre, responsivo 390 → desktop, foco visível e alvos ≥ 44px no mobile. |
| `assets/icons.svg` | Sprite próprio para referência/serviço estático; 32 símbolos, sendo 28 derivados de `Atrium-Senda/assets/icons/atrium-ui-icons.svg` (mesmo projeto) + `atrium-icon-emblem`, `login`, `logout` e `shield` deste crate (ver `NOTICE.md`). |
| `assets/fonts/` | Fontes locais WOFF2 Inter (400/500/600) e Playfair Display (500/600), sem CDN de fontes; licenças OFL 1.1 integrais em `assets/fonts/OFL-Inter.txt` e `assets/fonts/OFL-PlayfairDisplay.txt`. |
| `NOTICE.md` | Proveniência do sprite e atribuições/licenças das fontes (sem direitos autorais falsos). |
| `Trunk.toml` / `build-wasm.sh` | Build WASM via Trunk ou via `wasm-bindgen-cli` (versão compatível com o `Cargo.lock`), loader externo `bootstrap.js`, sem script inline. |

### Dados e autoridade

- Sem backend, as telas mostram **dados sintéticos de demonstração** (`Advogada Teste`, `Cliente Teste`, `teste@example.test`, `OAB/RS 000000`, sufixo `.test`), sempre rotulados `Modo demonstração`.
- Com sessão autenticada e `GET /api/state` disponível, as telas exibem as coleções reais (`processes`, `intimations`/`publications`, `tasks`, `agenda`, `contacts`, `calculations`, `sources`) convertidas em view models. O aviso de demonstração desaparece.
- O parser aceita o envelope `{ revision, state }` e o estado direto, campos ausentes, nomes legados (`processNumber`, `publications`, `type`, `summary`, `role`…) e itens malformados (omitidos sem derrubar a coleção). Nenhum caminho de produção usa `unwrap`/`expect` para dados do backend.
- O **backend é a autoridade** de ACL, escopo particular, segredo de justiça, prazo e revisão. O cliente não duplica essas regras: com dados reais, exibe o que o backend devolveu, já projetado para a sessão, e mascara nomes sob segredo declarado na apresentação. Busca e filtros são apenas de apresentação sobre o que o backend devolveu.
  - **Projeção no servidor:** `GET /api/state` devolve somente o que o usuário da sessão pode ver. O `atrium-server` remove registros particulares de outras pessoas, publicações com captura suprimida, dados financeiros sem permissão e itens fora do escopo da equipe, e mascara nomes em segredo de justiça (`atrium-core::projection`). `POST /api/state` aplica a mesma regra na escrita e preserva os registros que o usuário não vê.
- Em falha de rede, 401, 403, 404, 409, 429, estado ausente ou `stateStatus` de recuperação/versão incompatível, a mensagem é durável e a demonstração sintética volta **identificada**; nunca há sucesso fictício. Instalação nova (`NEW_INSTALL`) mostra telas vazias, sem inventar registros.
- O tema (`atrium_theme`) e a densidade Basic são preferências locais de apresentação; não disparam `Store`, request ou gravação. Sessão, CSRF, senha e segredos nunca vão para `localStorage`.
- Leitura (`Lida`/`Não lida`) é distinta de tratamento (`Não tratada`/`Em revisão`/`Tratada`/`Descartada`) e de ciência judicial; nenhum prazo é inferido de texto (só datas declaradas).
- Ações de leitura/tratamento de publicação e status/criação rápida de tarefa persistem via `POST /api/state` quando há backend conectado (`Content-Type: application/json`, `X-CSRF-Token`, cabeçalho `If-Match` com o `ETag`/revisão atual e `expectedRevision` no JSON, preservando os campos brutos do estado recebido em `GET /api/state`). No modo demonstração, as mesmas ações operam apenas em memória local, sem requisições. Em `200`, `revision`/`etag` são atualizados; em `409 REVISION_CONFLICT`, a alteração otimista é revertida e o aviso exibe um botão para recarregar os dados sem sobrescrever silenciosamente; em `422 FUTURE_SCHEMA`, `423 RECOVERY_REQUIRED`, `401`, `403`, `429` ou `5xx`, o estado otimista é revertido e o erro permanece visível em pt-BR (em `401`, a sessão local é encerrada).

## Contrato de autenticação

O `atrium-server` deste repositório implementa todas as rotas abaixo. A redefinição de senha não envia e-mail, porque ainda não há transporte SMTP. Se a interface for usada com um servidor sem alguma rota, o `404` é exibido como indisponibilidade, nunca como sucesso.

| Rota | Corpo enviado | Resposta usada pela UI |
|---|---|---|
| `GET /api/auth/status` | — | `{configured, authenticated, user?, csrfToken?, mfaRequired?, trustedDevice?}` |
| `POST /api/auth/setup` | `{username, displayName, email, password, confirmPassword?, oab?, oabUf?, enableMonitoring, bootstrapToken?}` | Servidor real: `{setupToken, manualSecret, otpauthUrl, expiresAt, qrDataUrl?}` (desafio em duas etapas, **sem** cookie/sessão). Resposta legada/adaptador de referência: `{authenticated, csrfToken, user, recoveryCodes?}` + cookie de sessão. |
| `POST /api/auth/setup/verify` | `{setupToken, code}` (TOTP) ou `{setupToken, skipMfa: true}` | `{authenticated: true, csrfToken, user, mfaRequired: false, trustedDevice, recoveryCodes?}` + cookie de sessão; `recoveryCodes` só quando MFA foi ativado e exibidos uma única vez |
| `POST /api/auth/login` | `{username, password, code?, trustBrowser?}` (`code` = TOTP quando exigido; `trustBrowser` enviado como `true` quando o checkbox está marcado) | `{authenticated, csrfToken, user, mfaRequired?, trustedDevice?}` + cookie; `401 {code:"MFA_REQUIRED", mfaRequired:true}` abre a etapa TOTP preservando `trustBrowser` |
| `POST /api/auth/trusted-device/revoke` | `{}` + `X-CSRF-Token` (`same-origin`, `no-store`) | `{ok, revoked?}`; só limpa o indicador local quando confirmado |
| `GET /api/auth/trusted-devices` | sessão | Lista os dispositivos confiáveis da própria conta |
| `DELETE /api/auth/trusted-devices/{id}` | `X-CSRF-Token` | Revoga um dispositivo da própria conta |
| `POST /api/auth/trusted-devices/revoke-all` | `{}` + `X-CSRF-Token` | Revoga todos os dispositivos da própria conta |
| `POST /api/auth/logout` | `{}` + `X-CSRF-Token` | `{ok, user}`; cookie de sessão expirado |
| `POST /api/auth/password/forgot` | `{identifier}` | `{ok, message?}` |
| `POST /api/auth/password/reset` | `{token, newPassword}` | `{ok, message?}` |
| `POST /api/auth/invite/accept` | `{inviteToken, username, displayName, password, email?}` (público, sem CSRF) | `201 {ok: true, user}` (redireciona para login; `401` = convite inválido/expirado, `409` = conta já existente/limite, `404`/`501` indicam rota ausente, `429` preserva `Retry-After`; segredos zeroizados e redigidos em `Debug`) |
| `POST /api/auth/mfa/enroll` | `{}` + `X-CSRF-Token` | `{enrollToken, manualSecret, otpauthUrl, expiresAt, qrDataUrl?}` (QR apenas raster validado) |
| `POST /api/auth/mfa/verify` | `{enrollToken, code}` + `X-CSRF-Token` | `{ok, mfaEnabled, recoveryCodes}` (confirma ativação inicial **ou** desafio de rotação TOTP; `recoveryCodes` exibidos uma única vez até dispensar/logout) |
| `POST /api/auth/mfa/disable` | `{password, code?, recoveryCode?}` + `X-CSRF-Token` | `{ok, mfaEnabled}` (campos limpos imediatamente no envio) |
| `POST /api/auth/mfa/rotate` | `{action, code?, recoveryCode?}` + `X-CSRF-Token` + `X-Step-Up-Token` (`account:mfa`) | `{ok, recoveryCodes?, enrollToken?, manualSecret?, otpauthUrl?, expiresAt?, qrDataUrl?}`; ações alinhadas ao servidor: `"totp"` (exige `code` ou `recoveryCode` atual para iniciar novo desafio TOTP, confirmado em `POST /api/auth/mfa/verify` com `{enrollToken, code}`) e `"recovery_codes"` (regenera códigos de recuperação) |
| `POST /api/auth/step-up` | `{scope, password?, code?, recoveryCode?}` + `X-CSRF-Token` | `{stepUpToken, scope, expiresAt}` (`stepUpToken` apenas em memória, redigido em `Debug`, limpo após uso/expiração/logout; nunca em `localStorage`/DOM; exige `password` atual e, quando MFA está ativo, `code` ou `recoveryCode`) |
| `POST /api/auth/password/change` | `{currentPassword, newPassword}` + `X-CSRF-Token` | `{ok, sessionsRevoked}` (campos `type=password` sempre `value=""` no DOM; limpa indicador local de dispositivo confiável) |

## Contratos de Administração, Backups e Cálculos CNIS/Servidor

O `atrium-server` implementa estas rotas. Telas **Administração** e **Backups** só aparecem na navegação e só enviam requisições quando `AuthUser::is_admin()` é verdadeiro.

| Rota | Corpo / Cabeçalhos | Resposta usada pela UI |
|---|---|---|
| `GET /api/admin/users` | sessão admin | `{users: [{id, username, displayName, email, role, officeRoleId?, isPrincipal?, status, mfaEnabled, createdAt}]}` (exibe papel efetivo `officeRoleId` sem perder proteção de `isPrincipal`; permite aprovar contas `pending_approval` diretamente para `active`) |
| `GET /api/admin/invites` | sessão admin | `{invites: [{id, email, role, officeRoleId?, status, expiresAt, createdAt}]}` |
| `POST /api/admin/invites` | `{email, role}` + `X-CSRF-Token` | `201 {invite, inviteToken}` (`inviteToken` exibido uma única vez até dispensar/logout) |
| `DELETE /api/admin/invites/{id}` | `X-CSRF-Token` | `{ok, revoked}` |
| `POST /api/admin/users/{id}/status` | `{status}` (`active`/`suspended`/`inactive`) + `X-CSRF-Token` | `{ok, user}` |
| `POST /api/admin/users/{id}/role` | `{role}` + `X-CSRF-Token` | `{ok, user}` |
| `POST /api/admin/ownership/transfer` | `{targetUserId}` + `X-CSRF-Token` + `X-Step-Up-Token` (`office:ownership`) | `{ok, previousOwnerId, newOwnerId}` (exige confirmação explícita na tela; encerra a sessão local porque o servidor revoga a sessão do titular anterior) |
| `GET /api/system/backups` | sessão admin | `{backups: [{name, sizeBytes, createdAt}]}` |
| `POST /api/system/backups` | `{}` + `X-CSRF-Token` | `201 {ok, backup}` |
| `POST /api/system/backups/restore` | `{name}` + `X-CSRF-Token` + `X-Step-Up-Token` (`backup:restore`) | `{ok, restoredFrom, revision}` (exige confirmação: seleção + checkbox) |
| `POST /api/calculations/cnis/import` | `{format: "xlsx"|"pdf"|"csv"|"text", contentBase64?, text?}` + `X-CSRF-Token` | `{ok, source, links, warnings}` (teto de 10 MiB validado em bytes e base64 antes do envio; `Debug` redige `links`; saída escapada contra XSS; limpa nome do arquivo selecionado em falha/envio) |
| `POST /api/calculations/run` | `{kind, payload}` + `X-CSRF-Token` | `{ok, kind, result}` (saída escapada em `<pre>`) |
| `POST /api/calculations/memorial` | `X-CSRF-Token` | Memorial em JSON e HTML seguro, oferecido como download |
| `GET /api/system/updates` | sessão admin | Versão instalada, canal, frequência e estado da atualização |
| `POST /api/system/updates/{check,apply,rollback,settings}` | `X-CSRF-Token` | Verificar, aplicar, reverter e configurar atualizações |

## Contratos de busca global, fila de coleta, comunicações, documentos e workspaces

Estas seções são abas internas (`ProcessesTab`, `PublicationsTab`, `IntegrationsTab`) e barra de busca no `topbar`, preservando intactas as 10 variantes públicas de `Screen`. Rotas ausentes (`404`/`501`) degradam com aviso claro em pt-BR sem travar a interface.

| Rota | Corpo / Cabeçalhos | Resposta usada pela UI |
|---|---|---|
| `GET /api/search?q=<termo>&limit=25` | sessão | `{ok, query, total?, items|results: [{kind|entityType, id, title, subtitle|snippet|context, matchedField?, updatedAt?}]}` (anti-resposta obsoleta via `global_search_seq`; escape HTML completo; `Debug` redige título e trecho) |
| `GET /api/judicial/jobs` | sessão | `{ok, jobs|items: [{id|jobId, portal, mode?, kind?, status, dryRun?, attempts, maxAttempts?, lastError|lastErrorKind?, createdAt|createdAtMs?, updatedAt|updatedAtMs?, nextRunAt|nextAttemptAtMs?}]}` (inclui `failed_permanent` com badge `is-danger`) |
| `POST /api/judicial/jobs` | `{portal, dryRun, kind?, credentialId?, oabNumber?, oabUf?, cnj?}` + `X-CSRF-Token` | `{ok, job}` |
| `POST /api/judicial/jobs/{id}/run` | `{}` + `X-CSRF-Token` | `{ok, job}` |
| `GET /api/communications?limit=50` | sessão | `{ok, communications|items: [{id, processCnj|processNumber?, court|organ?, kind?, summary, recipient?, publishedAt|ingestedAt|updatedAt?, status|treatmentStatus?}]}` (`Debug` redige CNJ, resumo e destinatário) |
| `GET /api/documents?limit=50` | sessão | `{ok, documents|items: [{id, name, mimeType, sizeBytes, processId?, sha256?, encrypted?, createdAt}]}` (`Debug` redige nome, vínculo e digest) |
| `POST /api/documents` | `{name, mimeType, contentBase64, processId?}` + `X-CSRF-Token` | `{ok, document}` (limite de 5 MiB validado sem cópia duplicada; base64 apenas em memória em `PENDING_DOCUMENT`, com botão **Limpar arquivo** e zeroização em `http_request_full`/`Drop`/logout/`401`) |
| `DELETE /api/documents/{id}` | `X-CSRF-Token` | `{ok, deleted}` (confirmação; falha não apaga eventual upload pendente) |
| `GET /api/workspaces` | sessão | `{ok, activeWorkspaceId?, workspaces|items: [{id|workspaceId, displayName|name, slug?, active?, isDefault?, role?}]}` (exibido no chip do topo e no cartão de sessão; carregado apenas com sessão ativa) |

Observação de expiração de sessão: respostas `401` com `code: "NOT_AUTHENTICATED"` ou `"UNAUTHENTICATED"` (ou qualquer `401` em rotas que não aceitam credenciais) encerram a sessão local e limpam buffers em memória (`PENDING_PFX`, `PENDING_CNIS_FILE`, `PENDING_QR_TOTP`, `PENDING_DOCUMENT`); `401` de credencial/TOTP inválido (`INVALID_CREDENTIALS`, `INVALID_MFA_CODE`, `MFA_REQUIRED`) mantém a sessão ativa.

### Leitura local de imagem QR para TOTP (Credenciais judiciais)

- Permite selecionar ou colar (`Ctrl+V`) uma imagem PNG/JPEG/WebP (limite de 5 MiB) no campo de QR da tela de credenciais.
- Decodifica a imagem em Rust puro (`rqrr`) dentro do WASM, sem `BarcodeDetector`, script inline ou envio da imagem ao servidor (compatível com a CSP `script-src 'self' 'wasm-unsafe-eval'`).
- Payloads `otpauth://totp/...`, `otpauth://hotp/...` ou segredos base32 válidos são guardados apenas em memória (`PENDING_QR_TOTP`) até o envio/limpeza/logout — nunca em `localStorage`, `sessionStorage`, console ou DOM persistente.
- Quando a imagem não contém QR legível, a tela avisa e a pessoa pode colar o endereço `otpauth://` ou a chave.

### Setup em duas etapas (primeiro acesso)

1. A UI envia o formulário de cadastro para `POST /api/auth/setup` com `Content-Type: application/json` e `credentials: same-origin`. O `atrium-server` real responde `200` com o desafio `{setupToken, manualSecret, otpauthUrl, expiresAt}` (expiração em ms Unix; TTL de 10 min no servidor) e **não** abre sessão nem devolve `user`.
2. A tela de Acesso exibe o segredo manual e a URI `otpauth://` (o QR só é renderizado se a API devolver `qrDataUrl`/`qrCode` como data URL de imagem raster `png/jpeg/gif/webp` validada, como no cofre) e a validade do desafio. A UI então chama `POST /api/auth/setup/verify` com `{setupToken, code}` ou `{setupToken, skipMfa:true}`.
3. No sucesso, a UI aplica o perfil público, o CSRF e o cookie `HttpOnly` da sessão; `recoveryCodes`, quando presentes, são exibidos uma única vez (até dispensar/logout) e nunca persistidos. Respostas legadas já autenticadas (`authenticated:true` + `user`) continuam aceitas na primeira etapa.
4. Erros `400`/`401`/`403`/`409`/`422`/`429`/`5xx` permanecem visíveis: `400` validação; `401` código inválido mantém o desafio para reenvio e `401` de `setupToken` expirado/adulterado (ou `429` de tentativas esgotadas no verify) volta ao formulário de cadastro para recomeçar; `409 ALREADY_CONFIGURED` leva ao login com a mensagem do servidor; `403` de bootstrap mantém o formulário para corrigir o token; `429` do setup respeita `Retry-After`; `5xx` nunca viram sucesso. `Recomeçar cadastro` limpa o desafio e mantém apenas campos não sensíveis.
5. Sem backend, a tela permite pré-visualizar o desafio em duas etapas de forma **identificada como demonstração** (`DEMO-NAO-USAR`), sem enviar requisição nem criar sessão fictícia; o envio real só ocorre com servidor.

### `bootstrapToken` e `ATRIUM_BOOT_TOKEN` (contratos distintos)

- O `bootstrapToken` do setup é um campo opcional do corpo de `POST /api/auth/setup`. O `atrium-server` o exige (comparação em tempo constante) quando configurado com `SETUP_BOOTSTRAP_TOKEN` ou `ATRIUM_SETUP_BOOTSTRAP_TOKEN`; sem essa variável o setup só aceita peer loopback e um `bootstrapToken` enviado é recusado com `400 BOOTSTRAP_TOKEN_UNCONFIGURED`. Erros de bootstrap: `403 BOOTSTRAP_TOKEN_REQUIRED`/`INVALID_BOOTSTRAP_TOKEN` ou `400 BOOTSTRAP_TOKEN_UNCONFIGURED`, sempre com a mensagem segura do backend.
- O campo "Token de bootstrap (opcional)" do formulário nasce vazio, é `type=password`, nunca é re-renderizado nem vai para `localStorage`/log, e o `Debug` de `SetupRequest`/`AuthForm` o redige. O valor só é enviado quando o operador o informa; campo vazio é omitido do JSON.
- O `ATRIUM_BOOT_TOKEN` do shell desktop é **outro** contrato: o shell gera o token por tentativa, passa-o ao `atrium-server` via ambiente e exige o mesmo valor em `GET /api/health` (`bootToken`) para confirmar que o servidor local é o seu filho. Esse `bootToken` não é `bootstrapToken` de setup, não é lido/encaminhado pela UI e não deve ser colado no campo de bootstrap.

- Transporte: `fetch` com `credentials: same-origin` (o cookie de sessão é `HttpOnly`/`SameSite=Strict`) e `cache: no-store`.
- **CSRF**: o token vem de `csrfToken` em `/api/auth/status` ou na resposta de login/setup/verify, fica somente em memória e é enviado como `X-CSRF-Token` em toda mutação autenticada (logout e cofre). Login/setup/setup-verify/recuperação são rotas públicas de sessão e não têm CSRF de sessão; `Origin`/`Content-Type` continuam sendo validados pelo servidor.
- **TOTP**: quando o backend responde `mfaRequired`/`requiresMfa: true` (ou código conhecido), a UI abre a etapa de código de 6 dígitos e reenvia `{username, password, code}`. A senha fica apenas em memória entre as etapas e é limpa após sucesso/falha. No setup, o desafio usa o mesmo campo de código (ou `skipMfa: true`) e o `setupToken`/segredo/URI ficam apenas em memória até concluir, expirar ou recomeçar.
- Erros: 400 (validação), 401 (sessão/setup expirado ou código inválido), 403 (CSRF/permissão/bootstrap), 404 (rota não integrada), 409 (conflito/already configured), 422 (semântica), 429 (limite, com `Retry-After` quando presente) e 5xx são exibidos com mensagem durável. O corpo de erro usa apenas `message`/`error`/`detail` e `code` conhecido; HTML/texto puro/JSON estranho não são ecoados.
- Senha, token de bootstrap, `setupToken`, segredo TOTP, URI `otpauth://`, código do autenticador, códigos de recuperação, token de redefinição e CSRF nunca são escritos em `localStorage`, log ou console; no HTML aparecem somente durante a etapa ativa (segredo/URI do desafio na confirmação em memória) e não persistem após concluir, expirar, recomeçar ou dispensar.

## Contrato do cofre judicial e diagnóstico dos coletores

O `atrium-server` implementa estas rotas:

| Rota | Função |
|---|---|
| `GET /api/judicial/credentials` | Lista **metadados sem segredos**: `{ok, credentials:[{id,label,portal,oab|oabNumber,oabUf,holderName?,hasPfx|hasCertificate,hasTotp,createdAt,updatedAt}]}` (array direto também aceito). |
| `POST /api/judicial/credentials` | Cadastra/atualiza. Corpo JSON: `{label, portal, oab?, oabUf?, holderName?, pfxBase64?, pfxFileName?, password?, totpSecret?, otpauthUri?}`. Exige `X-CSRF-Token` e papel administrativo. Resposta: `{ok, credential?, qrDataUrl?, otpauthUri?}`. |
| `POST /api/judicial/credentials/{id}/totp/verify` | Valida código TOTP de 6 dígitos (`{code}`) contra a credencial salva. Exige `X-CSRF-Token` e papel administrativo. |
| `DELETE /api/judicial/credentials/{id}` | Remove a credencial. Exige `X-CSRF-Token` e papel administrativo. |
| `POST /api/judicial/collectors/diagnose` | Diagnóstico somente leitura dos coletores. Corpo JSON: `{portal, credentialId?, oabNumber?, oabUf?, cnj?, accessKey?, totpCode?, dryRun}`. Exige `X-CSRF-Token`. Renderiza `ok`, `readOnly`, `status`, `summary`, `checkedAt`, `itemsFound`, `credentialSummary` e `diagnostics[]` sanitizados (escape HTML). |

- `portal` no cofre alinhado a `atrium-security`: `tjrs`, `eproc`, `pje` e `domicilio`.
- `portal` no diagnóstico dos coletores: `tjrs`, `eproc`, `pje`, `djen`, `datajud` e `domicilio`.
- O PFX pode ser colado em base64 ou lido de um arquivo `.pfx`/`.p12` no navegador (limite de 1 MiB); o conteúdo é convertido em base64 apenas em memória, limpo após envio/logout/`401` e nunca é exibido ou gravado em `localStorage`/`sessionStorage`. A senha do certificado (`type="password"`, sempre `value=""`), o segredo/URI TOTP, `accessKey` e `totpCode` são lidos no envio e limpos imediatamente da memória e do DOM.
- `qrDataUrl` só é renderizado se for data URL de imagem raster (`png/jpeg/gif/webp`), validada também na renderização; SVG/HTML não é aceito. `otpauthUri` só é exibido se começar com `otpauth://`, uma única vez, com botão de fechar.
- Toda falha (`401`/`403`/`404`/`409`/`422`/`423`/`429`/`5xx`) é durável. Nenhum segredo é incluído em mensagem de erro, `Debug` (`CredentialPayload`/`CredentialSecrets`/`TotpVerifyRequest`/`DiagnoseSecrets`/`DiagnoseRequest`) ou HTML.

## Telas e estados

- **Visão geral**: fila "Precisa de atenção" no topo (abre a tarefa ou a publicação) e métricas de publicações não tratadas, tarefas abertas e próximo compromisso.
- **Processos**: busca (cliente exibido/mascarado, órgão, área, movimento, número/CNJ com ou sem máscara), tabela com scroll local e alvo de toque ≥ 44px no mobile, detalhe com movimentos declarados e máscara de segredo.
- **Publicações**: busca, filtros por tratamento/leitura, lista e detalhe com ações de leitura e tratamento (persistidas via `POST /api/state` com `If-Match`/ETag quando conectado; locais no modo demonstração), selos de particular/segredo e prazo declarado (nunca inferido).
- **Tarefas**: formulário de nova tarefa rápida, busca, alternância Lista/Kanban, atalho Concluir/Reabrir e mudança de situação por select (lista) nos dois modos, persistidos via `POST /api/state` com `If-Match`/ETag quando conectado.
- **Agenda**: busca e lista de compromissos com data declarada em pt-BR.
- **Contatos**: busca, filtro por papel com contagens e cartões com e-mail/telefone.
- **Cálculos**: lista somente leitura dos cálculos salvos vindos do backend e formulário declaratório em centavos (sem ponto flutuante), com validação e memória de cálculo.
- **Integrações e fontes**: cartão da API com saúde real (`storeStatus`/`storeIntegrity`), sessão, `stateStatus`, origem das telas (demo x API), fontes do estado, botão “Verificar API novamente”, pré-visualização local de 409 e atalhos para Acesso/Credenciais.
- **Acesso**: setup do primeiro responsável em duas etapas (desafio TOTP com segredo/URI/QR validado, código ou `skipMfa`, `bootstrapToken` opcional, expiração/reenvio, pré-visualização demo sem servidor), login (usuário/senha, etapa TOTP e checkbox `trustBrowser`), sessão ativa com indicador e revogação de dispositivo confiável (`POST /api/auth/trusted-device/revoke`), logout, recuperação de senha, lista de dispositivos confiáveis e exibição única dos códigos de recuperação.
- **Credenciais judiciais**: administrativa (papel admin quando há sessão; pré-visualização identificada sem sessão), cadastro de A1/PFX + senha + titular + OAB/UF + TOTP/QR (`tjrs`/`eproc`/`pje`/`domicilio`), lista de metadados, teste de código TOTP (`POST /api/judicial/credentials/{id}/totp/verify`), remoção em duas etapas e painel de **diagnóstico somente leitura dos coletores** (`POST /api/judicial/collectors/diagnose`).
- Estados: carregando a API (`aria-busy`), vazio por recorte, erro, conflito 409, 401, 403, 404, 429, aviso durável dispensável. Empty/erro/409/429 nunca são mascarados como sucesso.
- Shell: sidebar no desktop, drawer com scrim, `role="dialog"`/`aria-modal`, foco contido (`Tab`/`Shift+Tab`), `inert` no fundo e botão “Mais” até 860px, navegação inferior (Hoje, Tarefas, Publicações, Agenda, Mais), skip-link, chip `Basic`, alternância de tema claro/escuro, ícones SVG próprios sem emojis, foco visível e `prefers-reduced-motion`.

## Comandos

```sh
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

# Testes no host (lógica, view models, renderização das telas)
cargo test -p atrium-ui --locked

# Lint (host e wasm)
cargo clippy -p atrium-ui --all-targets --locked -- -D warnings
cargo clippy -p atrium-ui --target wasm32-unknown-unknown --locked -- -D warnings

# Formatação
cargo fmt --all -- --check

# Checagem wasm32 (host + alvo; --locked usa o Cargo.lock versionado)
cargo check -p atrium-ui --target wasm32-unknown-unknown --locked
```

### Build WASM

Via Trunk (preferido):

```sh
cargo install trunk
cd crates/atrium-ui
trunk build --release        # gera dist/
trunk serve                  # desenvolvimento
```

Valide o HTML gerado pelo Trunk sob a CSP de referência (`script-src 'self'`): se a versão do Trunk emitir auto-init inline, use `data-no-auto-init` com loader externo ou hash/nonce na CSP (o caminho alternativo abaixo já gera loader externo).

Ou via script com `wasm-bindgen-cli` (sem Node):

```sh
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd crates/atrium-ui
./build-wasm.sh              # confere versão do CLI contra Cargo.lock; cargo build wasm32; wasm-bindgen --target web; loader externo bootstrap.js; copia index/styles/assets
```

O `build-wasm.sh` usa `bootstrap.js` externo (`import init from "./atrium_ui.js"; init();`) referenciado por `<script type="module" src="./bootstrap.js"></script>` — sem script inline e sem `\n` literal — e falha com instruções claras se `trunk`/`wasm-bindgen` não existirem ou se a versão do CLI divergir do `Cargo.lock`. O script também copia `assets/favicon.ico` para a raiz de `dist/` (e o Trunk faz o mesmo via `copy-file`), e o `index.html` declara `assets/favicon.svg`/`assets/favicon.ico`, eliminando o 404 de `/favicon.ico` no console. Os estilos inline dos símbolos SVG (acento `--atrium-icon-accent`) dependem de `style-src 'self' 'unsafe-inline'`, como na CSP do servidor; o container do sprite usa classe CSS.

## Testes

- `src/*.rs` trazem testes unitários de modelos, estado, API (DTOs, estados legados, setup em duas etapas, `bootstrapToken`, `skipMfa`, QR seguro, auth, cofre, redação de segredos) e renderização (desafio, expiração, recoveryCodes uma vez, pré-visualização demo).
- `tests/basic_scope.rs` cobre as 8 telas, navegação, filtros, privacidade/segredo (inclusive busca de Processos por nome mascarado), leitura x tratamento, cálculo válido/inválido/overflow, 401/403/409/5xx, `storeStatus`/`stateStatus` (fixtures `READY`, `NEW_INSTALL` com `storeIntegrity=ok` como sucesso sem `role="alert"`, `NEW_INSTALL` degradado, `RECOVERY_REQUIRED`/`RECOVERY`/`FUTURE_SCHEMA_ERROR` como erro), sondagem da API e integridade de `index.html`/`assets/icons.svg`/favicons/licenças/build script (sprite completo, um `h1` por tela, sem script inline, `.table-link` ≥ 44px no mobile, bootstrap externo sem `\n` literal, favicon.ico emitido no dist).
- `tests/real_ui.rs` cobre o estado real rico (todas as coleções, segredo mascarado, particular autorizada), as 10 telas em tema claro/escuro, sessão/CSRF sem vazamento, gate administrativo do cofre, 404 do cofre, falhas 401/403/404/409/429 duráveis com fallback identificado, instalação nova vazia e os marcadores de CSS/sprite.
- `tests/wave3b_polish.rs` cobre preservação das 10 variantes de `Screen`, remoção de `"secretary"` de `ADMIN_ASSIGNABLE_ROLES`, aceite de convite (validação estrita, erros contextuais `401`/`409`/`404`/`501`/`429`, redação `Debug`), busca global (7 tipos + entidades de `SearchResult`, `results`, `404`/`501`, anti-stale, XSS), fila de coleta (`CollectorJob` incluindo `failed_permanent`), comunicações (`CommunicationRecord`), documentos (`UploadDocumentRequest` 5 MiB, limpeza explícita, preservação em falha de `DELETE`, redação `Debug`) e workspaces (`WorkspaceRecord` `displayName`/`isDefault`).
- `tests/account_calc.rs`, `tests/qr_ux_polish.rs`, `tests/wave5_memorial_qr_audit.rs` e `tests/ui_beta_parity.rs` cobrem conta, cálculos, leitura de QR, memorial, auditoria, links diretos e os componentes visuais.
- `tests/diretrizes.rs` protege as regras permanentes de texto e hierarquia da interface.
- `tests/ui_alternativa_beta.rs` protege o modo Beta opt-in: default desligado, mesma estrutura/textos das telas, odômetro, atalho de busca, parâmetros `?ui=beta`/`?ui=padrao`, link direto com `ui`, alvo real do BusyButton, CSS escopado sem gradiente/roxo/caixa alta e `prefers-reduced-motion`.
- O DOM real não é testado pelo `cargo test`. Ele é coberto por `scripts/run-e2e-browser.sh`, que controla o Chromium contra o `atrium-server` real, sem respostas simuladas. Veja [`docs/TESTING.md`](../../docs/TESTING.md).

## Licenças e proveniência

- Fontes locais sob SIL Open Font License 1.1: textos integrais em `assets/fonts/OFL-Inter.txt` (Copyright 2020 The Inter Project Authors) e `assets/fonts/OFL-PlayfairDisplay.txt` (Copyright 2017 The Playfair Display Project Authors, com Reserved Font Name "Playfair Display").
- `NOTICE.md` registra as atribuições das fontes e a proveniência do sprite (`Atrium-Senda/assets/icons/atrium-ui-icons.svg` + `atrium-icon-emblem` próprio).
- O crate segue a licença do repositório: FSL-1.1 — ATRIUM Senda Edition, no arquivo `LICENSE` da raiz.

## Lacunas conhecidas

- A criação e a situação de tarefas e o tratamento de publicações são gravados por `POST /api/state`. Não há rotas próprias para cada operação.
- A redefinição de senha depende de um transporte de e-mail que o servidor ainda não oferece.
- As sessões usam o workspace `ws-default`; a interface mostra os workspaces, mas não alterna entre eles.
- O teste em navegador ainda não roda no GitHub Actions.
