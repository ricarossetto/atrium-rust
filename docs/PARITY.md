# Paridade com o Senda original

Esta matriz compara o ATRIUM Senda em Rust (`0.1.0-beta.5`) com o [Atrium-Senda](https://github.com/ricarossetto/Atrium-Senda) original, v3.5.1, schema de estado 12. O que não aparece como portado não deve ser considerado disponível.

## Resumo

| Área | Situação | O que falta ou difere |
|---|---|---|
| Domínio e estado (schema 12) | Portado | Rotas próprias para consolidar tarefas e publicações |
| Projeção por usuário e privacidade | Portado | — |
| Segurança, contas e duas etapas | Portado | Envio de e-mail para redefinir senha |
| Armazenamento, migrações e backup | Portado | Sessões em mais de um workspace |
| Cálculos | Portado com limites | OCR e parte das integrações com a Fábrica de Cálculos |
| Consultas judiciais | Portado com limites | PJe e Domicílio dependem de sessão ou componente local |
| Servidor HTTP | Portado com limites | Rotas de IA, e-mail, Google e INPI |
| Interface | Portado (escopo básico) | Telas dos recursos ainda não portados |
| Linha de comando | Portado e ampliado | — |
| Instalador e atualizador | Novo, em Rust | Assinatura do sistema operacional |
| Aplicativo desktop | Código pronto; instalador Windows x64 e updater Ed25519 no release | Instaladores e updater para macOS, Linux e Windows ARM64; assinatura Authenticode |

## Detalhes

| Recurso do Senda | Onde está | Situação |
|---|---|---|
| Validação, sanitização e entidades | `atrium-core`: `state.rs`, `entities.rs`, `record_rules.rs` | Portado, com esquema estrito para finanças e leads |
| Tarefas, contatos e recorrência | `atrium-core`: `tasks.rs`, `contacts.rs`, `recurrence.rs`, `task_*.rs` | Portado; a interface cria e edita tarefas, contatos e processos |
| Financeiro do escritório | `atrium-core`: `record_rules.rs`; projeção `finance.read`/`finance.write` | Portado; a interface lista, cria, edita e exclui despesas, parcelas e recebimentos. `financialEntries` é guardado e protegido, sem tela |
| Publicações: leitura, tratamento e deduplicação | `atrium-core`: `merge.rs`, `publication_*.rs`, `duplicate_review.rs` | Portado |
| Prazos e calendário | `atrium-core`: `deadline.rs`, `calendar.rs` | Portado, sem dedução por texto |
| Busca | `atrium-core`: `search.rs`; `GET /api/search` | Portado, com projeção e máscara |
| Equipes, papéis e escopo particular | `atrium-core`: `projection/`; `atrium-security`: `rbac.rs` | Portado e aplicado no servidor |
| Login, duas etapas, convites e titularidade | `atrium-security`; `/api/auth/*`, `/api/admin/*` | Portado |
| Dispositivos confiáveis | `atrium-security`: `session.rs`; `/api/auth/trusted-devices*` | Portado, com lista, revogação e cota por conta |
| Estado cifrado, migrações e quarentena | `atrium-storage`: `store.rs`, `migrations.rs`, `backup.rs` | Portado |
| Documentos, comunicações e fila de coletas | `atrium-storage`; `/api/documents`, `/api/communications`, `/api/judicial/jobs` | Portado |
| Cálculo cível, financeiro e trabalhista | `atrium-calculos`: `civel*.rs`, `trabalhista.rs` | Portado, com tabelas embutidas |
| Previdenciário e CNIS | `atrium-calculos`: `previdenciario.rs`, `cnis*.rs`, `retorno.rs` | Portado; veja a diferença abaixo |
| LC 142 | `atrium-calculos`: `lc142*.rs` | Portado, 34 de 34 cenários de referência |
| Memorial de cálculo | `atrium-calculos`: `memorial.rs` | Portado, em JSON e HTML |
| Cofre de credenciais e QR do autenticador | `atrium-security`: `judicial_credentials.rs`, `otpauth_migration.rs` | Portado |
| DJEN e DataJud | `atrium-judicial`: `djen.rs`, `datajud.rs` | Portado; o DJEN exige acesso do Brasil |
| eproc | `atrium-judicial`: `eproc.rs` | 21 portais cadastrados; acesso autenticado implementado para o TJRS |
| PJe e Domicílio | `atrium-judicial`: `pje.rs`, `domicilio.rs`, `sidecar.rs` | Leitores e proteções portados; acesso real parcial |
| Atualização do aplicativo | `atrium-installer`; `/api/system/updates*`; `atrium update`; updater do desktop Windows x64 (`desktop_windows_x64` no manifesto Ed25519) | Novo |

## Diferença deliberada

**Fator previdenciário.** Esta versão usa alíquota de 0,31 para homens e 0,26 para mulheres, sem acrescentar cinco anos ao tempo da mulher. O Senda original usava 0,31 com 60 meses adicionais. Os resultados podem divergir; confira o critério aplicável ao caso.

## Limites conhecidos dos cálculos

- PDF precisa ter camada de texto. Imagens e alguns filtros de compressão não são lidos.
- PDFs com mais de 200 mil elementos de conteúdo ou 16 mil objetos são recusados.
- Os índices embutidos não são atualizados pela internet.

## Fora do escopo

- Peticionar, protocolar ou registrar ciência em portal judicial.
- Deduzir prazo do texto de uma publicação.
- Contornar CAPTCHA.
- Usar a interface como autoridade de permissão, prazo ou revisão.
