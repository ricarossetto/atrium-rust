# Arquitetura

Este documento descreve as camadas do ATRIUM Senda em Rust, os contratos entre elas e as regras que nenhuma mudança pode quebrar. Ele corresponde à versão `0.1.0-beta.6`.

O projeto é uma reescrita do [Atrium-Senda](https://github.com/ricarossetto/Atrium-Senda) original e mantém o formato de dados dele (schema 12).

## Visão geral

```text
┌───────────────────┐      ┌───────────────────┐
│ atrium-ui (WASM)  │      │  desktop (Tauri)  │
└─────────┬─────────┘      └─────────┬─────────┘
          │ HTTP em 127.0.0.1        │ inicia e supervisiona
          ▼                          ▼
┌──────────────────────────────────────────────┐      ┌──────────────┐
│                atrium-server                 │◀─────│  atrium-cli  │
└──┬────────┬─────────┬─────────┬─────────┬────┘      └──────────────┘
   ▼        ▼         ▼         ▼         ▼
storage  security  calculos  judicial  installer
   │        │                             │
   ├───────▶│                             └─▶ releases assinadas (HTTPS)
   ▼
  core
```

- `atrium-core` não acessa rede, disco nem relógio.
- `atrium-security` recebe o horário de quem chama e não conhece HTTP nem as regras de negócio.
- `atrium-storage` usa `core` e `security` para gravar e recuperar dados.
- `atrium-calculos` e `atrium-judicial` não dependem um do outro.
- `atrium-server` liga as partes. `atrium-cli` reutiliza o servidor e o armazenamento, sem repetir regra.
- `atrium-installer` serve ao executável de instalação, ao servidor e à linha de comando.
- `atrium-qa` testa todos por suas APIs públicas e não faz parte do produto.

## Pacotes

### `atrium-core`

- Estado schema 12: validação, sanitização e entidades (processos, publicações, tarefas, contatos, agenda, financeiro, cálculos e fontes).
- `record_rules.rs`: esquema estrito para finanças e leads, com adequação de registros antigos.
- Numeração CNJ, privacidade, deduplicação, recorrência, calendário e busca.
- `projection/`: decide o que cada usuário lê e o que pode gravar.

### `atrium-security`

- AES-256-GCM, envelopes versionados, revisão opaca e comparação em tempo constante.
- Senhas com scrypt (N=32768, r=8, p=1), sessões, CSRF, TOTP com bloqueio de reuso e códigos de recuperação.
- Papéis, convites, limite de tentativas e confirmação de identidade (*step-up*) por escopo e de uso único.
- Dispositivos confiáveis: validade de 30 dias, até 5 por conta e 500 no total.
- Leitura de `otpauth://` e `otpauth-migration://` com limites de tamanho.
- Trava que impede duas instâncias no mesmo diretório de dados.

A API está em [`crates/atrium-security/docs/API.md`](crates/atrium-security/docs/API.md).

### `atrium-storage`

- Gravação atômica (arquivo temporário, `fsync`, `rename`), permissões `0700`/`0600` em Unix e recusa de links simbólicos.
- Revisão otimista: uma gravação baseada em versão antiga recebe conflito em vez de sobrescrever.
- Backups `.atrium-backup` autenticados e cópia de segurança antes de restaurar.
- Migrações do schema 1 ao 12. Um estado ilegível vai para quarentena sem apagar o original.
- Registro de workspaces, fila de coletas, comunicações e documentos, todos cifrados.

A API está em [`crates/atrium-storage/docs/API.md`](crates/atrium-storage/docs/API.md).

### `atrium-calculos`

- Cálculos cíveis, financeiros, trabalhistas e previdenciários com aritmética decimal exata.
- Importação de CNIS em XLSX, PDF com texto, CSV e texto.
- LC 142 conferida com 34 cenários sintéticos de referência.
- Memorial em JSON e HTML com escape, CSP sem scripts e limites de tamanho.
- **Fator previdenciário:** usa alíquota de 0,31 para homens e 0,26 para mulheres, sem acrescentar cinco anos ao tempo da mulher. É uma diferença deliberada em relação ao Senda original.

### `atrium-judicial`

- Clientes somente leitura para DJEN, DataJud, eproc, PJe e Domicílio Judicial Eletrônico. Operações que alteram estado são recusadas antes do envio.
- HTTPS com `rustls`, lista de hosts permitidos e validação de cada redirecionamento.
- Certificado A1 (PKCS#12, DER e BER) decodificado em Rust puro, com limites de memória, profundidade e custo.
- Cliente para componente local restrito a `127.0.0.1` e `[::1]`.

### `atrium-server`

API HTTP em `axum`/`tokio`. Os grupos de rotas são:

| Grupo | Rotas |
|---|---|
| Saúde e versão | `/api/health`, `/api/version`, `/api/system/api-metadata` |
| Conta e sessão | `/api/auth/*`: cadastro inicial, login, duas etapas, confirmação de identidade, senha e convites |
| Dispositivos confiáveis | `GET /api/auth/trusted-devices`, `DELETE /api/auth/trusted-devices/{id}`, `POST /api/auth/trusted-devices/revoke-all` |
| Administração | `/api/admin/*`: usuários, papéis, convites e titularidade |
| Estado | `GET` e `POST /api/state` |
| Operação | `/api/system/backups*`, `/api/system/updates*`, `/api/workspaces` |
| Conteúdo | `/api/search`, `/api/communications`, `/api/documents*` |
| Cálculos | `/api/calculations/{cnis/import,run,memorial}` |
| Judicial | `/api/judicial/{credentials,collectors,jobs}*` |

### `atrium-cli`

O comando `atrium` reúne `version`, `doctor`, `serve`, `state`, `backup`, `key`, `user`, `judicial` e `update`. Segredos nunca são passados como argumento; vêm de arquivo, variável de ambiente ou entrada padrão.

### `atrium-ui`

A interface é uma função pura do estado para HTML, testada sem navegador. O código que toca o DOM e a rede fica isolado em `src/wasm.rs`. Não há JavaScript próprio além do carregador do módulo. Detalhes em [`crates/atrium-ui/README.md`](crates/atrium-ui/README.md).

### `atrium-installer`

Instala, atualiza, reverte e remove o aplicativo nos seis alvos. Também empacota e assina releases. Veja [Instalação e atualização](#instalação-e-atualização).

### `desktop`

Aplicativo Tauri 2 que cria as chaves locais, inicia o servidor e abre a janela. Fica fora do workspace Cargo e usa um diretório de dados próprio (`atrium-rust`). O release gera instalador NSIS one-click para Windows x64 com `atrium-server` e UI WASM embutidos; macOS, Linux e Windows ARM64 ainda não têm instalador de janela. Detalhes em [`desktop/README.md`](desktop/README.md).

## Fluxos principais

### Leitura e gravação do estado

1. A sessão identifica o usuário, o papel e o workspace.
2. `GET /api/state` projeta o estado: remove registros particulares de outras pessoas, dados financeiros sem permissão, segredos e itens fora do escopo da equipe. Nomes em segredo de justiça são mascarados.
3. O `ETag` depende da revisão e do usuário.
4. `POST /api/state` exige CSRF e a revisão atual. O servidor confere sessão, CSRF e papel depois de ler o corpo e de novo imediatamente antes de gravar.
5. A gravação é mesclada ao estado completo. Registros que o usuário não vê são preservados; tentar alterá-los, removê-los ou colidir com eles é recusado.

A busca, as comunicações e os documentos aplicam as mesmas regras.

### Limites HTTP

| Limite | Valor |
|---|---|
| Conexões simultâneas | 256 |
| Receber todos os cabeçalhos | 15 s |
| Receber todo o corpo | 30 s (`408` ao vencer) |
| Conexão ociosa | 60 s |
| Estado | 10 MiB por padrão |
| Documento | 5 MiB |
| Importação de CNIS | 10 MiB |

Toda resposta leva CSP restritiva, `X-Content-Type-Options`, `X-Frame-Options` e `Referrer-Policy`. Respostas da API não são armazenadas em cache.

### Dispositivos confiáveis

Depois de validar as duas etapas, a pessoa pode marcar o navegador como confiável. O servidor grava o registro no arquivo cifrado de sessões e o navegador recebe um cookie `HttpOnly`. Cada conta lista e revoga apenas os próprios dispositivos. Trocar a senha ou desativar as duas etapas revoga a confiança.

### Instalação e atualização

```text
<instalação>/
├── install-state.json      versão ativa, anterior, canal e preferências
├── current-version.txt     ponteiro lido pelo comando atrium
├── releases/<versão>/      bin/ e ui-dist/
└── updates/                área temporária
<dados>/                    cofre e atrium.env; o atualizador não altera
```

O atualizador segue esta ordem e para no primeiro erro:

1. baixa o manifesto por HTTPS, com hosts permitidos e bloqueio de endereços privados;
2. confere a assinatura Ed25519 com a chave embutida ou configurada;
3. confere canal e versão; recusa versão igual ou anterior;
4. baixa o pacote e confere tamanho e SHA-256 antes de extrair;
5. extrai com proteção contra caminhos maliciosos, links simbólicos e bombas de descompressão;
6. executa a versão nova com `--version` em ambiente limpo, com prazo de 10 s;
7. troca a versão ativa. A anterior é mantida para rollback.

O servidor repete esse processo em segundo plano quando `ATRIUM_INSTALL_DIR` está definido e há um endereço de manifesto. A versão nova só entra em uso depois de reiniciar.

O aplicativo desktop Windows x64 reutiliza o mesmo `manifest.signed.json`, a mesma chave Ed25519 embutida e o mesmo fluxo de release do CLI. Quando o job `desktop-windows-x64` conclui, o manifesto recebe o campo aditivo opcional `desktop_windows_x64` (URL HTTPS, tamanho e SHA-256 do `atrium-desktop-windows-x64-setup.exe`), coberto pela assinatura; clientes CLI antigos ignoram o campo. O feed é móvel: estável em `releases/latest/download/manifest.signed.json`; beta resolve, em páginas pequenas e limitadas da API pública de releases do GitHub, a release publicada de maior SemVer elegível (não necessariamente a mais recente por data) e depois exige o manifesto Ed25519 oficial (a API serve só para descoberta; override HTTPS opcional por `ATRIUM_DESKTOP_UPDATE_FEED_URL` ou `--feed-url`/`ATRIUM_UPDATE_FEED_URL` no CLI). O shell (`desktop/src-tauri/src/desktop_updater.rs`) verifica no início (configurável) e pelo menu da bandeja, avisa/atualiza o menu sem instalar sozinho, e só após o aceite baixa com timeout para `%APPDATA%\atrium-rust\updates\`, confere tamanho/SHA-256, serializa a instalação com o boot (cancela a geração de abertura e aguarda o worker), encerra o `atrium-server`, executa o NSIS em modo silencioso (`/S /UPDATE /R /ARGS`) e sai para o instalador reiniciar o app. URLs em erros/logs não expõem query/fragmento/userinfo. O cofre em `%APPDATA%\atrium-rust\data` e as preferências são preservados. Falhas antes do spawn do instalador (ou ao encerrar servidor/boot) mantêm o app/servidor na versão atual; se o NSIS já iniciou e falhar, ele extrai primeiro para staging no mesmo volume e só promove destinos por `Rename` verificado. Falha antes da promoção limpa temporários/backup e reabre a versão anterior sem escrever nos ativos; o rollback é armado imediatamente antes do primeiro `Delete` da promoção; o backup registra presença (`P|hash SHA-256`) ou ausência (`A`) verificada de cada destino e conserva a presença original em memória; o rollback só apaga ativo quando a ausência original foi comprovada e rejeita marcador trocado, cópia truncada/hash divergente ou marcador/cópia/diretório de backup ausente/inconsistente antes de alterar o destino, sem aplicar a cópia rejeitada, mantendo o que restou do backup, retornando 3 e sem relançar (a pasta pode conter versões misturadas); falha de promoção tenta restaurar o backup e só relança o app anterior se confirmado — `.onInstFailed` cobre aborto nativo; se restaurar falhar, preserva o que restou do backup em `%TEMP%` e registra `rollback_reason`/`rollback_file`, distinguindo diretório ausente, conteúdo não confiável e falha de cópia com fonte validada (diagnóstico tem escrita conferida; só orienta restauração de cópia conferida) sem relançar; falha na preparação do backup reabre a instalação anterior; falha ao remover staging após a promoção (antes do commit) aciona o mesmo rollback e preserva o caminho no log. A posse da parada do servidor é exclusiva (`stop_flow.rs`): quem retira o `Child` mantém a posse até confirmar término ou publicar pendência, inclusive durante `taskkill`/espera fora do mutex; saída concorrente à parada do atualizador aguarda ou é vetada sem remover `server.pid`, e o updater só decide prosseguir para o spawn do setup sob o mesmo lock; falha ao associar o servidor ao Job Object encerra o filho em vez de tolerar processo sem a garantia. Registros pendentes em `server.pid` (identidade/término não confirmado, leitura/formação inválida) são preservados e bloqueiam nova abertura/atualização até reconfirmação real, inclusive após sair/reabrir e quando o boot falha antes de examinar o registro; falha ao gravar o `server.pid` de um novo filho encerra o processo pelo handle, mantém PID/token pendentes e, na saída, tenta encerrar/aguardar o worker e persiste PID/token em `server.pid` se não confirmar (bloqueando a saída se nem isso for possível); a remoção do registro só ocorre se ele ainda corresponder ao filho encerrado. Em modo silencioso o instalador tenta registrar o motivo em `%TEMP%\atrium-rust-install-failure.log` (truncado a cada falha, com `modification` capturado antes do rollback) e códigos 2/3/4; staging, runtime tmp e backup têm remoção conferida nas três rotas, e sucesso com sobras registra `%TEMP%\atrium-rust-commit-leftover.log` e código 4 no processo (só logs; sem janela nem consumo pelo updater já encerrado) sem rollback da instalação confirmada. Atalhos só são criados/migrados/atualizados quando o alvo é o próprio exe (ou `ATRIUM Rust.exe` legado reconhecido, com `MainBinaryName` sanitizado) e `/UPDATE`/`/NS` não os alteram; o ícone é definido via IShellLink preservando argumentos (Load/SetIconLocation/Save conferidos). O relançamento valida o token de elevação antes do plugin, usa RunAsUser e cai para Exec direto apenas após consulta completa com processo não elevado, registrando a falha em `%TEMP%\atrium-rust-launch-failure.log`; consulta inconclusiva, setup elevado ou shell indisponível não usam fallback elevado. O cenário real de disco cheio no Windows ainda precisa ser ensaiado; uma interrupção abrupta do instalador não é transacional. Nenhuma chave ou servidor novo é usado.

## Dados em disco

| Arquivo | Conteúdo |
|---|---|
| `atrium.env` | Chave do cofre e segredo de sessão, criados pelo instalador (`0600`) |
| `app-state.json` | Estado cifrado |
| `security.json` | Contas, com hashes de senha, e controle de tentativas |
| `sessions.enc.json` | Sessões e dispositivos confiáveis, cifrados |
| `backups/`, `recovery/` | Backups cifrados e arquivos em quarentena |
| `workspaces/<id>/` | Fila, comunicações, documentos e credenciais judiciais |

## Regras invariáveis

1. **Nenhum dado real ou segredo no repositório.** Use somente dados sintéticos.
2. **Publicação não é ciência.** Tratar uma publicação no ATRIUM não registra ciência nem pratica ato judicial.
3. **Nenhum prazo é deduzido de texto.** Vale a data declarada pela fonte ou confirmada por uma pessoa.
4. **O servidor é a autoridade** sobre sessão, permissão, privacidade, revisão e prazo.
5. **Registro particular é visível só para o dono** e não gera pendência para outras pessoas.
6. **Falha de verificação recusa a operação.** Não há modo permissivo silencioso.
7. **Compatibilidade de dados:** migrações e backups do schema 12 têm testes com fixtures sintéticas.
8. **Sem `unsafe` no workspace** e sem `.unwrap()` ou `.expect()` injustificado em produção. A exceção é `desktop/src-tauri/src/process_guard.rs`, que chama APIs do sistema.
9. **Rust puro** na árvore de dependências usada em Linux, sem compilador C.
10. **Sem Node.js no produto.** Ele é usado apenas no teste em navegador.

## Limites atuais

- As sessões usam o workspace `ws-default`.
- A redefinição de senha não envia e-mail.
- A lista completa do que falta portar está em [`docs/PARITY.md`](docs/PARITY.md).
