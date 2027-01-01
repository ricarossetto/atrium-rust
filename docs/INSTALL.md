# Instalação e atualização

Este guia cobre a instalação do ATRIUM Senda `0.1.0-beta.5` em Windows, macOS e Linux. A instalação é feita na sua conta de usuário e não exige administrador.

- [Aplicativo de janela (Windows x64)](#aplicativo-de-janela-windows-x64)
- [1. Baixar](#1-baixar)
- [2. Verificar os arquivos](#2-verificar-os-arquivos)
- [3. Instalar](#3-instalar)
- [4. Primeiro acesso](#4-primeiro-acesso)
- [5. Backup](#5-backup)
- [6. Atualizar](#6-atualizar)
- [7. Rollback](#7-rollback)
- [8. Desinstalar](#8-desinstalar)
- [9. Problemas comuns](#9-problemas-comuns)

## Aplicativo de janela (Windows x64)

No Windows 64 bits (Intel/AMD), o job `desktop-windows-x64` gera o instalador
de janela `atrium-desktop-windows-x64-setup.exe` a partir da casca Tauri 2; ele
acompanha a release a partir da `0.1.0-beta.5` (a `0.1.0-beta.4` não o tem). O
setup instala por duplo clique, sem PowerShell, sem flags e sem terminal:

1. Baixe o `atrium-desktop-windows-x64-setup.exe` na
   [página da `0.1.0-beta.5`](https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.5).
   O instalador ainda não tem certificado de assinatura (Authenticode), por
   isso o SmartScreen deve avisar que o aplicativo não é reconhecido. Antes de
   prosseguir, baixe também o `SHA256SUMS.txt` e confira o SHA-256:

   ```powershell
   (Get-FileHash .\atrium-desktop-windows-x64-setup.exe -Algorithm SHA256).Hash.ToLower()
   Select-String 'atrium-desktop-windows-x64-setup.exe' .\SHA256SUMS.txt
   ```

   Se os valores forem iguais, clique em **Mais informações** > **Executar
   assim mesmo**. Se forem diferentes, apague o arquivo e não o execute.

2. Dê duplo clique no instalador. Ele instala na sua conta
   (`%LOCALAPPDATA%\ATRIUM Rust`), sem pedir administrador, cria o atalho
   `ATRIUM Rust` no Menu Iniciar (a tela final oferece também o atalho na Área
   de Trabalho), o executável `atrium-rust-desktop.exe` e registra o
   desinstalador em **Aplicativos instalados** (não há atalho de desinstalador
   no Menu Iniciar). O ícone do ATRIUM (`icons/icon.ico`, tamanhos 16/24/32/48/
   64/256) é usado no `setup.exe`, no wizard (inclusive na página de opções
   **Opções do ATRIUM**), no desinstalador, no executável, nos atalhos, na
   janela/taskbar, na bandeja e no `DisplayIcon` de **Aplicativos instalados**.
   Os atalhos gravam `IconFile`/`IconIndex` explícitos apontando para
   `atrium-rust-desktop.exe` (índice `0`), inclusive quando criados na tela
   final; o instalador só cria/migra/atualiza `.lnk` cujo alvo seja o próprio
   executável (ou o nome legado reconhecido `ATRIUM Rust.exe` na mesma pasta,
   com `MainBinaryName` sanitizado antes dos helpers Tauri), preservando
   argumentos de atalhos próprios, e não altera atalhos em `/UPDATE` ou `/NS`.
   A identidade `ATRIUM Rust`/`br.adv.atrium.rust`
   é própria do desktop e não usa `%LOCALAPPDATA%\ATRIUM`, `Run\ATRIUM` nem
   `Software\ATRIUM\ATRIUM` do ATRIUM legado/ATRIUM Pro. No wizard, a página
   **Opções do ATRIUM** traz duas caixas marcadas por padrão:
   - **Iniciar com o Windows (abrir na bandeja ao entrar)** — grava o valor
     `ATRIUM Rust` em `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` com
     `"…\atrium-rust-desktop.exe" --autostart`;
   - **Manter na bandeja ao fechar a janela** — define o comportamento do
     botão fechar da janela.

   Desmarcar e concluir a instalação remove o autostart/ajusta o
   comportamento; as escolhas ficam em
   `HKCU\Software\br.adv.atrium.rust\Desktop` (`Autostart` e
   `MinimizeToTray`). Atualizações preservam/relêem essas escolhas, inclusive
   no fluxo interativo de desinstalar antes de instalar.
3. Abra o ATRIUM pelo atalho. A janela própria do Tauri sobe o servidor local
   `atrium-server` embutido (com as DLLs do VC++ também em `bin\`) e serve a
   UI WASM; não abre console nem navegador. Uma segunda abertura apenas foca a
   janela já aberta (instância única). Fechar a janela (X) apenas a esconde
   para a bandeja; o servidor continua ativo. O ícone da bandeja abre a janela
   com clique esquerdo/duplo clique e tem o menu **Abrir ATRIUM**,
   **Verificar atualizações** e **Sair de verdade** (o último encerra o
   servidor). Se a opção de bandeja for desmarcada, fechar a janela encerra o
   ATRIUM normalmente. No autostart (`--autostart`), o app inicia direto na
   bandeja, sem mostrar janela, com o servidor ativo; se a bandeja não puder
   ser criada, a janela aparece como fallback.
4. O cofre fica isolado em `%APPDATA%\atrium-rust` (`data\`, `runtime.env` e
   `logs\server.log`), separado do Atrium-Senda e da instalação CLI. O primeiro
   acesso é o mesmo da [seção 4](#4-primeiro-acesso).
5. Para desinstalar, use **Aplicativos instalados** (ou execute
   `uninstall.exe` da pasta de instalação; não há atalho de desinstalador no
   Menu Iniciar). A instalação ativa remove o aplicativo, atalhos, registro de
   desinstalação, o valor de autostart `ATRIUM Rust` (somente se for o comando
   próprio atual deste executável) e as preferências próprias em
   `HKCU\Software\br.adv.atrium.rust\Desktop`; comandos externos de outros
   programas no `Run` são preservados. Depois de migrar de A para B, executar
   o `uninstall.exe` antigo de A remove apenas os arquivos próprios de A, sem
   desregistrar B, alterar preferências/`Run`, associações ou apagar o cofre
   compartilhado — mesmo com `/DELETEAPPDATA` em A. Os dados em
   `%APPDATA%\atrium-rust` são preservados por padrão. A caixa **Remover dados
   do programa** da instalação ativa apaga também `%APPDATA%\atrium-rust`
   (cofre e chave, sem recuperação) e os dados do WebView2; não toca
   `%LOCALAPPDATA%\atrium-rust` do instalador CLI nem o registro/atalhos do
   ATRIUM legado/ATRIUM Pro. Para preservar o cofre, deixe essa caixa
   desmarcada.
6. A pasta de instalação pode ser personalizada (`/D=...` ou página de
   diretório). Arquivos de terceiros que não colidam com destinos do bundle
   (por exemplo, `sentinela.txt` na raiz, `bin\terceiro.dll`, ou
   `bin\.atrium-tmp*`) são preservados na instalação, reinstalação e
   desinstalação. A checagem de colisão considera **todos** os destinos
   renderizados do bundle (a lista de `ui-dist`, `bin`, executáveis, runtimes
   VC++ explícitos, recursos e binários — inclusive arquivos como
   `ui-dist\styles.css`, `ui-dist\bootstrap.js` e `bin\README.md`), além do
   marcador `.atrium-rust-install`. O marcador atual é
   `ATRIUM_RUST_INSTALL_V2|br.adv.atrium.rust|pasta` gravado/lido em UTF-16LE
   explícito (preserva caminhos Unicode; qualquer marcador V1 — texto exato ou
   conversão ANSI esperada do caminho — só é aceito com o registro
   `InstallLocation` apontando para a mesma pasta; o legado `ATRIUM Rust` só é
   aceito exatamente, sem segunda linha/conteúdo adicional e removendo apenas
   CR/LF finais, também com registro coincidente; vazio/adulterado é tratado
   como colisão). Sem marcador, um `InstallLocation` remanescente só é aceito
   como instalação ATRIUM com evidência dos arquivos próprios principais
   (`atrium-rust-desktop.exe`, `uninstall.exe`, `bin\atrium-server.exe`,
   `ui-dist\index.html`); senão as checagens de colisão completas rodam e
   recusam qualquer destino do bundle já existente. O instalador só copia para
   `bin\` e remove de lá a lista explícita dos 10 runtimes VC++ do bundle,
   usando diretório temporário exclusivo por execução (não `bin\.atrium-tmp`
   fixo), validando o conjunto obrigatório e comparando o conteúdo byte a byte
   antes e depois de promover. O instalador faz backup dos destinos existentes
   antes de alterar arquivos e extrai primeiro todos os `File` para uma área
   temporária exclusiva no mesmo volume (`.atrium-rust-stage-*`); só então
   promove cada destino por `Rename` verificado. Assim falha de abertura/escrita
   nativa durante a extração (ex.: disco cheio/truncamento) fica no staging e
   não trunca os arquivos ativos; `.onInstFailed` também aciona limpeza/aborto
   nativo. Até a primeira promoção (`AtriumModificationStarted=0`) nenhum
   arquivo ativo é reescrito: o fluxo sai do staging, remove apenas
   temporários/backup próprio e reabre a versão anterior reconhecida sem
   `CopyFiles` sobre os ativos; o rollback é armado imediatamente antes do
   primeiro `Delete` da promoção. A limpeza do staging muda para diretório
   seguro antes do `RMDir`, confere se a pasta sumiu e registra falha. Falha na
   preparação do backup não altera nada e reabre a instalação anterior
   reconhecida (inclusive em atualização silenciosa); em falha de promoção,
   validação ou marcador, restaura os arquivos anteriores (ou remove os novos
   em instalação nova) e relança o aplicativo anterior somente se a restauração
   for confirmada. Se a restauração falhar, o instalador preserva o que restou
   do backup em `%TEMP%\atrium-rust-backup-*`, indica o arquivo afetado
   (`rollback_file`) e o motivo (`rollback_reason`) no log de falha e não
   relança o aplicativo. Os casos são distinguidos: diretório de backup
   ausente (não há cópia conferida para restaurar; o rollback não repõe o
   destino e a pasta pode conter versões misturadas); conteúdo não confiável
   (marcador/cópia ausente, divergente ou truncado: a cópia rejeitada não é
   aplicada e não deve ser restaurada manualmente sem conferir marcador e
   hash); e falha de cópia/restauração com fonte validada
   (o backup conferido permanece e a orientação é refazer a cópia manualmente
   somente a partir dele, após fechar programas que usem o arquivo). A
   gravação de `rollback-failed.txt` é conferida (em diretório ausente ou disco
   cheio pode falhar e o erro fica só no log de falha, sem apagar o backup nem
   afirmar que ele está íntegro). Em modo
   silencioso (`/S`) o motivo/caminhos são registrados quando possível em
   `%TEMP%\atrium-rust-install-failure.log` (o arquivo é truncado a cada
   falha, mantendo só o último evento; `modification` é capturado antes do
   rollback); o código de saída diferencia falha comum (`2`), falha de
   restauração (`3`, preservando o que restou do backup quando existir) e sobra de limpeza
   (`4`, com prioridade para `3` quando a restauração falhou). Em modo
   interativo a janela de falha mostra só o resultado curto (rollback
   confirmado, risco de versões misturadas conforme o motivo ou falha antes de
   alterar ativos), eventual sobra e a indicação do log, sem concatenar
   caminhos; os caminhos completos ficam nos campos estruturados do log. A
   remoção de staging, runtime tmp e backup é conferida pela mesma rotina nas
   três rotas (falha na preparação do backup, `AtriumCommitInstall`/rollback e
   limpeza do runtime tmp); se a remoção falhar, o caminho permanece nos campos
   estruturados do log e o código é `4`. Se a instalação já foi confirmada mas sobrou algum
   temporário/backup, o instalador não faz rollback nem invalida os arquivos
   ativos: grava `%TEMP%\atrium-rust-commit-leftover.log` e o log de falha com
   `code=4`/`modification=1` e retorna código `4` no processo; não exibe
   janela/mensagem e o atualizador já saiu, então não consome esse código — a
   remoção manual da sobra depende de conferir esses logs. Falha ao remover o
   staging logo após a promoção, antes do commit, aciona a recuperação
   (rollback para a versão anterior pelo backup, relançamento só se confirmado
   e código `4`/`3`), preservando o caminho do staging no log. O backup registra
   presença (`P|hash-sha256-da-origem`) ou ausência (`A`) de cada destino de
   forma verificada e conserva a presença original em memória; marcador trocado
   (ex.: `P→A`), hash divergente/cópia truncada, marcador/cópia/diretório
   ausente ou inventário inconsistente são rejeitados antes de alterar o
   destino: o rollback não aplica a cópia rejeitada, mantém o que restou do
   backup, registra `rollback_reason` e `rollback_file`, sinaliza código `3` e
   não relança; a pasta pode conter versões misturadas.
   Restauração manual só é orientada quando há cópia validada por marcador e
   hash; diretório ausente ou conteúdo rejeitado não geram orientação para
   restaurar o backup. O relançamento valida o token de elevação antes do plugin: usa
   `RunAsUser` e, apenas após consulta completa com processo não elevado,
   tenta `Exec` direto como fallback se o plugin retornar falha; consulta
   inconclusiva (`unknown`), falha elevada ou setup elevado sem shell
   disponível não usam fallback elevado (o instalador não troca de identidade
   silenciosamente). A falha é registrada em
   `%TEMP%\atrium-rust-launch-failure.log`.
   A limpeza de `MainBinaryName` legado só ocorre na mesma pasta reconhecida da
   instalação anterior e para o nome próprio conhecido (`ATRIUM Rust.exe`). O cenário
   real de falta de espaço em disco no Windows ainda precisa ser ensaiado no
   Sandbox/Windows (até lá, a garantia cobre staging isolado, ausência de
   escrita nos ativos antes da promoção e promoção verificada; interrupção
   abrupta do processo instalador não é transacional). Ao trocar de pasta personalizada (A → B) com **Iniciar com o Windows**
   marcado, o instalador corrige o valor `Run\ATRIUM Rust` para a pasta B; se
   desmarcado, o instalador remove o comando próprio de A; comandos de outros
   programas não são tocados. O desinstalador apenas remove o comando próprio
   atual da instalação ativa.

### Atualização automática (Windows x64)

O aplicativo de janela confere atualizações no início (configurável) e pelo
item **Verificar atualizações** do menu da bandeja:

- No início, a checagem é ligada por padrão e roda em segundo plano. Se houver
  versão nova, o aplicativo apenas registra no `logs\server.log`, atualiza o
  tooltip e acrescenta ao menu da bandeja o item **Instalar atualização vX**;
  nada é instalado sem o seu aceite. Para desligar a checagem no início, crie
  `CheckUpdatesOnStartup` (REG_DWORD `0`) em
  `HKCU\Software\br.adv.atrium.rust\Desktop` ou defina
  `ATRIUM_DESKTOP_UPDATE_CHECK=0`. A variável de ambiente
  `ATRIUM_DESKTOP_UPDATE_FEED_URL` permite apontar outro endereço HTTPS de
  manifesto assinado (a chave Ed25519 embutida continua sendo exigida).
- **Verificar atualizações** pergunta/avisa em uma caixa nativa do Windows (sem
  abrir navegador nem terminal). Ao aceitar, o aplicativo baixa o instalador
  `atrium-desktop-windows-x64-setup.exe` por HTTPS, confere o tamanho e o
  SHA-256 contra o manifesto assinado Ed25519 (mesma chave pública e mesmo
  `manifest.signed.json` do instalador CLI; o campo aditivo opcional
  `desktop_windows_x64` é coberto pela assinatura), grava o arquivo verificado
  em `%APPDATA%\atrium-rust\updates\`, encerra o servidor local, executa o NSIS
  em modo silencioso (`/S /UPDATE /R /ARGS`) e sai; o instalador reinicia o
  ATRIUM na versão nova. O cofre em `%APPDATA%\atrium-rust\data` e as
  preferências `Autostart`/`MinimizeToTray` são preservados.
- O feed padrão é móvel: no canal estável,
  `releases/latest/download/manifest.signed.json`; na beta (versão
  pré-release), o aplicativo consulta a lista pública de releases do GitHub
  (`api.github.com/repos/ricarossetto/atrium-rust/releases`) em páginas
  pequenas com limites de tamanho/tempo e escolhe, entre as releases
  publicadas (não rascunho) retornadas, a de maior versão SemVer elegível
  `v<versão>` (não necessariamente a mais recente por data), baixando depois o
  `manifest.signed.json` oficial daquela tag. A resposta da
  API serve só para descoberta; a assinatura Ed25519 do manifesto, o canal, o
  anti-downgrade e o SHA-256 do instalador continuam obrigatórios. Se a API
  falhar/limitar ou não houver release válida, a verificação mostra erro e
  mantém a versão atual. `ATRIUM_DESKTOP_UPDATE_FEED_URL` continua como
  override HTTPS opcional (a mesma chave embutida é exigida).
- Qualquer falha antes de iniciar o instalador (feed inválido, assinatura
  Ed25519 inválida, ausência do campo `desktop_windows_x64`, SHA-256/tamanho
  divergente, download expirado, falha de spawn do NSIS ou falha ao encerrar o
  servidor/abertura) mantém o ATRIUM na versão atual e religa o servidor local;
  o motivo fica no `logs\server.log` (URLs são sanitizadas sem query/fragmento/
  userinfo). Se o NSIS já iniciou e falhar na extração antes da promoção, ele
  limpa staging/backup e reabre o app anterior sem reescrever os ativos; em
  falha de promoção/validação/marcador, tenta restaurar os destinos a partir do
  backup e só relança o aplicativo anterior se a restauração for confirmada. Se
  a restauração falhar, preserva o que restou do backup em
  `%TEMP%\atrium-rust-backup-*`, distingue diretório ausente, conteúdo não
  confiável e falha de cópia com fonte validada no log (`rollback_reason`) e na
  mensagem, indica o arquivo afetado e não relança o app; a escrita de
  `rollback-failed.txt` é conferida e pode faltar em disco cheio/diretório
  ausente (registrada no erro, sem apagar o backup), e só há orientação de
  restauração manual para cópia conferida por marcador/hash. A extração ocorre antes em `.atrium-rust-stage-*`
  (mesmo volume), então erro de escrita nativo não trunca os arquivos ativos;
  falha na preparação do backup antes de alterar arquivos reabre a instalação
  anterior reconhecida. O cofre em `%APPDATA%\atrium-rust` fica fora desse
  fluxo. Uma interrupção abrupta do processo do instalador (queda de
  energia/morte forçada) não é transacional; nesse caso reinstale o setup ou
  use o backup do cofre. Falta validar em Windows/Sandbox o cenário real de
  falta de espaço durante a extração e a restauração sob disco cheio. O
  instalador NSIS continua sem Authenticode; o SmartScreen pode avisar também
  na execução silenciosa do atualizador.

### Teste rápido no Windows (autostart, bandeja, atualização e desinstalação)

1. Instale aceitando as duas opções e confirme:
   `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v "ATRIUM Rust"`
   (deve mostrar `"…\atrium-rust-desktop.exe" --autostart`) e
   `reg query HKCU\Software\br.adv.atrium.rust\Desktop` (`Autostart` e
   `MinimizeToTray` = 1).
2. Abra pelo atalho, feche a janela pelo X e confira que o ícone permanece na
   bandeja e que o servidor continua respondendo em `logs\server.log`; use
   **Abrir ATRIUM** e depois **Sair de verdade** e confirme que o processo
   `atrium-server.exe` terminou, que `server.pid` foi removido e que o log
   registra `ATRIUM encerrado; servidor local finalizado.` (o mesmo vale ao
   fechar a janela com `MinimizeToTray=0`).
3. Saia, execute `"%LOCALAPPDATA%\ATRIUM Rust\atrium-rust-desktop.exe"
   --autostart` (ou reinicie o Windows) e confira que não aparece janela nem
   console, apenas o ícone da bandeja; abra pelo ícone.
4. Clique em **Verificar atualizações** no menu da bandeja. Sem versão nova,
   confirme o aviso de que já está atualizado e o registro
   `Atualização: já está atualizado` no `logs\server.log`. Com um manifesto
   assinado de versão mais nova (release publicada ou
   `ATRIUM_DESKTOP_UPDATE_FEED_URL`), aceite a instalação e confira que o
   instalador é baixado em `%APPDATA%\atrium-rust\updates\` com o SHA-256 do
   manifesto, o app reinicia na versão nova e o cofre/preferências continuam
   iguais. Um feed inválido ou assinatura adulterada deve mostrar erro e manter
   a versão atual.
5. Reinstale desmarcando **Iniciar com o Windows** e confirme que o valor
   `ATRIUM Rust` saiu do `Run`. Desinstale pelos **Aplicativos instalados**
   (sem marcar **Remover dados do programa**) e confirme que atalhos,
   executável, `Run` e as preferências próprias foram removidos, que
   `%APPDATA%\atrium-rust` permaneceu e que `%LOCALAPPDATA%\ATRIUM`/registro
   do ATRIUM legado/Pro não foram alterados.

Limitações desta versão do instalador de janela:

- Ainda não há assinatura Authenticode, então o Windows SmartScreen pode exibir
  um aviso na primeira execução. Confira o SHA-256 e escolha **Mais
  informações → Executar assim mesmo** somente se o hash conferir. O
  instalador baixado pelo atualizador também não tem Authenticode; a
  autenticidade vem da assinatura Ed25519 do manifesto e do SHA-256 conferido
  antes da execução.
- O atualizador do desktop cobre Windows x64 e depende do campo aditivo
  `desktop_windows_x64` no manifesto assinado (gerado quando o job
  `desktop-windows-x64` conclui). No canal beta, o feed padrão resolve, em
  páginas limitadas da API de releases do GitHub, a release publicada de maior
  SemVer elegível (não necessariamente a mais recente por data) e baixa o
  `manifest.signed.json` oficial daquela tag (como no CLI);
  `ATRIUM_DESKTOP_UPDATE_FEED_URL` continua como override HTTPS opcional.
  Não há atualização automática de janela para Windows ARM64, macOS ou Linux.
- A página de opções/autostart do instalador é específica do Windows x64. O
  shell Tauri já tem bandeja e "fechar para a bandeja" no código para
  macOS/Linux, mas esses alvos ainda não têm instalador de janela gerado.
- Por enquanto só há instalador de janela para Windows x64. Windows ARM64,
  macOS e Linux continuam usando o instalador CLI abaixo; o instalador CLI
  permanece disponível em todos os seis alvos como opção avançada/headless
  (servidor, linha de comando e atualização automática).

## 1. Baixar

Para o **instalador CLI** (opção avançada/headless), abra a
[página de Releases](https://github.com/ricarossetto/atrium-rust/releases) e
escolha o seu alvo:

| Computador | Alvo | Instalador |
|---|---|---|
| Windows 64 bits (Intel/AMD) | `windows-x64` | `atrium-installer-windows-x64.exe` |
| Windows ARM | `windows-arm64` | `atrium-installer-windows-arm64.exe` |
| Mac com Apple Silicon | `macos-arm64` | `atrium-installer-macos-arm64` |
| Mac com Intel | `macos-x64` | `atrium-installer-macos-x64` |
| Linux 64 bits (Intel/AMD) | `linux-x64` | `atrium-installer-linux-x64` |
| Linux ARM64 | `linux-arm64` | `atrium-installer-linux-arm64` |

Baixe para a mesma pasta:

- o instalador do seu alvo;
- `SHA256SUMS.txt`;
- `manifest.signed.json`;
- `atrium-<alvo>.zip`, apenas se for instalar sem internet.

## 2. Verificar os arquivos

### SHA-256

O resultado precisa ser igual à linha do arquivo em `SHA256SUMS.txt`.

**Linux**

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
```

**macOS** (troque o alvo se necessário)

```bash
shasum -a 256 atrium-installer-macos-arm64
grep 'atrium-installer-macos-arm64$' SHA256SUMS.txt
```

**Windows (PowerShell)**

```powershell
(Get-FileHash .\atrium-installer-windows-x64.exe -Algorithm SHA256).Hash.ToLower()
Select-String 'atrium-installer-windows-x64.exe' .\SHA256SUMS.txt
```

O SHA-256 detecta download corrompido. Ele não prova a autoria, porque o `SHA256SUMS.txt` vem do mesmo lugar que os arquivos. Para isso existe a assinatura.

### Assinatura Ed25519

O `manifest.signed.json` contém o SHA-256 dos seis pacotes `.zip` e, quando o
job `desktop-windows-x64` conclui, também o SHA-256 e o tamanho do instalador
desktop Windows x64 no campo aditivo opcional `desktop_windows_x64` (clientes
CLI antigos ignoram o campo e continuam aceitando o manifesto). O manifesto é
assinado pela chave oficial:

- `key_id`: `8db4df2b017c9837`
- chave pública: `Bi962fvdA5ZqQbsJhfT0EEIunBl2xQweK1kk95o8WUk=`

> Se a chave for trocada em uma nova cerimônia de assinatura, estes valores serão atualizados aqui e em [SECURITY.md](../SECURITY.md).

O instalador confere a assinatura sozinho ao instalar pela internet e ao atualizar. Para conferir antes, em Linux ou macOS (no Windows, use o `.exe` com os mesmos argumentos):

```bash
chmod +x atrium-installer-linux-x64
./atrium-installer-linux-x64 release-verify \
  --manifest manifest.signed.json --use-embedded-keys
```

Para uma conferência independente do instalador, use Python 3 e OpenSSL 3 na pasta dos downloads:

```bash
python3 - <<'PY'
import base64, json
s = json.load(open("manifest.signed.json"))
open("msg.bin", "wb").write(b"atrium-release-manifest-v1\n" + s["manifest_json"].encode())
open("sig.bin", "wb").write(base64.b64decode(s["signature_base64"]))
key = base64.b64decode("Bi962fvdA5ZqQbsJhfT0EEIunBl2xQweK1kk95o8WUk=")
open("pub.der", "wb").write(bytes.fromhex("302a300506032b6570032100") + key)
print("key_id:", s["key_id"])
manifest = json.loads(s["manifest_json"])
for name, item in manifest["artifacts"].items():
    print(item["sha256"], f"atrium-{name}.zip")
if "desktop_windows_x64" in manifest:
    print(manifest["desktop_windows_x64"]["sha256"], "atrium-desktop-windows-x64-setup.exe")
PY
openssl pkeyutl -verify -pubin -inkey pub.der -keyform DER -rawin -in msg.bin -sigfile sig.bin
```

O esperado é `Signature Verified Successfully`. Os hashes impressos são os dos pacotes `.zip` oficiais. O OpenSSL que acompanha o macOS pode não aceitar esses argumentos; nesse caso, instale o OpenSSL 3.

A assinatura cobre os pacotes `.zip` e, quando presente no manifesto, o instalador desktop Windows x64 (`desktop_windows_x64`); ela não cobre o executável do instalador CLI. Baixe-o sempre da página oficial.

## 3. Instalar

### Pela internet

O instalador baixa o manifesto, confere a assinatura, baixa o pacote do seu sistema e confere o SHA-256. Antes de gravar, mostra o plano e pede confirmação.

**Linux** (em ARM64, troque `x64` por `arm64`)

```bash
chmod +x atrium-installer-linux-x64
./atrium-installer-linux-x64 install --channel beta \
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.5/manifest.signed.json
```

**macOS** (em Intel, troque `arm64` por `x64`)

```bash
chmod +x atrium-installer-macos-arm64
xattr -d com.apple.quarantine atrium-installer-macos-arm64 2>/dev/null || true
./atrium-installer-macos-arm64 install --channel beta \
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.5/manifest.signed.json
```

O binário ainda não é notarizado pela Apple. O comando `xattr` retira o bloqueio do arquivo; execute-o somente depois da verificação do passo 2.

**Windows (PowerShell)** (em ARM, troque `x64` por `arm64`)

```powershell
.\atrium-installer-windows-x64.exe install --channel beta `
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.5/manifest.signed.json
```

O executável ainda não tem assinatura Authenticode, e o SmartScreen pode exibir um aviso. Prossiga somente se o SHA-256 conferir.

### Sem internet

Deixe o `.zip` e o `SHA256SUMS.txt` na mesma pasta. O instalador usa a lista para conferir o pacote e recusa a instalação se ela faltar.

```bash
./atrium-installer-linux-x64 install --bundle atrium-linux-x64.zip --channel beta
```

### Onde ficam os arquivos

| Sistema | Aplicativo | Dados e chave |
|---|---|---|
| Windows | `%LOCALAPPDATA%\atrium-rust\app` | `%LOCALAPPDATA%\atrium-rust\data` |
| macOS | `~/Library/Application Support/atrium-rust/app` | `~/Library/Application Support/atrium-rust/data` |
| Linux | `~/.local/share/atrium-rust/app` | `~/.local/share/atrium-rust/data` |

O instalador usa identidade própria (`ATRIUM Senda` / `br.adv.atrium.rust`). Cada atalho, script, serviço e registro que ele cria leva o identificador da instalação. Antes de sobrescrever ou apagar um desses itens, ele confere se o item é desta instalação; na dúvida, preserva e avisa. Uma instalação nova para, sem deixar pastas ou arquivos, se o lugar de um item que ela precisa gravar já estiver ocupado por algo que não é dela: um atalho, script ou serviço ou, na pasta do aplicativo, `current-version.txt`, `current` ou, em `releases`, uma pasta com número de versão que não seja do ATRIUM. Outros arquivos que já estejam na pasta do aplicativo ficam onde estão, sem aviso.

O instalador recusa a raiz do disco, a pasta de qualquer usuário do computador e as pastas acima dela, tanto para o aplicativo quanto para os dados. A pasta de dados também não pode conter a do aplicativo nem ficar dentro de `releases` ou `updates`.

A pasta de dados de uma instalação nova precisa não existir, estar vazia ou já ser um cofre do ATRIUM, reconhecido pelo `atrium.env` com a chave. Com qualquer outro conteúdo ela é recusada, sem que nada nela mude; escolha uma subpasta vazia. A pasta nova ou vazia fica restrita ao seu usuário (Linux e macOS). Em um cofre que já existia a permissão não é alterada; se outros usuários puderem ver a pasta, um aviso é mostrado. O instalador grava nela o arquivo `.atrium-dados`, com a lista das instalações que usam o cofre e a origem dele para cada uma. Não o apague nem edite.

Instalar sobre um cofre que já existe funciona, mas com aviso: sem prova de que ele é desta mesma instalação, o `--purge-data` dela não o apaga (passo 8). Isso vale para cofre de outra instalação, copiado de outro computador, restaurado de cópia ou deixado por uma instalação já removida, mesmo que você reinstale na mesma pasta. Atualizar ou reinstalar no lugar mantém a posse, inclusive a partir da beta.1 e da beta.2.

Se o `.atrium-dados` estiver ilegível, o instalador o preserva, avisa e não registra a instalação. O ATRIUM funciona normalmente. Para voltar a registrar, confira antes se nenhuma outra instalação usa esta pasta de dados. O arquivo é o que avisa o instalador sobre as outras: sem ele, o `--purge-data` de uma beta antiga pode apagar um cofre que outra instalação ainda usa. Só então apague o arquivo e reinstale o ATRIUM na mesma pasta. Se outra instalação usa a pasta, não apague o arquivo: tudo continua funcionando sem o registro. Depois de apagá-lo, o `--purge-data` continua recusado para toda instalação que este instalador já tenha feito ou atualizado.

**Quem já tem a beta.1 ou a beta.2:** nada muda de pasta. O instalador atualiza o aplicativo onde ele está, e o cofre nunca é movido.

- No caminho padrão antigo (`%LOCALAPPDATA%\ATRIUM\app`, por exemplo), a instalação é encontrada sozinha.
- Em pasta personalizada, o instalador não tem como descobri-la. Informe `--install-dir` com a pasta do aplicativo usada na primeira instalação; sem isso ele criaria uma instalação nova, com cofre vazio. O diretório de dados registrado é usado; se você informar `--data-dir`, precisa ser o mesmo.
- Se a primeira instalação usou caminhos relativos, eles são entendidos a partir da pasta onde a instalação foi encontrada. Se o cofre não puder ser localizado com certeza, o instalador para e pede o `--data-dir`, sem criar outro.
- Se a pasta de dados registrada não estiver no lugar, ou estiver sem o `atrium.env`, a reinstalação para em vez de criar um cofre vazio. Devolva a pasta ao lugar e tente de novo. Se você moveu o cofre, execute `uninstall` sem `--purge-data` e depois `install` com `--data-dir` e o caminho novo; o cofre volta a ser usado, mas o `--purge-data` não o apagará. Se quiser começar do zero, execute `uninstall` e instale de novo.
- Se só o cofre antigo existir, porque o aplicativo foi desinstalado, o instalador para e mostra o `--data-dir` a usar para continuar com ele.

As opções `--install-dir`, `--data-dir`, `--no-shortcuts` e `--no-service` mudam o padrão. Use `install --help` para ver todas.

### Iniciar

**Linux**

```bash
~/.local/share/atrium-rust/bin/atrium serve
```

O instalador cria um atalho no menu (`atrium-senda.desktop`) e um serviço de usuário (`atrium-senda.service`), mas não ativa o serviço. Para iniciar junto com a sessão:

```bash
systemctl --user daemon-reload
systemctl --user enable --now atrium-senda.service
```

**macOS**

Execute `~/Library/Application Support/atrium-rust/bin/atrium serve` ou abra `~/Applications/ATRIUM Senda.app`. O arquivo `~/Library/LaunchAgents/br.adv.atrium.rust.plist` inicia o servidor no próximo login. Use `--no-service` na instalação se não quiser isso.

**Windows (PowerShell)**

```powershell
& "$env:LOCALAPPDATA\atrium-rust\app\atrium-start.cmd" serve
```

O instalador grava dois scripts opcionais na pasta do aplicativo e não os executa:

```powershell
# Atalho no Menu Iniciar e registro em Aplicativos
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\atrium-rust\app\register-windows-integration.ps1"
# Início automático com o Windows
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\atrium-rust\app\register-windows-autostart.ps1"
```

## 4. Primeiro acesso

1. Com o servidor em execução, abra `http://127.0.0.1:4173`.
2. Cadastre a conta do responsável.
3. Ative a autenticação em duas etapas e guarde os códigos de recuperação.

**Guarde uma cópia do arquivo `atrium.env`**, que fica no diretório de dados e contém a chave do cofre. Use um gerenciador de senhas ou uma mídia guardada em local seguro, separada dos backups. Sem essa chave não há como abrir os dados.

## 5. Backup

Há dois níveis. Antes de atualizar, faça a cópia completa.

**Cópia completa.** Pare o servidor e copie todo o diretório de dados. Ela inclui estado, documentos, comunicações, credenciais e a chave, por isso guarde-a em disco cifrado.

```bash
# Linux, com o servidor parado
umask 077
tar -C ~/.local/share/atrium-rust -czf ~/atrium-dados-$(date +%F).tar.gz data
```

**Backup do estado.** Gera um arquivo cifrado `.atrium-backup` em `data/backups`. Contém processos, tarefas, publicações, agenda, contatos e os demais registros. **Não inclui** arquivos de documentos nem credenciais judiciais.

```bash
~/.local/share/atrium-rust/bin/atrium backup create
~/.local/share/atrium-rust/bin/atrium backup list
```

No Windows, troque `~/.local/share/atrium-rust/bin/atrium` por `& "$env:LOCALAPPDATA\atrium-rust\app\atrium-start.cmd"`. O backup do estado também pode ser criado e restaurado pela tela Acesso, na aba Backups.

Para restaurar um arquivo da pasta de backups, com o servidor parado:

```bash
~/.local/share/atrium-rust/bin/atrium backup restore --file <nome-do-arquivo>.atrium-backup
```

O ATRIUM grava uma cópia de segurança do estado atual antes de restaurar. O arquivo só abre com a mesma chave que o criou.

## 6. Atualizar

A atualização instala a versão nova ao lado da atual, executa um teste de inicialização e só então a ativa. O diretório de dados não é alterado pelo atualizador. Se a assinatura, o SHA-256 ou o teste falhar, a versão atual continua ativa. Se o computador desligar no meio, a versão registrada em `current-version.txt` é a que vale, e a próxima execução do instalador, do atualizador ou da versão nova termina o que faltou e limpa as sobras. Em `updates`, só saem as pastas com o nome exato que o próprio instalador gera e que tenham a marca `.atrium-instalador` ou estejam vazias. Sobras com conteúdo deixadas pela beta.1 ou pela beta.2 não têm a marca e ficam; com o ATRIUM fechado, você pode apagá-las.

Uma versão antiga pode ter sido instalada, ou guardar os dados, em uma pasta que hoje é recusada (passo 3), como a pasta do usuário. Ela continua abrindo, mas não é atualizada, revertida nem reconfigurada: o ATRIUM explica o motivo e não altera nada. Para voltar a atualizar:

1. Feche o ATRIUM.
2. Se os dados estiverem na pasta recusada, copie os arquivos do cofre, inclusive o `atrium.env`, para uma pasta própria e vazia: `app-state.json`, `security.json`, os demais arquivos `*.json` e `*.jsonl` do ATRIUM e as pastas `workspaces`, `documents`, `backups`, `migrations` e `recovery`, as que existirem. Não apague os originais antes de conferir a cópia.
3. Instale em outra pasta própria, com `--install-dir` e com `--data-dir` apontando para a pasta dos dados.

### Pela linha de comando

No canal beta, o fluxo padrão resolve, em páginas limitadas da API de releases do GitHub, a release publicada de maior SemVer elegível (não necessariamente a mais recente por data) e baixa o `manifest.signed.json` assinado daquela tag:

```bash
~/.local/share/atrium-rust/bin/atrium update check
~/.local/share/atrium-rust/bin/atrium update apply
```

**Quem está na `0.1.0-beta.4` ou anterior** precisa informar o endereço uma vez, com `--feed-url`, como abaixo: essas versões só consultam a própria tag e respondem que não há atualização. Depois de chegar à `0.1.0-beta.5`, a busca da próxima beta é automática.

Para fixar um manifesto específico (override explícito), use `--feed-url` com o endereço HTTPS do `manifest.signed.json` da versão desejada:

```bash
FEED=https://github.com/ricarossetto/atrium-rust/releases/download/v<VERSÃO>/manifest.signed.json
~/.local/share/atrium-rust/bin/atrium update check --feed-url "$FEED"
~/.local/share/atrium-rust/bin/atrium update apply --feed-url "$FEED"
```

Reinicie o servidor para usar a versão nova. O atualizador recusa versões iguais ou anteriores à instalada e, no canal estável, manifestos da beta.

O instalador faz o mesmo com `check-update` e `update` (e o mesmo override `--feed-url`/`ATRIUM_UPDATE_FEED_URL`). **Quem está na `0.1.0-beta.1` deve fazer backup e seguir este mesmo procedimento.**

No Windows, a atualização também renova o desinstalador e os scripts de registro. Se ela for feita pelo atualizador da beta.1 ou da beta.2, isso acontece no primeiro início da versão nova. Até lá, **não execute o `uninstall-atrium.cmd` antigo**: ele pode apagar atalhos e registro de outro ATRIUM. O `atrium-start.cmd` só é trocado quando se executa `install` de novo, porque pode estar em uso.

### Automática

O servidor pode verificar e aplicar atualizações em segundo plano, a cada seis horas por padrão. O instalador grava `ATRIUM_INSTALL_DIR` no `atrium.env` e nos lançadores/serviços do sistema, e uma instalação feita pelos comandos oficiais da release já fica com um manifesto assinado configurado, inclusive quando instalada com `--bundle` sem `--feed-url` (no canal estável, `releases/latest/download/manifest.signed.json`; na beta, o endereço de tag é mantido como referência, mas a verificação padrão resolve em páginas limitadas da API de releases do GitHub a release publicada de maior SemVer elegível, como no desktop; com a atualização automática desligada ou em aviso de preferência o loop não consulta a API). A tela **Integrações e fontes**, no cartão **Atualizações do aplicativo**, mostra a versão, o canal, a frequência e os botões de verificar, atualizar e reverter. Uma atualização aplicada só entra em uso depois de reiniciar. A assinatura Ed25519 do manifesto continua obrigatória.

**Beta e override de feed:** no fluxo padrão beta, a descoberta usa a API pública de releases do GitHub e depois baixa o `manifest.signed.json` oficial da tag escolhida, sempre conferindo Ed25519/anti-downgrade/limites; não é preciso fixar a tag manualmente. Falhas da API (rede/limite de requisições) viram erro de verificação sem trocar a versão. `--feed-url` na linha de comando e `ATRIUM_UPDATE_FEED_URL` no `atrium.env` continuam tendo precedência como override explícito (inclusive para um manifesto fixo).

Trocar o canal na tela ou com `install --channel` troca também o endereço oficial. Um endereço escolhido por você é mantido. `ATRIUM_UPDATE_FEED_URL`, quando definido, vale sempre, mesmo depois de trocar o canal: remova-o para voltar ao endereço oficial. O canal beta aceita ainda versões estáveis; o canal estável não aceita betas.

Para desativar, desmarque a opção na tela **Integrações e fontes** (cartão **Atualizações do aplicativo**) ou instale com `--auto-update off`.

## 7. Rollback

A versão anterior permanece instalada. Para voltar a ela:

```bash
~/.local/share/atrium-rust/bin/atrium update rollback --reason "motivo opcional"
```

Reinicie o servidor. O rollback troca o aplicativo, não os dados. Se a versão nova já tiver gravado dados que a anterior não reconhece, pare o servidor e restaure a cópia completa feita antes da atualização.

**Voltar para a beta.2.** Faça a [cópia completa](#5-backup) antes de atualizar. A beta.2 abre em modo de recuperação se, na versão nova, você:

- lançou uma despesa do escritório; ou
- gravou qualquer mudança em um cofre que tinha despesa com mais de duas casas decimais.

Nada se perde: instale de novo a versão nova e tudo abre. Para continuar na beta.2, pare o servidor e restaure a cópia feita antes de atualizar. O que foi lançado depois dela não aparece na beta.2.

## 8. Desinstalar

Pare o servidor e execute o instalador:

```bash
./atrium-installer-linux-x64 uninstall
```

Informe `--install-dir` se a instalação estiver em pasta personalizada. No Windows há um segundo caminho, com o mesmo resultado: **Aplicativos instalados**, se você registrou o ATRIUM, ou o `uninstall-atrium.cmd` na pasta do aplicativo.

Os dois removem o aplicativo, os atalhos, o início automático e o registro desta instalação. Arquivos desconhecidos na pasta e itens de outro ATRIUM ficam onde estão, com aviso. Se o ATRIUM estiver aberto no Windows, o instalador para e pede que ele seja fechado.

Os dados são preservados. Só o instalador tem a opção `--purge-data`, que apaga também o cofre, a chave, os documentos e os backups guardados no diretório de dados, **sem possibilidade de recuperação**. Se for apagar os dados, use-a já nesta desinstalação: depois de desinstalar sem ela, uma nova instalação não poderá mais apagá-los. Ela só age se o cofre tiver sido criado por esta instalação, ou se já era usado por ela na beta.1 ou na beta.2. O aplicativo é removido, mas nada nos dados é apagado, e um aviso explica o motivo, quando:

- o cofre já existia quando esta instalação passou a usá-lo;
- o `.atrium-dados` está ilegível ou perdeu o registro desta instalação.

Se outra instalação que ainda existe usa o mesmo cofre, seja qual for a que o criou, o comando para sem remover nada, nem o aplicativo, e mostra a pasta dela. Desinstale a outra sem `--purge-data` e repita o comando. Uma instalação com o `install-state.json` ilegível ou perdido continua contando enquanto houver aplicativo na pasta. Nesse caso, há duas saídas:

- reinstale-a na mesma pasta, com o mesmo `--data-dir`, e desinstale-a;
- se a reinstalação for recusada, ou se preferir, apague a pasta dela, depois de conferir que não há dados seus lá.

Uma instalação removida, ou cuja pasta foi apagada à mão, deixa de bloquear, mesmo que a pasta ainda tenha arquivos seus.

Limites conhecidos do `--purge-data`:

- Duas betas antigas (beta.1 ou beta.2) no mesmo cofre só passam a ser vistas uma pela outra depois de atualizadas; antes de apagar os dados, confira você mesmo se há outra.
- Duas instalações executadas ao mesmo tempo sobre o mesmo cofre podem deixar uma delas sem registro; execute uma por vez.
- No Linux e no macOS, uma instalação em disco desmontado parece apagada e não bloqueia; monte o disco antes de apagar os dados.
- Uma beta instalada com `--install-dir` absoluto e `--data-dir` relativo perde o direito de apagar o cofre ao ser atualizada; os dados ficam intactos e podem ser apagados à mão.

Para apagar um cofre recusado, faça à mão: confirme que nenhum ATRIUM instalado o usa, feche o ATRIUM e apague os arquivos do cofre na pasta de dados. Se a pasta só tiver o cofre, apague-a inteira.

Mesmo com a posse comprovada, cada arquivo só é apagado se o conteúdo ou o formato mostrar que é do ATRIUM. A exceção é `recovery/app-state-corrupt-<data e hora>.json`, a cópia de um estado ilegível: como o conteúdo não tem formato, ela é reconhecida só pelo nome completo, com data, hora e milissegundos, e apagada. Um arquivo seu com nome igual, como `security.json`, fica. Também ficam links, arquivos desconhecidos e os demais arquivos do ATRIUM que estejam corrompidos; todos aparecem no aviso. A pasta só some se ficar vazia.

Toda desinstalação (com ou sem `--purge-data`) é recusada antes de remover qualquer arquivo enquanto o ATRIUM estiver aberto. Com `--purge-data`, ela também é recusada quando o diretório de dados for uma das pastas proibidas do passo 3.

Se a desinstalação for interrompida, repita o mesmo comando.

No Linux, se você ativou o serviço, execute antes `systemctl --user disable --now atrium-senda.service` (`atrium.service` em instalações vindas da beta.1 ou da beta.2).

## 9. Problemas comuns

| Mensagem ou sintoma | O que fazer |
|---|---|
| `pacote local sem SHA-256` | Coloque o `SHA256SUMS.txt` oficial ao lado do `.zip` ou informe `--sha256`. |
| `[ATRIUM_INSTANCE_LOCKED]` | Já existe um ATRIUM usando esses dados. Feche-o antes de continuar. A trava (`atrium-instance.lock`, no diretório de dados) é solta pelo sistema quando o processo termina; não é preciso apagar o arquivo. |
| `[ATRIUM_PORT_IN_USE]` | Outra aplicação usa a porta 4173. Inicie com `atrium serve --port 4180`. |
| `ATRIUM_ENCRYPTION_KEY ausente` | Inicie pelo comando `atrium` instalado, que lê o `atrium.env`. |
| A tela informa que a instalação não tem um endereço de atualizações | Reinstale pelo instalador oficial da release; o instalador configura o feed assinado. |
| `nenhuma instalação do ATRIUM encontrada` | Execute o instalador antes de usar `status`/`update` ou informe `--install-dir`. |
| `canal do manifesto ... diverge` | Selecione o canal `beta` em **Integrações e fontes** (cartão **Atualizações do aplicativo**) ou reinstale com `--channel beta`. |

Para um diagnóstico geral, execute `atrium doctor`. Ao pedir ajuda, não envie o `atrium.env`, backups ou dados reais.
