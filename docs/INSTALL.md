# Instalação e atualização

Este guia cobre a instalação do ATRIUM Senda `0.1.0-beta.2` em Windows, macOS e Linux. A instalação é feita na sua conta de usuário e não exige administrador.

- [1. Baixar](#1-baixar)
- [2. Verificar os arquivos](#2-verificar-os-arquivos)
- [3. Instalar](#3-instalar)
- [4. Primeiro acesso](#4-primeiro-acesso)
- [5. Backup](#5-backup)
- [6. Atualizar](#6-atualizar)
- [7. Rollback](#7-rollback)
- [8. Desinstalar](#8-desinstalar)
- [9. Problemas comuns](#9-problemas-comuns)

## 1. Baixar

Abra a [página de Releases](https://github.com/ricarossetto/atrium-rust/releases) e escolha o seu alvo:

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

O `manifest.signed.json` contém o SHA-256 dos seis pacotes `.zip` e é assinado pela chave oficial:

- `key_id`: `5e433486b0139dde`
- chave pública: `xWF7cBA8vhRGcb+xWp0ItJ6g503zpPENT56pZEPfhTs=`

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
key = base64.b64decode("xWF7cBA8vhRGcb+xWp0ItJ6g503zpPENT56pZEPfhTs=")
open("pub.der", "wb").write(bytes.fromhex("302a300506032b6570032100") + key)
print("key_id:", s["key_id"])
for name, item in json.loads(s["manifest_json"])["artifacts"].items():
    print(item["sha256"], f"atrium-{name}.zip")
PY
openssl pkeyutl -verify -pubin -inkey pub.der -keyform DER -rawin -in msg.bin -sigfile sig.bin
```

O esperado é `Signature Verified Successfully`. Os hashes impressos são os dos pacotes `.zip` oficiais. O OpenSSL que acompanha o macOS pode não aceitar esses argumentos; nesse caso, instale o OpenSSL 3.

A assinatura cobre os pacotes `.zip`, não o executável do instalador. Baixe-o sempre da página oficial.

## 3. Instalar

### Pela internet

O instalador baixa o manifesto, confere a assinatura, baixa o pacote do seu sistema e confere o SHA-256. Antes de gravar, mostra o plano e pede confirmação.

**Linux** (em ARM64, troque `x64` por `arm64`)

```bash
chmod +x atrium-installer-linux-x64
./atrium-installer-linux-x64 install --channel beta \
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.2/manifest.signed.json
```

**macOS** (em Intel, troque `arm64` por `x64`)

```bash
chmod +x atrium-installer-macos-arm64
xattr -d com.apple.quarantine atrium-installer-macos-arm64 2>/dev/null || true
./atrium-installer-macos-arm64 install --channel beta \
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.2/manifest.signed.json
```

O binário ainda não é notarizado pela Apple. O comando `xattr` retira o bloqueio do arquivo; execute-o somente depois da verificação do passo 2.

**Windows (PowerShell)** (em ARM, troque `x64` por `arm64`)

```powershell
.\atrium-installer-windows-x64.exe install --channel beta `
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.2/manifest.signed.json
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
| Windows | `%LOCALAPPDATA%\ATRIUM\app` | `%LOCALAPPDATA%\ATRIUM\data` |
| macOS | `~/Library/Application Support/ATRIUM/app` | `~/Library/Application Support/ATRIUM/data` |
| Linux | `~/.local/share/atrium/app` | `~/.local/share/atrium/data` |

As opções `--install-dir`, `--data-dir`, `--no-shortcuts` e `--no-service` mudam o padrão. Use `install --help` para ver todas.

### Iniciar

**Linux**

```bash
~/.local/bin/atrium serve
```

O instalador cria um atalho no menu e um serviço de usuário, mas não ativa o serviço. Para iniciar junto com a sessão:

```bash
systemctl --user daemon-reload
systemctl --user enable --now atrium.service
```

**macOS**

Execute `~/.local/bin/atrium serve` ou abra `~/Applications/ATRIUM.app`. O arquivo `~/Library/LaunchAgents/br.adv.atrium.rust.plist` inicia o servidor no próximo login. Use `--no-service` na instalação se não quiser isso.

**Windows (PowerShell)**

```powershell
& "$env:LOCALAPPDATA\ATRIUM\app\atrium-start.cmd" serve
```

O instalador grava dois scripts opcionais na pasta do aplicativo e não os executa:

```powershell
# Atalho no Menu Iniciar e registro em Aplicativos
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\ATRIUM\app\register-windows-integration.ps1"
# Início automático com o Windows
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\ATRIUM\app\register-windows-autostart.ps1"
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
tar -C ~/.local/share/atrium -czf ~/atrium-dados-$(date +%F).tar.gz data
```

**Backup do estado.** Gera um arquivo cifrado `.atrium-backup` em `data/backups`. Contém processos, tarefas, publicações, agenda, contatos e os demais registros. **Não inclui** arquivos de documentos nem credenciais judiciais.

```bash
~/.local/bin/atrium backup create
~/.local/bin/atrium backup list
```

No Windows, troque `~/.local/bin/atrium` por `& "$env:LOCALAPPDATA\ATRIUM\app\atrium-start.cmd"`. O backup do estado também pode ser criado e restaurado pela tela de administração.

Para restaurar um arquivo da pasta de backups, com o servidor parado:

```bash
~/.local/bin/atrium backup restore --file <nome-do-arquivo>.atrium-backup
```

O ATRIUM grava uma cópia de segurança do estado atual antes de restaurar. O arquivo só abre com a mesma chave que o criou.

## 6. Atualizar

A atualização instala a versão nova ao lado da atual, executa um teste de inicialização e só então a ativa. O diretório de dados não é alterado pelo atualizador. Se a assinatura, o SHA-256 ou o teste falhar, a versão atual continua ativa.

### Pela linha de comando

Durante a fase beta, cada versão tem o próprio endereço de manifesto. Copie o endereço do `manifest.signed.json` da versão nova na página de Releases:

```bash
FEED=https://github.com/ricarossetto/atrium-rust/releases/download/v<VERSÃO>/manifest.signed.json
~/.local/bin/atrium update check --feed-url "$FEED"
~/.local/bin/atrium update apply --feed-url "$FEED"
```

Reinicie o servidor para usar a versão nova. O atualizador recusa versões iguais ou anteriores à instalada e manifestos de outro canal.

O instalador faz o mesmo com `check-update` e `update`. **Quem está na `0.1.0-beta.1` deve fazer backup e seguir este mesmo procedimento.**

### Automática

O servidor pode verificar e aplicar atualizações em segundo plano, a cada seis horas por padrão. O instalador já grava `ATRIUM_INSTALL_DIR` no `atrium.env` e nos lançadores/serviços do sistema, então a tela de administração mostra automaticamente a versão, o canal, a frequência e os botões de verificar, atualizar e reverter. Uma atualização aplicada só entra em uso depois de reiniciar.

**Limite da fase beta:** o endereço gravado na instalação aponta para uma versão específica por tag. A verificação automática só encontra uma versão nova se `ATRIUM_UPDATE_FEED_URL`, no `atrium.env`, apontar para um manifesto que seja atualizado (no canal estável, o endereço fixo é `/releases/latest/download/manifest.signed.json`). Enquanto não houver um endereço fixo para o canal beta, use a linha de comando.

Para desativar, desmarque a opção na tela de administração ou instale com `--auto-update off`.

## 7. Rollback

A versão anterior permanece instalada. Para voltar a ela:

```bash
~/.local/bin/atrium update rollback --reason "motivo opcional"
```

Reinicie o servidor. O rollback troca o aplicativo, não os dados. Se a versão nova já tiver gravado dados que a anterior não reconhece, pare o servidor e restaure a cópia completa feita antes da atualização.

## 8. Desinstalar

Pare o servidor e execute o instalador:

```bash
./atrium-installer-linux-x64 uninstall
```

Os dados são preservados. A opção `--purge-data` apaga também o cofre e a chave, **sem possibilidade de recuperação**.

No Linux, se você ativou o serviço, execute antes `systemctl --user disable --now atrium.service`.

## 9. Problemas comuns

| Mensagem ou sintoma | O que fazer |
|---|---|
| `pacote local sem SHA-256` | Coloque o `SHA256SUMS.txt` oficial ao lado do `.zip` ou informe `--sha256`. |
| `[ATRIUM_INSTANCE_LOCKED]` | Já existe um ATRIUM usando esses dados. Feche-o antes de continuar. |
| `[ATRIUM_PORT_IN_USE]` | Outra aplicação usa a porta 4173. Inicie com `atrium serve --port 4180`. |
| `ATRIUM_ENCRYPTION_KEY ausente` | Inicie pelo comando `atrium` instalado, que lê o `atrium.env`. |
| A tela informa que as atualizações não estão configuradas | Inicie pelo comando `atrium` instalado ou confira `ATRIUM_INSTALL_DIR` no `atrium.env`. |
| `canal do manifesto ... diverge` | Selecione o canal `beta` na tela de administração ou reinstale com `--channel beta`. |

Para um diagnóstico geral, execute `atrium doctor`. Ao pedir ajuda, não envie o `atrium.env`, backups ou dados reais.
