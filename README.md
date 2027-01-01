# ATRIUM Senda (Rust)

O **ATRIUM Senda** é um sistema de gestão jurídica que roda no computador do próprio advogado ou escritório. Processos, publicações, tarefas, agenda, contatos, documentos e cálculos ficam em um cofre local cifrado, sem depender de nuvem.

Este repositório contém a reescrita do Senda em Rust: servidor local, interface web compilada para WebAssembly, linha de comando, instalador e atualizador.

> **Versão atual: `0.1.0-beta.6`.** É uma versão beta. Faça backup antes de atualizar e confira prazos e cálculos por conta própria. O ATRIUM não substitui a consulta às fontes oficiais.

## O que ele faz

- **Gestão do escritório:** processos, publicações, tarefas (lista e quadro), agenda, contatos, financeiro, documentos e busca global.
- **Cálculos:** cível e financeiro, trabalhista, previdenciário (com importação de CNIS em XLSX, PDF, CSV ou texto) e aposentadoria da pessoa com deficiência (LC 142). Gera memorial em HTML para impressão.
- **Consultas judiciais somente leitura:** DJEN, DataJud, eproc, PJe e Domicílio Judicial Eletrônico, com cofre para certificado A1 e TOTP. A disponibilidade varia por portal; veja [limitações](#limitações-conhecidas).
- **Várias pessoas no mesmo escritório:** contas, papéis, convites, autenticação em duas etapas e dispositivos confiáveis.

O ATRIUM **não** peticiona, **não** registra ciência e **não** deduz prazo a partir do texto de uma publicação. Ele usa a data declarada pela fonte ou confirmada por uma pessoa.

## Instalação

### Aplicativo de janela (Windows x64)

Baixe o [`atrium-desktop-windows-x64-setup.exe` da `0.1.0-beta.6`](https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.6/atrium-desktop-windows-x64-setup.exe), dê duplo clique e abra o ATRIUM pelo atalho. O instalador Tauri 2 instala na conta do usuário, sem PowerShell e sem terminal, cria os atalhos `ATRIUM Rust` (Menu Iniciar e, opcionalmente, Área de Trabalho) e registra o desinstalador em **Aplicativos instalados**; oferece no wizard **Iniciar com o Windows** e **Manter na bandeja ao fechar**, e abre a janela própria com o servidor local e a UI WASM embutidos. O instalador, o executável, os atalhos, a janela/bandeja e o `DisplayIcon` usam o ícone do ATRIUM. Fechar a janela minimiza para a bandeja (menu **Abrir ATRIUM** / **Verificar atualizações** / **Sair de verdade**), sem console nem navegador; o autostart inicia direto na bandeja. A atualização automática (Windows x64) usa o mesmo manifesto assinado Ed25519 e a mesma chave do CLI, descobre a beta publicada de maior SemVer elegível em páginas limitadas da API de releases do GitHub (estável em `releases/latest`), confere o SHA-256 do instalador NSIS e só instala depois do seu aceite, preservando o cofre; a checagem no início é configurável e o menu da bandeja traz **Verificar atualizações**. O cofre fica em `%APPDATA%\atrium-rust`; o SmartScreen deve avisar que o aplicativo não é reconhecido, porque o instalador ainda não tem certificado de assinatura (Authenticode): confira o SHA-256 em `SHA256SUMS.txt` e, se bater, use **Mais informações** > **Executar assim mesmo**. Detalhes em [docs/INSTALL.md](docs/INSTALL.md#aplicativo-de-janela-windows-x64).

### Instalador CLI (avançado/headless)

O instalador CLI continua disponível para os seis alvos, com servidor, linha de comando e atualização automática:

| Sistema | Alvos |
|---|---|
| Windows | `windows-x64`, `windows-arm64` |
| macOS | `macos-arm64` (Apple Silicon), `macos-x64` (Intel) |
| Linux | `linux-x64`, `linux-arm64` |

Exemplo em Linux x64, depois de baixar o instalador e o `SHA256SUMS.txt`:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
chmod +x atrium-installer-linux-x64
./atrium-installer-linux-x64 install --channel beta \
  --feed-url https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.6/manifest.signed.json
~/.local/share/atrium-rust/bin/atrium serve
```

Abra `http://127.0.0.1:4173` no navegador e crie a conta do responsável.

O instalador só aceita um manifesto com assinatura Ed25519 válida e um pacote com o SHA-256 declarado nele. O passo a passo de cada sistema, a verificação manual, o backup e o rollback estão em [docs/INSTALL.md](docs/INSTALL.md).

## Compilar do código-fonte

Requisitos: Rust estável (o `rust-toolchain.toml` seleciona os componentes e o alvo WASM) e `wasm-bindgen-cli` na mesma versão do `Cargo.lock`, ou `trunk`.

```bash
git clone https://github.com/ricarossetto/atrium-rust.git
cd atrium-rust

# Interface (gera crates/atrium-ui/dist)
bash crates/atrium-ui/build-wasm.sh

# Servidor e linha de comando
cargo build --release --locked -p atrium-cli

# Chave do cofre: 32 bytes. Guarde-a; sem ela os dados não podem ser lidos.
umask 077
openssl rand -hex 32 > ../atrium.key
export ATRIUM_ENCRYPTION_KEY="$(cat ../atrium.key)"

./target/release/atrium serve \
  --data-dir ../atrium-data \
  --static-dir crates/atrium-ui/dist
```

Mantenha a chave e os dados fora do repositório. Para gerar o pacote de instalação do seu sistema, use `bash scripts/build-release-bundle.sh --smoke-test`.

A interface atual continua sendo a padrão. Para experimentar a UI alternativa Beta (acabamento do conceito F, opt-in e desligada por padrão), abra a aplicação com `?ui=beta`; para voltar ao padrão, clique em **Voltar ao padrão** ou use `?ui=padrao`. Veja os detalhes em [`crates/atrium-ui/README.md`](crates/atrium-ui/README.md#ui-alternativa-beta-acabamento-do-conceito-f).

## Arquitetura

O servidor escuta em `127.0.0.1` por padrão e grava tudo em um diretório local. O navegador fala apenas com ele.

```text
navegador (WASM) ──HTTP local──▶ atrium-server ──▶ atrium-storage ──▶ disco (AES-256-GCM)
                                       │
                                       └──HTTPS, somente leitura──▶ portais judiciais
```

O projeto tem 11 pacotes Rust: dez crates no workspace e o aplicativo desktop, compilado à parte.

| Pacote | Responsabilidade |
|---|---|
| [`atrium-core`](crates/atrium-core) | Regras de domínio, validação do estado, busca e projeção por usuário |
| [`atrium-security`](crates/atrium-security) | Criptografia, senhas, sessões, duas etapas, papéis e permissões |
| [`atrium-storage`](crates/atrium-storage) | Gravação atômica cifrada, backups, migrações e recuperação |
| [`atrium-calculos`](crates/atrium-calculos) | Cálculos jurídicos, importação de CNIS e memoriais |
| [`atrium-judicial`](crates/atrium-judicial) | Consultas judiciais somente leitura e certificado A1 |
| [`atrium-server`](crates/atrium-server) | API HTTP local e entrega da interface |
| [`atrium-ui`](crates/atrium-ui) | Interface em Rust/WebAssembly |
| [`atrium-cli`](crates/atrium-cli) | Comando `atrium`: servidor, backup, chaves, contas e atualização |
| [`atrium-installer`](crates/atrium-installer) | Instalação, atualização assinada e rollback |
| [`atrium-qa`](crates/atrium-qa) | Testes de propriedades, fuzz e benchmarks |
| [`desktop`](desktop) | Aplicativo de janela em Tauri 2 (instalador Windows x64 no release; demais alvos pendentes) |

Mais detalhes em [ARCHITECTURE.md](ARCHITECTURE.md).

## Segurança e privacidade

- Estado, documentos, comunicações, sessões e credenciais judiciais são cifrados com AES-256-GCM. Senhas passam por scrypt.
- Cada usuário recebe do servidor apenas o que pode ver. Publicações particulares e processos em segredo são filtrados antes de sair da API.
- Não há telemetria. A rede externa só é usada nas consultas judiciais que você configura e na verificação de atualizações.
- **A chave do cofre fica no arquivo `atrium.env`, no diretório de dados.** Proteja a conta do sistema operacional e cifre o disco. Guarde uma cópia da chave em local seguro: sem ela, nem o backup pode ser aberto.

Para relatar uma vulnerabilidade, siga [SECURITY.md](SECURITY.md). Não abra issue pública.

## Limitações conhecidas

- Os binários ainda não têm assinatura Authenticode (Windows) nem notarização da Apple. O sistema pode exibir um aviso na primeira execução.
- TJRS e DJEN recusam acessos de fora do Brasil.
- PJe e Domicílio dependem de sessão ou de componente local e ainda têm suporte parcial.
- O envio de e-mail para redefinir senha não está ligado a um servidor SMTP. Use `atrium user` para recuperação local.
- Não há OCR: um PDF escaneado precisa ter camada de texto.
- Ao voltar da beta.3 para a beta.2 depois de lançar uma despesa do escritório, ou de gravar mudanças em um cofre que tinha despesa com mais de duas casas decimais, a beta.2 abre em modo de recuperação. Faça a cópia completa antes de atualizar; veja [docs/INSTALL.md](docs/INSTALL.md#7-rollback).

A lista completa está em [docs/PARITY.md](docs/PARITY.md), e os próximos passos em [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentação

| Documento | Conteúdo |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Instalação, verificação, atualização, backup e rollback |
| [CHANGELOG.md](CHANGELOG.md) | Mudanças por versão |
| [SECURITY.md](SECURITY.md) | Relato de vulnerabilidades e modelo de ameaças |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Como contribuir |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Camadas, invariantes e fluxos |
| [docs/PARITY.md](docs/PARITY.md) | O que já foi portado do Senda original |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Próximos passos |
| [docs/TESTING.md](docs/TESTING.md) | Testes e integração contínua |
| [docs/TEST_ENV.md](docs/TEST_ENV.md) | Ambiente isolado para o cofre judicial |

## Licença

O ATRIUM Senda tem **código-fonte disponível** (source-available) sob a **FSL-1.1 — ATRIUM Senda Edition**. Não é uma licença open source pela definição da OSI.

- **Permitido, sem custo:** instalar, usar, auditar e adaptar para uso próprio do seu escritório ou da sua prática profissional.
- **Proibido:** oferecer o software ou derivados a terceiros como SaaS, serviço hospedado ou gerenciado, white-label ou produto concorrente.

Esta edição não prevê conversão futura para Apache 2.0 ou outra licença. O texto que vale é o de [LICENSE](LICENSE). Componentes de terceiros estão em [NOTICE.md](NOTICE.md). Para uso comercial, escreva para `contato@atrium.adv.br`.
