# Política de segurança

## Como relatar uma vulnerabilidade

**Não abra issue, discussão ou pull request público.** Use um destes canais:

1. [Relato privado no GitHub](https://github.com/ricarossetto/atrium-rust/security/advisories/new), se a opção estiver disponível no repositório.
2. E-mail para `contato@atrium.adv.br`, com o assunto `[SEGURANÇA] ATRIUM Senda`.

Inclua:

- a versão (`atrium --version`) e o sistema operacional;
- o impacto e os passos para reproduzir, com dados sintéticos;
- os trechos de log necessários, já sem dados pessoais.

**Nunca envie dados reais**, nem pelo canal privado: certificado A1/PFX, senha, segredo ou QR TOTP, chave `ATRIUM_ENCRYPTION_KEY`, arquivo `atrium.env`, cookies, backups, documentos ou números de processo de clientes. Se algum deles já vazou, troque a credencial primeiro.

Pedimos que você aguarde a correção antes de divulgar os detalhes. Combinaremos a data com você e daremos crédito, se quiser. Não há programa de recompensa.

Teste apenas na sua própria instalação. Não teste contra portais judiciais, dados de terceiros ou serviços do ATRIUM na nuvem.

## Versões suportadas

| Versão | Correções de segurança |
|---|---|
| `0.1.0-beta.2` | Sim |
| `0.1.0-beta.1` | Não; atualize |

Durante a fase beta, só a versão mais recente recebe correções.

## Modelo de ameaças

### O que o ATRIUM protege

| Ameaça | Proteção |
|---|---|
| Leitura dos arquivos do cofre sem a chave | AES-256-GCM no estado, documentos, comunicações, fila, sessões e credenciais judiciais |
| Adulteração dos arquivos | Autenticação do AES-GCM; dado inválido não é carregado e o original é preservado |
| Ataque à senha | scrypt (N=32768, r=8, p=1), limite de tentativas e TOTP com bloqueio de reuso |
| Acesso pela rede | O servidor escuta em `127.0.0.1` por padrão; não abre sem uma chave válida |
| Site malicioso no navegador | Cookies `HttpOnly` e `SameSite=Strict`, token CSRF, checagem de origem e CSP restritiva |
| Usuário do escritório vendo o que não deve | Permissões e projeção aplicadas no servidor, na leitura e na escrita |
| Conexões presas ou excessivas | Prazos de cabeçalho, corpo e ociosidade; teto de conexões e de tamanho |
| Atualização falsa ou adulterada | Manifesto Ed25519 com chave embutida, SHA-256 do pacote, bloqueio de downgrade e canal conferido |
| Uso do servidor para alcançar a rede interna (SSRF) | HTTPS obrigatório, lista de hosts permitidos, conferência de redirecionamentos e bloqueio de endereços privados |
| Ação indevida em portal judicial | Clientes somente leitura; operações que alteram estado são recusadas antes do envio |

Quando uma verificação de segurança falha, a operação é recusada.

### O que ele não protege

- **Computador ou conta do sistema comprometidos.** Quem lê o diretório de dados com a sua conta lê também a chave em `atrium.env`. Use cifragem de disco (BitLocker, FileVault ou LUKS) e bloqueio de tela.
- **Perda da chave.** Não há recuperação sem `ATRIUM_ENCRYPTION_KEY`.
- **Exposição na rede.** Mudar `ATRIUM_HOST` para outro endereço expõe HTTP sem TLS. Se precisar de acesso remoto, use uma VPN ou um proxy com TLS.
- **Primeira instalação.** O manifesto assinado cobre os pacotes `.zip`, não o próprio instalador. Baixe-o somente da página oficial de Releases. O [guia de instalação](docs/INSTALL.md) mostra como conferir a assinatura com o OpenSSL.
- **Assinatura do sistema operacional.** Os binários ainda não têm Authenticode nem notarização da Apple.

## Chave de assinatura das releases

- Algoritmo: Ed25519
- `key_id`: `5e433486b0139dde`
- Chave pública (Base64): `xWF7cBA8vhRGcb+xWp0ItJ6g503zpPENT56pZEPfhTs=`

Se a chave for trocada, este arquivo, o [guia de instalação](docs/INSTALL.md) e as notas da release serão atualizados. A chave privada nunca é publicada.
