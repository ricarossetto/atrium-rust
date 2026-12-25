# Changelog

Mudanças relevantes para quem usa ou compila o ATRIUM Senda em Rust. As versões seguem o [SemVer](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Alterado
- Instalações novas usam pastas e nomes próprios (`atrium-rust`, `ATRIUM Senda`). Uma beta.1 ou beta.2 já instalada é atualizada onde está; o cofre nunca é movido. Em pasta personalizada, informe `--install-dir`; o diretório de dados registrado é usado.
- O instalador avisa e para quando encontra um cofre antigo sem aplicativo, em vez de criar um cofre vazio.
- `uninstall --purge-data` só age em cofre criado pela própria instalação ou usado por ela desde a beta.1 ou a beta.2, e nunca enquanto outra instalação existente o usar: nesse caso, para sem remover nada e explica como continuar. Apaga só os arquivos cujo conteúdo ou formato mostra que são do ATRIUM. O resto fica, com aviso, mesmo que tenha nome igual.
- O instalador recusa como destino a raiz do disco, a pasta de qualquer usuário e as pastas acima dela, e uma pasta de dados que contenha o aplicativo.
- Uma instalação nova só aceita pasta de dados inexistente, vazia ou que já seja um cofre do ATRIUM. Outra pasta é recusada sem ser alterada. A pasta recebe o arquivo `.atrium-dados`, que lista as instalações que usam o cofre.
- Uma versão antiga instalada em pasta hoje recusada continua abrindo, mas não é atualizada, revertida nem reconfigurada. O ATRIUM explica como mudar para uma pasta própria.
- Reinstalar sem a pasta de dados no lugar é recusado, em vez de criar um cofre vazio.
- Trocar o canal de atualização troca também o endereço oficial. Endereço escolhido pelo usuário é mantido, inclusive o de `ATRIUM_UPDATE_FEED_URL`. O canal beta aceita versões estáveis assinadas.

### Corrigido
- Instalar, atualizar e desinstalar só mexem em atalhos, scripts, serviços e registro com posse comprovada pela identidade da instalação. O que é de outro ATRIUM é preservado, com aviso.
- O `uninstall-atrium.cmd` da beta.1 e da beta.2, que podia apagar itens de outro ATRIUM, é substituído na atualização ou no primeiro início da versão nova.
- No Windows, o instalador e o `uninstall-atrium.cmd` removem aplicativo, atalhos, início automático e registro desta instalação e preservam os dados.
- Pacote, assinatura e teste de inicialização são conferidos antes de trocar a versão. Uma falha posterior desfaz o que foi alterado. Depois de uma queda no meio, a próxima execução recupera a instalação e limpa as sobras que têm a marca do próprio instalador.
- Instalação de beta antiga feita com caminho relativo é atualizada no lugar certo, com o mesmo cofre.
- A trava de instância única fica no diretório de dados e é solta pelo sistema quando o processo termina, mesmo à força. Trocar a pasta de dados com o ATRIUM aberto não permite abrir uma segunda instância.
- Acentos, `&`, `%`, `!`, `$` e aspas em caminhos funcionam nos scripts gerados para Windows, macOS e Linux.
- A data da última verificação de atualização é gravada corretamente, e datas erradas de versões anteriores são reparadas.

## [0.1.0-beta.2]

### Adicionado
- Lista de dispositivos confiáveis na tela de acesso, com revogação individual ou de todos. Cada conta pode ter até cinco.
- Limites de conexão no servidor: 15 s para cabeçalhos, 30 s para o corpo, 60 s de ociosidade e 256 conexões simultâneas.
- `atrium-installer release-verify --use-embedded-keys`, que confere um manifesto com a chave oficial embutida.
- `LICENSE` e `NOTICE.md` nos pacotes `.zip` e nos anexos da release.
- Guias públicos de instalação, segurança e contribuição.

### Alterado
- Interface mais enxuta: vocabulário único, um aviso por erro, linhas inteiras clicáveis e abas e filtros preservados na URL. O texto da busca nunca vai para a URL.
- A confirmação de identidade retoma sozinha a ação que a pediu.
- Lançamentos financeiros e leads passam por validação estrita. Dados antigos são adequados ao abrir, migrar ou restaurar.
- Metadados dos pacotes Rust apontam para o arquivo `LICENSE`. Os termos de uso não mudaram.

### Segurança
- Quem não tem permissão financeira não consegue excluir registros com conteúdo financeiro.
- Sessão, CSRF e papel são conferidos de novo imediatamente antes de gravar o estado.
- Redefinir a senha também apaga os cookies de sessão e de dispositivo confiável.
- O encerramento de sessão é refletido nas outras abas abertas.
- A verificação de higiene do repositório bloqueia identificadores reais e caminhos internos.

### Testes
- Fuzz e carga sobre HTTP real, incluindo reinício do servidor.
- Ciclo completo de atualização da beta.1 para a beta.2, com tentativas de adulteração e rollback, conferindo que os dados não mudam.
- Teste de ponta a ponta em navegador para dispositivos confiáveis e logout entre abas.

## [0.1.0-beta.1] — 2026-12-22

Primeira versão publicada.

### Adicionado
- Servidor local, linha de comando `atrium` e interface em Rust/WebAssembly, sem Node.js no produto.
- Cofre cifrado com AES-256-GCM, backups `.atrium-backup`, migrações do formato do Senda e recuperação de estado corrompido.
- Contas com papéis, convites, autenticação em duas etapas, códigos de recuperação e confirmação de identidade para ações sensíveis.
- Projeção do estado por usuário, com filtro de registros particulares, segredo de justiça e dados financeiros.
- Cálculos cíveis, trabalhistas e previdenciários, LC 142, importação de CNIS e memorial em HTML.
- Consultas judiciais somente leitura, certificado A1 (PKCS#12) e importação de QR do autenticador.
- Instalador para Windows, macOS e Linux, em x64 e ARM64.
- Atualizador com manifesto assinado em Ed25519, conferência de SHA-256, bloqueio de downgrade e rollback.

### Segurança
- Proteção contra SSRF em conexões externas, limites contra arquivos e cálculos abusivos e limpeza da memória da interface ao sair.

[0.1.0-beta.2]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.1
