# Changelog

Mudanças relevantes para quem usa ou compila o ATRIUM Senda em Rust. As versões seguem o [SemVer](https://semver.org/lang/pt-BR/).

## [0.1.0-beta.6] — 2027-01-01

### Segurança
- Atualização de `zip` para `9.10.1` e `calamine` para `0.41.0`, corrigindo os 8 alertas do Dependabot (4 críticos de Zip Cloaking e 4 médios de bypass de HMAC em AES), com validação global obrigatória na importação de planilhas CNIS em XLSX.

### Alterado
- Alinhamento óptico nas telas no computador: textos, ícones e botões ficaram mais bem alinhados em todas as telas (`4a50343`). No celular nada muda.

## [0.1.0-beta.5] — 2027-01-01

### Adicionado
- Instalador de janela para Windows x64 (`atrium-desktop-windows-x64-setup.exe`): baixe, dê duplo clique e abra o ATRIUM pelo atalho. Não pede administrador nem terminal, e o ATRIUM abre em janela própria, sem navegador.
- Ícone na bandeja, perto do relógio. Fechar a janela deixa o ATRIUM rodando ali; **Sair de verdade** encerra tudo. Dá para desligar isso na instalação.
- Início com o Windows, opcional na instalação: o ATRIUM abre direto na bandeja quando você entra no computador.
- Atualização automática do aplicativo de janela: ele avisa quando há versão nova e só instala depois do seu aceite. A assinatura e o SHA-256 são conferidos antes, e os dados são preservados. Também há **Verificar atualizações** no menu da bandeja.

### Alterado
- No canal beta, a linha de comando e o servidor passam a encontrar sozinhos a beta mais nova. Quem está na beta.4 ou anterior precisa informar o endereço da beta.5 uma vez; veja [docs/INSTALL.md](docs/INSTALL.md#6-atualizar).

### Limites conhecidos
- O instalador ainda não tem certificado de assinatura do Windows, e o SmartScreen deve exibir um aviso. Confira o SHA-256 antes de continuar.
- O aplicativo de janela guarda os dados em `%APPDATA%\atrium-rust`, separado da instalação por linha de comando. Ele não importa o cofre dela.

## [0.1.0-beta.4] — 2026-12-30

### Adicionado
- UI alternativa Beta opt-in, desligada por padrão: abra com `?ui=beta` (ou ative pela tela) e volte com `?ui=padrao` ou **Voltar ao padrão**. Aplica sobre a mesma estrutura, telas e textos o acabamento do conceito F (paleta AcertaPrev, Inter + Playfair offline, revelação de tema, números em odômetro, estado ocupado dos botões, animação das abas e atalho de busca), com `prefers-reduced-motion` respeitado. A interface padrão permanece intacta.

### Corrigido
- Correções da auditoria Ponytail — Must fix 1–12:
  - LC 142 lê o salário manual em reais, não em centavos.
  - TVM desconta a prestação (PMT) nos dois ramos ao calcular o valor futuro.
  - Coeficiente previdenciário limitado a 100% do salário de benefício.
  - Domicílio preserva sigilo, urgência e ciência, inclusive valores numéricos/fracionários e textuais, falhando fechado em entradas inválidas.
  - eproc bloqueia página de processo restrito e DataJud trata nível de sigilo fracionário, texto e booleano falhando fechado.
  - Leitores assíncronos de arquivo na interface conferem época/permissão da sessão e descartam dados da sessão anterior.
  - Troca de sessão detectada por `/api/auth/status` limpa estado, caches e segredos pendentes.
  - Backup de estado grande falha fechado ao exceder o limite em vez de gerar arquivo irrestaurável; restauração preserva os bytes originais em `recovery/` quando o schema é futuro ou o estado está em recuperação.
  - Leitor de CNIS em PDF aceita imagens legítimas e bloqueia XObject malformado, não-Form e ciclos; a importação de planilha CNIS conserva competências de grupo CNPJ existente (com vendorização do `pdf-extract 0.12.1` corrigido).
- Correções da auditoria Ponytail — Should fix 13–20 (o item 19 é do Senda original, fora deste repositório):
  - `atrium.env` é restringido a `0600` e a higiene de segredos amplia a detecção de chaves/aliases em arquivos de ambiente.
  - Atualização de lançamento financeiro aninhado valida vínculos e workspace.
  - Anti-SSRF fixa a resolução DNS validada por hop e falha fechado em erro de resolução.
  - Login limpa cookies legados e logout/revogação restringe o dispositivo confiável à conta da sessão.
  - Mutações com corpo revalidam sessão/papel depois de ler o corpo; aplicar, reverter e configurar atualizações exigem step-up.
  - Atualização preserva a release anterior até a promoção e restaura a substituída em queda ou retry antes de limpar o staging.
  - A regra de privacidade foi unificada em `AccessPolicy` para projeção, busca, servidor e interface, incluindo termos monitorados, alias e escopo/workspace malformados.
- Outras correções: locks e higiene de chaves no instalador, classificação privada cross-workspace e revalidação de sessão/papel judicial depois do corpo.

## [0.1.0-beta.3] — 2026-12-28

### Adicionado
- Cadastro, edição e exclusão de contatos e processos na interface. Contato com vínculo é arquivado.
- Tela Financeiro, com lista, formulário e exclusão de despesas, parcelas e recebimentos. Valores entram em centavos inteiros.
- Quando duas pessoas editam o mesmo cadastro, cada uma mantém o que mudou. No mesmo campo, a tela mostra os dois valores e pede a escolha.
- Aviso na tela quando um registro não pode ser lido.

### Alterado
- Excluir processo leva os lançamentos para o contato vinculado, com o tipo e a situação preservados. Sem contato, processo com parcela ou recebimento não é excluído.
- Valor antigo com mais de dois decimais ou acima do limite não impede a abertura. O original fica guardado e o lançamento pede correção.
- Faça a cópia completa dos dados antes de atualizar. Depois de lançar uma despesa do escritório, ou de gravar qualquer mudança em um cofre que tinha despesa com mais de duas casas decimais, a beta.2 abre em modo de recuperação. Nada se perde, e instalar de novo a versão nova abre tudo. Para continuar na beta.2, restaure a cópia feita antes de atualizar.
- Instalações novas usam pastas e nomes próprios (`atrium-rust`, `ATRIUM Senda`). Uma beta.1 ou beta.2 já instalada é atualizada onde está; o cofre nunca é movido. Em pasta personalizada, informe `--install-dir`; o diretório de dados registrado é usado.
- O instalador avisa e para quando encontra um cofre antigo sem aplicativo, em vez de criar um cofre vazio.
- `uninstall --purge-data` só age em cofre criado pela própria instalação ou usado por ela desde a beta.1 ou a beta.2, e nunca enquanto outra instalação existente o usar: nesse caso, para sem remover nada e explica como continuar. Apaga só os arquivos cujo conteúdo ou formato mostra que são do ATRIUM. O resto fica, com aviso, mesmo que tenha nome igual.
- O instalador recusa como destino a raiz do disco, a pasta de qualquer usuário e as pastas acima dela, e uma pasta de dados que contenha o aplicativo.
- Uma instalação nova só aceita pasta de dados inexistente, vazia ou que já seja um cofre do ATRIUM. Outra pasta é recusada sem ser alterada. A pasta recebe o arquivo `.atrium-dados`, que lista as instalações que usam o cofre.
- Uma versão antiga instalada em pasta hoje recusada continua abrindo, mas não é atualizada, revertida nem reconfigurada. O ATRIUM explica como mudar para uma pasta própria.
- Reinstalar sem a pasta de dados no lugar é recusado, em vez de criar um cofre vazio.
- Trocar o canal de atualização troca também o endereço oficial. Endereço escolhido pelo usuário é mantido, inclusive o de `ATRIUM_UPDATE_FEED_URL`. O canal beta aceita versões estáveis assinadas.

### Corrigido
- Excluir processo ou contato não some mais com o registro particular de outra pessoa ligado a ele, nem mostra ao escritório o que estava oculto por causa de um processo ou contato particular.
- Excluir processo ou contato não torna particular a anotação comum de outro cadastro e é recusado quando apagaria item particular de outra pessoa.
- Anotação, tarefa, prazo e outros itens particulares guardados dentro de um contato não são mais enviados a outras pessoas.
- Itens antigos sem identificador, ou com identificador repetido na mesma lista, recebem um ao abrir os dados. Cada item é reconhecido só por ele: o particular continua particular e o comum continua comum. Se o servidor não consegue saber de qual item se trata, pede para recarregar os dados.
- O financeiro geral segue a mesma regra: item particular reenviado sem identificador não vira comum, e identificador repetido não apaga lançamento.
- Identificadores que só mudam a caixa ou os espaços das pontas são o mesmo em todo o sistema. Excluir processo não perde lançamento por isso, e registro antigo com espaços no identificador pode ser editado e excluído.
- Tarefa, publicação e compromisso de processo em segredo de justiça ficam ocultos também quando o identificador do processo só muda na caixa. A lista de documentos mostra o processo nesse caso.
- Trocar a chave do cofre não muda identificadores.
- Quando outra pessoa salvou antes, o aviso continua na tela também nas ações feitas direto na lista de tarefas e publicações.
- Depois de excluir um processo ou contato, a tela lê os dados de novo, e a gravação seguinte não é mais recusada.
- O detalhe do contato mostra o texto das anotações guardadas em lista, no lugar do conteúdo técnico.
- Processo com anotações volta a salvar, e as anotações aparecem no detalhe. Dados antigos com anotação em texto são adequados ao abrir.
- Contato com o mesmo nome de outro não conta nem altera os processos do outro.
- Instalar, atualizar e desinstalar só mexem em atalhos, scripts, serviços e registro com posse comprovada pela identidade da instalação. O que é de outro ATRIUM é preservado, com aviso.
- O `uninstall-atrium.cmd` da beta.1 e da beta.2, que podia apagar itens de outro ATRIUM, é substituído na atualização ou no primeiro início da versão nova.
- `uninstall --purge-data` apaga também os documentos em quarentena (`recovery/orphan-blobs`), a cópia bruta e as sobras de uma troca de chave, a pasta de escritório com nome livre e a sonda de gravação do `atrium doctor`.
- No Windows, o instalador e o `uninstall-atrium.cmd` removem aplicativo, atalhos, início automático e registro desta instalação e preservam os dados.
- Pacote, assinatura e teste de inicialização são conferidos antes de trocar a versão. Uma falha posterior desfaz o que foi alterado. Depois de uma queda no meio, a próxima execução recupera a instalação e limpa as sobras que têm a marca do próprio instalador.
- Instalação de beta antiga feita com caminho relativo é atualizada no lugar certo, com o mesmo cofre.
- A trava de instância única fica no diretório de dados e é solta pelo sistema quando o processo termina, mesmo à força. Trocar a pasta de dados com o ATRIUM aberto não permite abrir uma segunda instância.
- Acentos, `&`, `%`, `!`, `$` e aspas em caminhos funcionam nos scripts gerados para Windows, macOS e Linux.
- A data da última verificação de atualização é gravada corretamente, e datas erradas de versões anteriores são reparadas.
- No Windows, a identidade de pasta do guard de caminho deixou de usar data de criação e alteração: pastas criadas no mesmo tique (como `releases`, `updates` e o cofre) não são mais confundidas, e atualizações ou reinstalações não são recusadas com mensagens falsas de caminho inseguro.
- Instalar, reverter e desinstalar limpam trava de PID morto deixada por encerramento forçado, permitindo que a beta.2 abra depois do rollback, da reinstalação ou da desinstalação sem `--purge-data`; trava de processo vivo continua recusando a segunda abertura.
- `install`, `rollback` e `uninstall` falham fechado, sem alterar versão ativa, instalação ou cofre, quando a trava compatível tem conteúdo inválido/vazio, é link/junction ou o `.takeover` está ocupado.
- `uninstall` sem `--purge-data` também recusa antes de remover qualquer arquivo quando o ATRIUM está aberto (inclusive com trava vazia/inválida ou erro de leitura/metadado), em vez de falhar no meio com `Acesso negado` e deixar `releases.removing-*` pela metade.
- No Windows, `uninstall` tenta de novo por alguns instantes remover a pasta do aplicativo que ficou vazia quando antivírus ou indexador ainda a seguram, e o aviso passa a mostrar o erro real em vez de dizer que há itens do usuário com a lista vazia.
- No Windows, instalação, atualização, rollback, recuperação e desinstalação repetem por até ~1,5 s erros transitórios de acesso/compartilhamento (antivírus/indexador) em renomear, criar e remover pastas ou arquivos, devolvendo o erro real se persistir.
- O servidor encerra em até 3 s depois do sinal de parada (Ctrl+C) mesmo com conexões HTTP incompletas (cabeçalhos ou corpo parciais), em vez de ficar preso até 15 s ou 30 s; conexões em andamento têm esse prazo para terminar.
- No Windows, o `atrium-start.cmd` gerado devolve o código de saída exato do `atrium.exe` (por exemplo, `1` quando outra instância já está aberta com `ATRIUM_INSTANCE_LOCKED`), em vez de sempre terminar com `0`; a troca do arquivo com o servidor em execução continua segura.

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

[0.1.0-beta.6]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/ricarossetto/atrium-rust/releases/tag/v0.1.0-beta.1
