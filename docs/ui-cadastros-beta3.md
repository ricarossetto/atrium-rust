# Cadastros de contato, processo e financeiro

Nota de conferência e implementação para a interface em Rust. A referência foi o comportamento funcional do ATRIUM de cadastro, edição, exclusão e financeiro, consultado só em leitura. Campos, regras e fluxo seguem essa conferência, sem copiar estrutura interna.

O atrium-rust na `0.1.0-beta.2` já gravava o estado pelo `POST /api/state`, com CSRF e `If-Match`. Contatos e Processos eram listas de leitura. Não havia tela de Financeiro.

## Contatos

A tela cobre lista, detalhe, formulário, arquivamento e exclusão.

Campos do formulário: nome (obrigatório), papel, origem, CPF/CNPJ, RG, nascimento, profissão, estado civil, sexo, nacionalidade, naturalidade, nome da mãe, nome do pai, telefone, e-mail, origem em texto, cidade, UF, endereço, bairro, CEP e anotações. A qualificação para procuração fica num grupo opcional.

Validações: nome obrigatório; e-mail e telefone só quando preenchidos; CPF/CNPJ com dígitos verificadores. Documento antigo inalterado na edição não é recusado de novo. O servidor continua sendo a autoridade.

Fluxo: Novo contato abre o formulário. A linha da lista abre o detalhe. Editar reabre o formulário. Excluir só vale sem vínculo. Conta todo vínculo que o núcleo reconhece (identificador, dono, elo, entrada e nome do cliente) e os lançamentos guardados no contato. O nome do cliente só vale em processo antigo sem identificador de contato, e só quando nenhum outro contato visível tem o mesmo nome. Com vínculo, o contato é arquivado, e a confirmação diz quantos registros estão ligados. Arquivar marca `archivedAt` e tira o contato das listas.

Permissão: o cadastro segue o acesso a clientes e o escopo particular. Lançamentos ligados ao contato exigem permissão financeira na escrita. Telefone é formatado só na exibição.

No atrium-rust, o núcleo já tem `contacts` no schema 12, a projeção por usuário e o `POST /api/state`. A interface listava nome, papel, e-mail e telefone, com filtro de papel na URL.

## Processos

A tela cobre lista, detalhe, formulário e exclusão.

Campos principais: número CNJ, motivo quando não há número, contato vinculado, cliente (obrigatório), posição do cliente, parte contrária, tipo de ação, classe, assunto, fase, órgão, comarca, vara, responsáveis, datas, último andamento, segredo de justiça, visibilidade no escritório e anotações. Honorários e requisição no mesmo formulário dependem de permissão financeira; a secretaria não vê esses campos. Área e tipo de ação são campos distintos.

As anotações do processo são uma lista (`notes`). O formulário edita um item só dela, identificado pelo processo; o detalhe mostra todas, e salvar não toca nas outras. Anotação antiga em texto corrido vira esse item ao abrir os dados. O núcleo continua aceitando só lista.

Validações: cliente obrigatório; parte contrária diferente do cliente; sem número e sem protocolo, o motivo é obrigatório; CNJ com 20 dígitos confere o dígito verificador e recusa duplicata; valores financeiros não negativos e percentual entre 0 e 100.

Fluxo: Cadastrar processo, editar pelo detalhe, excluir com confirmação. A confirmação diz quantos registros ficam sem processo e para onde vão os lançamentos. Aviso, contagem e desvinculação usam a mesma regra do núcleo (`atrium-core::links`), inclusive número só com dígitos. Tarefas, publicações, documentos e agenda permanecem.

Os lançamentos do processo vão para o contato vinculado, com o mesmo tipo e a mesma situação. Sem contato, só despesa pode ir para o escritório. Se houver parcela ou recebimento sem contato, a exclusão é recusada com a explicação; a tela não converte tipo. Lançamento de processo particular continua particular. Honorários e valores gravados no próprio processo saem com ele, e a confirmação avisa.

Vínculos em registros que a pessoa não pode ver não entram na contagem, no aviso nem na resposta. O servidor os desfaz ao gravar a exclusão, para que o dono continue vendo e editando o que é dele. Registro comum que só estava oculto por estar ligado a processo ou contato particular passa a ser particular de quem excluiu; o que já é particular de outra pessoa continua dela. O mesmo vale para os arquivos do processo. Quando o processo excluído é do escritório, o registro comum passa a seguir a regra de leitura da própria coleção.

Todo item gravado tem identificador único na sua lista. Ao abrir dados antigos, migrar ou restaurar um backup, o servidor dá identificador ao item que não tem e um novo às repetições; a primeira ocorrência mantém o seu, para não quebrar vínculos. Nada mais muda no item. Ler não grava: enquanto ninguém salva, abrir de novo dá os mesmos identificadores, e a primeira gravação os guarda. Eles não indicam posição nem quantidade.

Dois identificadores são iguais quando só mudam a caixa ou os espaços das pontas. Servidor e tela usam a mesma comparação. Ao abrir e ao gravar, os espaços das pontas saem do identificador e dos vínculos que apontam para ele, e identificador numérico vira texto. A anotação antiga em texto recebe o identificador a partir do que o processo tiver no fim. Trocar a chave do cofre guarda antes os identificadores dados na leitura, para não mudarem.

O servidor reconhece um item só pelo identificador. A regra vale para todas as listas, inclusive o financeiro do topo. Item enviado sem ele, mas idêntico a um já gravado que não veio, é esse item; os demais são novos e recebem identificador na gravação. Se chega item novo sem identificador e falta na mesma lista um particular de quem grava, ou se um identificador vem repetido, a gravação é recusada com "Recarregue os dados e tente de novo.". Remover o particular sem acrescentar item sem identificador continua permitido.

Se, ao excluir processo ou contato particular, um item que dependia dele perde o vínculo na mesma gravação, ele fica particular de quem excluiu. Se esse item falta no envio e a mesma lista recebe um item novo, a gravação é recusada com a mesma mensagem.

Item particular guardado dentro de processo ou contato só é enviado ao dono, em qualquer das listas internas. Quem não o vê pode editar o cadastro: o servidor preserva o item. Contato cuja anotação antiga é uma lista continua com a lista; o formulário grava nela só a própria anotação, e o detalhe mostra o texto de todas as visíveis.

Se o processo ou contato guarda dentro dele um item que outra pessoa vê e quem exclui não vê (anotação, andamento, prazo, evento, documento, tarefa, publicação ou lançamento), a exclusão é recusada com a mensagem comum de permissão, sem dizer o que há. O cadastro continua como estava. O dono do item pode excluir. Item suprimido ou unificado dessas listas não impede; lançamento oculto impede sempre.

Permissão: criar e editar processo segue o papel. Campos e lançamentos financeiros exigem `finance.write`. Processo particular (`scope: private`) só aparece para o dono. O processo criado pela tela grava o contato pelo identificador.

No atrium-rust, Processos já tinha busca, tabela clicável e detalhe. Faltavam cadastro, edição e exclusão.

## Financeiro

A tela de Financeiro entra na navegação.

Tipos: despesa, parcela, recebimento, requisição (RPV) e honorários de contrato (êxito, fixo, mensal). Despesa pode ficar sem vínculo (escritório) ou ligada a processo ou contato. Parcela e recebimento pedem processo ou contato. Requisição e contrato pedem processo.

Campos: vínculo, tipo, valor, percentual quando couber, descrição, data, situação, etiquetas e observações. Situações mudam com o tipo. O vínculo atual permanece no seletor mesmo se o contato estiver arquivado ou fora do filtro.

Validações: valor não negativo e dentro do teto; percentual entre 0 e 100; data válida no calendário; despesa com descrição; parcela com vencimento; situação compatível com o tipo; escritório sem vínculo só aceita despesa.

Fluxo: Novo lançamento, clique na linha para editar, exclusão com confirmação. A edição parte do registro original e altera só os campos do formulário. Valores entram em centavos inteiros; o estado grava o texto decimal de reais e continua lendo o número antigo. Número gravado tem sempre ponto decimal; vírgula e separador de milhar só valem no texto digitado. Valor ilegível aparece como tal, nunca como zero: o campo abre vazio, mostra o valor gravado e só muda se a pessoa digitar outro.

Valor da beta.2 com mais de dois decimais ou acima do teto não impede o escritório de abrir. O original vai inteiro para `legacyAmount`, sem arredondar, e o lançamento pede correção. Despesa recorrente antiga continua aceita como estava, porque não tem tela.

`financialEntries` continua guardado, validado e protegido, mas não aparece na tela Financeiro, como na referência: a tela reúne despesas do escritório e lançamentos de processos e contatos.

A exclusão mostra descrição, valor e vínculo antes de confirmar.

Permissões: `finance.read` para ver; `finance.write` para criar, editar e excluir. Sem `finance.read`, o servidor omite o financeiro na leitura. Sem `finance.write`, a gravação financeira é recusada. A tela não substitui essa regra. Lançamento particular segue o mesmo critério no topo e no aninhado: o dono vê; outra pessoa com leitura financeira não vê, não altera e não apaga o item oculto ao salvar o processo ou o contato.

No atrium-rust, o núcleo já valida `officeExpenses`, `expenses`, `feeInstallments` e `receipts`. A projeção já esconde o financeiro sem permissão. Faltava a tela.

## O que esta entrega faz

- Contatos e Processos passam a criar, editar e excluir (contato com vínculo é arquivado).
- Financeiro entra na navegação, com lista, formulário e exclusão.
- A gravação reutiliza `POST /api/state`, CSRF e `If-Match`. Falha de gravação mantém o formulário e o texto. Conflito 409 mantém o formulário e traz para ele o que a outra pessoa mudou. Ao salvar de novo, só vão os campos que a pessoa alterou. Se as duas mudaram o mesmo campo, a tela mostra os dois valores e só grava depois da escolha.
- Registro que não pôde ser lido gera aviso na tela, com a quantidade.
- O escopo é definido na criação. Na edição ele aparece bloqueado e não vai no envio. Registro com escopo malformado ou dono inexistente continua oculto.
- A mensagem de erro não desloca a página, e só o campo errado é marcado e recebe o foco.
- Formulários usam os componentes atuais da interface Rust. A lista financeira não replica gráficos, indicadores nem importação: isso ficou de fora de propósito.
- Consulta de CPF/CNPJ, revisão de duplicatas, preenchimento assistido e recorrências também ficaram de fora.

## Fora desta conferência

Não foram lidos dados nem credenciais de outro projeto. Nenhum dado real entra neste repositório.
