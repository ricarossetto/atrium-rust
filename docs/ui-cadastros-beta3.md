# Cadastros de contato, processo e financeiro

Nota de conferência e implementação para a interface em Rust. A referência foi o comportamento funcional do ATRIUM de cadastro, edição, exclusão e financeiro, consultado só em leitura. Campos, regras e fluxo seguem essa conferência, sem copiar estrutura interna.

O atrium-rust na `0.1.0-beta.2` já gravava o estado pelo `POST /api/state`, com CSRF e `If-Match`. Contatos e Processos eram listas de leitura. Não havia tela de Financeiro.

## Contatos

A tela cobre lista, detalhe, formulário, arquivamento e exclusão.

Campos do formulário: nome (obrigatório), papel, origem, CPF/CNPJ, RG, nascimento, profissão, estado civil, sexo, nacionalidade, naturalidade, nome da mãe, nome do pai, telefone, e-mail, origem em texto, cidade, UF, endereço, bairro, CEP e anotações. A qualificação para procuração fica num grupo opcional.

Validações: nome obrigatório; e-mail e telefone só quando preenchidos; CPF/CNPJ com dígitos verificadores. Documento antigo inalterado na edição não é recusado de novo. O servidor continua sendo a autoridade.

Fluxo: Novo contato abre o formulário. A linha da lista abre o detalhe. Editar reabre o formulário. Excluir só vale sem vínculo (processo, tarefa, publicação, documento ou lançamento). Vínculo só pelo nome do cliente também conta. Com vínculo, o contato é arquivado. Arquivar marca `archivedAt` e tira o contato das listas.

Permissão: o cadastro segue o acesso a clientes e o escopo particular. Lançamentos ligados ao contato exigem permissão financeira na escrita. Telefone é formatado só na exibição.

No atrium-rust, o núcleo já tem `contacts` no schema 12, a projeção por usuário e o `POST /api/state`. A interface listava nome, papel, e-mail e telefone, com filtro de papel na URL.

## Processos

A tela cobre lista, detalhe, formulário e exclusão.

Campos principais: número CNJ, motivo quando não há número, contato vinculado, cliente (obrigatório), posição do cliente, parte contrária, tipo de ação, classe, assunto, fase, órgão, comarca, vara, responsáveis, datas, último andamento, segredo de justiça, visibilidade no escritório e anotações. Honorários e requisição no mesmo formulário dependem de permissão financeira; a secretaria não vê esses campos. Área e tipo de ação são campos distintos.

Validações: cliente obrigatório; parte contrária diferente do cliente; sem número e sem protocolo, o motivo é obrigatório; CNJ com 20 dígitos confere o dígito verificador e recusa duplicata; valores financeiros não negativos e percentual entre 0 e 100.

Fluxo: Cadastrar processo, editar pelo detalhe, excluir com confirmação. A confirmação mostra os vínculos. A exclusão preserva lançamentos financeiros e desfaz vínculos por identificador, dono e número. Tarefas, publicações, documentos e agenda permanecem.

Permissão: criar e editar processo segue o papel. Campos e lançamentos financeiros exigem `finance.write`. Processo particular (`scope: private`) só aparece para o dono. O processo criado pela tela grava o contato pelo identificador.

No atrium-rust, Processos já tinha busca, tabela clicável e detalhe. Faltavam cadastro, edição e exclusão.

## Financeiro

A tela de Financeiro entra na navegação.

Tipos: despesa, parcela, recebimento, requisição (RPV) e honorários de contrato (êxito, fixo, mensal). Despesa pode ficar sem vínculo (escritório) ou ligada a processo ou contato. Parcela e recebimento pedem processo ou contato. Requisição e contrato pedem processo.

Campos: vínculo, tipo, valor, percentual quando couber, descrição, data, situação, etiquetas e observações. Situações mudam com o tipo. O vínculo atual permanece no seletor mesmo se o contato estiver arquivado ou fora do filtro.

Validações: valor não negativo e dentro do teto; percentual entre 0 e 100; data válida no calendário; despesa com descrição; parcela com vencimento; situação compatível com o tipo; escritório sem vínculo só aceita despesa.

Fluxo: Novo lançamento, clique na linha para editar, exclusão com confirmação. A edição parte do registro original e altera só os campos do formulário. Valores entram em centavos inteiros; o estado grava o texto decimal de reais e continua lendo o número antigo. Valor ilegível aparece como tal, nunca como zero.

Permissões: `finance.read` para ver; `finance.write` para criar, editar e excluir. Sem `finance.read`, o servidor omite o financeiro na leitura. Sem `finance.write`, a gravação financeira é recusada. A tela não substitui essa regra. Lançamento particular segue o mesmo critério no topo e no aninhado: o dono vê; outra pessoa com leitura financeira não vê, não altera e não apaga o item oculto ao salvar o processo ou o contato.

No atrium-rust, o núcleo já valida `officeExpenses`, `expenses`, `feeInstallments` e `receipts`. A projeção já esconde o financeiro sem permissão. Faltava a tela.

## O que esta entrega faz

- Contatos e Processos passam a criar, editar e excluir (contato com vínculo é arquivado).
- Financeiro entra na navegação, com lista, formulário e exclusão.
- A gravação reutiliza `POST /api/state`, CSRF e `If-Match`. Falha de gravação mantém o formulário e o texto. Conflito 409 mostra a versão atual e não sobrescreve.
- Formulários usam os componentes atuais da interface Rust. A lista financeira não replica gráficos, indicadores nem importação: isso ficou de fora de propósito.
- Consulta de CPF/CNPJ, revisão de duplicatas, preenchimento assistido e recorrências também ficaram de fora.

## Fora desta conferência

Não foram lidos dados nem credenciais de outro projeto. Nenhum dado real entra neste repositório.
