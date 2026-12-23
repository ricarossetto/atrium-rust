# Como contribuir

Contribuições são bem-vindas: correções, testes, documentação e relatos de erro. Para vulnerabilidades, siga [SECURITY.md](SECURITY.md) e não abra issue pública.

## Regra obrigatória: somente dados sintéticos

Nunca inclua dados reais em código, teste, fixture, issue, pull request, captura de tela ou log. Isso vale para:

- números de processo, nomes de partes, CPF, CNPJ, telefone e e-mail;
- inscrição na OAB, inclusive a sua;
- certificados, senhas, segredos TOTP, tokens e chaves;
- backups, documentos e exportações do CNIS;
- caminhos da sua máquina.

Use valores claramente fictícios:

| Dado | Exemplo |
|---|---|
| Pessoa | `Advogada Teste`, `Cliente Teste` |
| E-mail | `teste@example.test` |
| OAB | `OAB/RS 000000` |
| Processo | `0000101-11.2026.8.21.0001` |

Dado público também é dado real: um processo que aparece no diário oficial não pode virar fixture. Testes que consultam serviços externos devem ler os parâmetros de variáveis de ambiente e ficar fora da suíte padrão.

Se você enviou um dado real por engano, avise em `contato@atrium.adv.br`. Apagar em um novo commit não o remove do histórico.

## Preparar o ambiente

- Rust estável; o `rust-toolchain.toml` seleciona `rustfmt`, `clippy` e o alvo WASM.
- `git`, `bash`, `python3` e `openssl` no `PATH`.
- Para o teste em navegador, `node` e Playwright com Chromium já instalados.

## Antes de abrir o pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check -p atrium-ui --target wasm32-unknown-unknown --locked
bash scripts/check-hygiene.sh
bash scripts/test-ci-scripts.sh
```

`bash scripts/ci.sh` executa os cinco primeiros. Em máquinas com pouca memória, use `CARGO_BUILD_JOBS=2`. Veja mais em [docs/TESTING.md](docs/TESTING.md).

## Padrões de código

- **Sem `unsafe`.** O workspace usa `unsafe_code = "forbid"`. A única exceção é o controle de processos do aplicativo desktop, fora do workspace.
- **Sem `.unwrap()` ou `.expect()` em produção.** Trate o erro com um tipo próprio. Em testes, é permitido.
- **Falhar fechado.** Na dúvida sobre permissão, assinatura ou integridade, recuse.
- **O servidor decide.** Permissão, privacidade e prazo não podem depender da interface.
- **Sem inferência de prazo** a partir de texto e sem ação que altere estado em portal judicial.
- **Dependências:** evite novas crates. Se for necessário, explique o motivo e a licença, prefira Rust puro e atualize o `NOTICE.md`.
- **Idioma:** telas, mensagens e documentação em português do Brasil, em linguagem direta.
- Toda correção de erro vem com um teste que falhava antes dela.

## Pull requests

1. Para mudanças grandes, abra uma issue antes e combine a abordagem.
2. Faça commits pequenos, com mensagem que explique o motivo.
3. Descreva o que mudou, como testou e o que ficou de fora.
4. Atualize a documentação e o [CHANGELOG.md](CHANGELOG.md) quando a mudança afetar quem usa.

## Licença das contribuições

Ao enviar uma contribuição, você declara que tem o direito de fazê-lo e concorda em licenciá-la sob os termos do arquivo [LICENSE](LICENSE) (FSL-1.1 — ATRIUM Senda Edition). Isso inclui a restrição a uso concorrente. Não envie código de terceiros sem indicar a origem e a licença.
