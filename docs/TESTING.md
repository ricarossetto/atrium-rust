# Testes e integração contínua

Todos os testes usam dados sintéticos. A suíte padrão não acessa portais judiciais nem a internet.

## Preparação

- Rust estável com `rustfmt`, `clippy` e o alvo `wasm32-unknown-unknown`. O `rust-toolchain.toml` seleciona os três.
- `git`, `bash` e `python3`.
- `openssl`, para os testes que geram certificados sintéticos em diretório temporário.
- `node` e Playwright com Chromium, apenas para o teste em navegador.

## Verificação completa

```bash
bash scripts/ci.sh
```

| Etapa | O que verifica |
|---|---|
| higiene | Segredos, arquivos proibidos e identificadores bloqueados |
| fmt | Formatação |
| clippy | Lints em todos os alvos; aviso é erro |
| test | Testes unitários, de integração e de documentação |
| wasm | Compilação da interface para WebAssembly |

`--fast` pula o WASM. `--no-hygiene` pula a higiene e serve apenas para uso fora de um clone git. O script para na primeira falha e devolve o código dela.

Em máquinas com pouca memória, limite a compilação paralela:

```bash
CARGO_BUILD_JOBS=2 cargo test --workspace --locked
```

## Testes por área

```bash
cargo test -p atrium-core --locked
cargo test -p atrium-security --locked
cargo test -p atrium-storage --locked
cargo test -p atrium-calculos --locked
cargo test -p atrium-judicial --locked
cargo test -p atrium-server --locked
cargo test -p atrium-cli --locked
cargo test -p atrium-installer --locked
cargo test -p atrium-ui --locked
cargo test -p atrium-qa --locked
```

Alguns alvos úteis:

| Comando | Cobertura |
|---|---|
| `cargo test -p atrium-core --test projection_guard` | Privacidade e projeção por usuário |
| `cargo test -p atrium-calculos --test lc142_oracle` | 34 cenários de referência da LC 142 |
| `cargo test -p atrium-judicial --test a1_ber` | Certificados A1 em BER |
| `cargo test -p atrium-server --test soak_fuzz_http` | Requisições hostis e carga sobre TCP real |
| `cargo test -p atrium-server --test updater_integration` | Atualização pelo servidor |
| `cargo test -p atrium-installer --test e2e_upgrade_beta` | Atualização da beta.1 para a beta.2, adulterações e rollback |
| `cargo test -p atrium-installer --test desktop_update` | Updater do desktop: campo aditivo do manifesto, Ed25519, anti-downgrade, feed inválido e SHA-256 do instalador NSIS |
| `cargo test -p atrium-ui --test diretrizes` | Regras permanentes da interface |

Três testes de `atrium-judicial` aparecem como ignorados. Eles são executados em subprocesso por outros testes da mesma suíte.

O `atrium-qa` também oferece fuzz reproduzível e benchmarks, descritos em [`crates/atrium-qa/README.md`](../crates/atrium-qa/README.md).

## Teste em navegador

```bash
bash scripts/run-e2e-browser.sh --out ./out/e2e-browser-result.json
```

O script compila a interface e o servidor, sobe uma instância temporária em `127.0.0.1` com chave descartável e controla o Chromium. Nenhuma resposta HTTP é simulada, a CSP é a do servidor e o acesso externo é bloqueado.

São treze etapas:

1. cadastro inicial, link direto e duas etapas;
2. CNIS, fator previdenciário e memorial;
3. cofre judicial, QR e auditoria;
4. coleta simulada, documentos e busca;
5. criação e lista de backups;
6. confirmação de identidade e retomada da ação;
7. navegação e histórico do navegador;
8. criar, editar e recarregar contato, processo e lançamento financeiro, com reenvio após 409, escolha no mesmo campo e exclusão de processo com parcela e recebimento;
9. logout e limpeza da sessão;
10. dispositivos confiáveis;
11. usuário sem permissão financeira não vê lançamentos, inclusive por requisição direta;
12. lançamento privado aninhado não aparece para outro usuário com leitura financeira;
13. estado da beta.2 com valor de três decimais abre, pede correção e preserva o original.

O teste falha se houver erro de página, violação de CSP, resposta 5xx, requisição externa ou segredo exposto. Ele não baixa nada: se o Playwright não estiver em `node_modules` ou instalado globalmente, informe o caminho em `PLAYWRIGHT_MODULE`.

### UI alternativa Beta (opt-in)

A UI alternativa Beta (`?ui=beta`, default desligado) tem teste de navegador próprio em modo demonstração sintética, sem backend e sem rede externa. Ele cobre UI padrão intacta, tokens F, odômetro, ThemeReveal, Fold, abas, BusyButton, atalho de busca, `prefers-reduced-motion`, alternância por botão/`?ui=padrao`/`localStorage` e 390×844:

```bash
# compile o bundle antes (bash crates/atrium-ui/build-wasm.sh)
PLAYWRIGHT_MODULE=/caminho/para/playwright \
  node scripts/e2e-ui-beta-alt.mjs --dist crates/atrium-ui/dist \
  --out ./out/e2e-ui-beta-alt.json --screenshots ./out/ui-beta-alt
```

Se necessário, aponte o Chromium instalado com `--chromium /caminho/chrome` ou `CHROMIUM_PATH`. O relatório JSON não inclui caminhos internos nem segredos.

## Higiene do repositório

```bash
bash scripts/check-hygiene.sh
```

O script examina os arquivos versionados, no índice e no disco, e falha se encontrar:

- `.env`, chave, certificado ou cabeçalho de chave privada;
- tokens com formato conhecido;
- arquivo acima de 5 MiB, exceto os ícones do desktop;
- diretórios `target/` ou `node_modules/`;
- caminho interno da máquina de desenvolvimento;
- termo vetado no projeto;
- número de processo ou inscrição profissional da lista de bloqueio.

A saída mostra o arquivo, nunca o valor. A lista de bloqueio guarda apenas um prefixo do SHA-256 de cada identificador. Um digest completo de um número curto poderia ser revertido por tentativa. O prefixo corresponde a muitos números, então um valor sintético pode coincidir por acaso; se acontecer, escolha outro.

**A lista não reconhece dados reais novos.** Ela só impede a volta de valores já conhecidos. A revisão continua sendo responsabilidade de quem contribui.

Se um segredo real for detectado, troque a credencial. Removê-lo do último commit não o apaga do histórico.

## Testes dos scripts

```bash
bash scripts/test-ci-scripts.sh
bash desktop/scripts/validate-config.sh
```

O primeiro confere sintaxe, ajuda, argumentos inválidos, cada regra da higiene em um repositório temporário, o template NSIS com as opções de autostart/bandeja e o fluxo de publicação. O segundo valida a configuração do aplicativo desktop (inclusive o template NSIS). O CI também compila e roda os testes puros de `desktop/src-tauri/src/desktop_settings.rs` sem Tauri.

## GitHub Actions

- `ci.yml` testa os scripts e executa `scripts/ci.sh` a cada push na `main` e em pull requests.
- `release-installers.yml` compila os seis alvos CLI, gera o instalador de janela Tauri/NSIS para Windows x64 (`atrium-desktop-windows-x64-setup.exe`) com `atrium-server` e UI WASM embutidos, monta e assina o manifesto e publica os anexos quando uma tag `v*` é enviada. O job desktop não impede a publicação dos seis pacotes CLI se falhar.

`scripts/run-colab-rust-ci.sh` é um auxiliar opcional para executar a mesma verificação em uma sessão do Google Colab já aberta.

## Critérios para integrar uma mudança

- A verificação completa passa.
- Toda correção tem um teste que falhava antes.
- Privacidade e permissão são testadas no servidor, não só na interface.
- Nenhum teste depende de portal, credencial ou dado real.
- Mudanças em formato de dados testam migração, backup e recuperação.

## Lacunas

- O teste em navegador não roda no GitHub Actions.
- As Actions usam tags móveis, ainda não fixadas por SHA.
- O aplicativo desktop é compilado no release apenas para Windows x64; macOS, Linux e Windows ARM64 ainda precisam de jobs e validação em máquinas reais.
- O fuzz usa invariantes e não é guiado por cobertura.

## Credenciais reais

Testes com certificado ou portal real são manuais, somente leitura e feitos fora do repositório. Siga [TEST_ENV.md](TEST_ENV.md). Nunca grave credencial em arquivo versionado, log, captura de tela ou issue.
