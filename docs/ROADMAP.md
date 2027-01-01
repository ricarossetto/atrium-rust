# Próximos passos

Esta lista mostra a direção do projeto depois da `0.1.0-beta.6`. A ordem reflete prioridade e dependência, não prazo. O que já está pronto aparece no [CHANGELOG](../CHANGELOG.md) e na [matriz de paridade](PARITY.md).

## Antes da versão estável

1. **Atualização automática completa.** Desktop Windows x64, CLI e servidor já descobrem a beta mais recente pela API de releases do GitHub (estável em `releases/latest`) e verificam Ed25519 antes de baixar; faltam updater para macOS/Linux/ARM64 e, para resiliência, um endpoint/mirror próprio de feed beta que não dependa da API pública nem de seus limites de requisição.
2. **Assinatura do sistema operacional.** Authenticode no Windows e notarização no macOS.
3. **Cadeia de publicação.** Fixar as GitHub Actions por SHA e exigir aprovação manual para usar a chave de assinatura.
4. **Teste em navegador no GitHub Actions.** Hoje ele roda localmente.
5. **Validação ao vivo de TJRS e DJEN** a partir do Brasil, somente leitura.

## Recursos

- Envio de e-mail para redefinição de senha.
- Instaladores do aplicativo desktop em macOS, Linux e Windows ARM64 (Windows x64 já é gerado no release).
- Mais de um workspace por sessão.
- Acesso real a PJe e Domicílio com componente local.
- OCR opcional para PDFs escaneados e os métodos restantes da Fábrica de Cálculos.
- Recursos do Senda original ainda não portados: IA, e-mail, Google e INPI.

## Qualidade

- Fuzz guiado por cobertura.
- Medição estatística de desempenho.
- Persistência do cofre judicial unificada em `atrium-storage`.

## O que não vai mudar

- Consultas judiciais continuam somente leitura.
- Nenhum prazo será deduzido automaticamente de texto.
- Dados reais não entram no repositório nem nos testes.

Para sugerir algo, abra uma issue com dados sintéticos, conforme [CONTRIBUTING.md](../CONTRIBUTING.md).
