# Changelog

Mudanças relevantes do rastro. Formato baseado em
[Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento
[SemVer](https://semver.org/lang/pt-BR/).

## [Não lançado]

## [1.0.0] - 2027-01-01

Primeira versão publicada.

### Adicionado

- Comando `correcao`: as sementes saem do commit que corrigiu a falha, uma por função mudada.
- Saída em SARIF 2.1.0, com `--sarif`, para a aba de segurança do GitHub e para editores.
- Regra de aviso, com o corte escolhido em metade das CWEs da Juliet e conferido na outra metade.
- Comando `corte`, que refaz essa medição, e a figura do ponto de operação.
- Medição em cinco projetos reais, com um defeito encontrado e corrigido.
- Licença MIT.
- Análise de código com tree-sitter para Java, PHP e C, com tokens abstraídos no estilo do VUDDY.
- Assinatura da correção: o que a correção removeu e o que acrescentou.
- Nove características do par semente e candidato, três baselines e o modelo de gradient boosting.
- Experimento sobre a Juliet Java 1.3 com validação cruzada por CWE, bootstrap e Wilcoxon.
- Casos reais reproduzíveis: PHP (CVE-2012-1823 e CVE-2024-4577) e Spring (CVE-2010-1622 e
  CVE-2022-22965).
- Lista de lugares que receberam a correção, onde procurar contorno.
- Comandos `variantes`, `experimento` e `caso`.
- CI com lint, tipos, testes, gitleaks, OSV-Scanner, Semgrep, o experimento e a medição de custo.

### Corrigido

- O tree-sitter 0.26.0 derrubava o processo em análises seguidas; fixado na 0.25.
- O download da Juliet recebia 403 do NIST SARD com o agente padrão do Python.
- O experimento na CI saía verde sem rodar, porque o `tee` escondia a falha.
