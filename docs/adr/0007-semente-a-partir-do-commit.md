# 0007. A semente pode sair do commit da correção, lido com o próprio git

Data: 01/01/2027. Situação: aceita.

## Contexto

Separar à mão o arquivo vulnerável e o corrigido é o passo mais chato do uso diário, e a informação
já está no commit. Ler o repositório exige chamar o git ou usar uma biblioteca.

## Decisão

O `rastro correcao` chama o git instalado, por `subprocess` com lista de argumentos e sem shell, e só
com comandos que devolvem o conteúdo gravado: `rev-parse`, `diff-tree` e `cat-file`. Comandos de
exibição, como `git show` e `git diff`, ficam de fora, porque aplicam conversor de texto e ferramenta
de diff que o repositório pode ter configurado, e isso roda programa de terceiros.

Cada função que mudou vira uma semente. Função criada ou apagada no commit não entra: falta um dos
dois lados, e casar pelo nome seria adivinhar.

## Consequências

- Nenhuma dependência nova.
- Arquivo renomeado no mesmo commit não é analisado.
- Um commit que só cria arquivos não tem versão vulnerável, e o comando diz isso e sai com erro.
