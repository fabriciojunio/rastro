# 0006. O aviso automático usa uma regra própria, e não a nota do ranking

Data: 01/01/2027. Situação: aceita.

## Contexto

Para gravar SARIF é preciso dizer quais funções merecem aviso. O caminho curto era cortar pela nota
do ranking, que já existia. Medido na Juliet, com o corte escolhido em metade das CWEs e conferido na
outra metade, ele acha 3,5% das variantes e deixa passar 1,0% das funções sem relação.

## Decisão

O aviso sai quando a função tem semelhança de pelo menos 0,60 com o código vulnerável e está mais
perto dele do que do corrigido. Na mesma conferência, essa regra acha 19,6% das variantes e deixa
passar 0,3% das sem relação.

## Consequências

- O ranking não muda: quem lê a lista continua vendo todas as funções, com ou sem aviso.
- O corte perde quatro em cada cinco variantes. Isso está escrito no README e em
  [operacao.md](../operacao.md), para ninguém ler "sem avisos" como "sem variantes".
- O valor vem do comando `rastro corte`. Mudar as características ou os tokens pede medir de novo.
