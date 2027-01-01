# Quando avisar, e não só listar

O rastro ordena as funções da mais parecida com a falha para a menos parecida. Isso serve a quem lê
a lista. Num fluxo automático ninguém lê: é preciso decidir se aquela função merece um aviso. Toda
lista tem um primeiro colocado, inclusive a de um projeto sem nenhuma variante.

Esta página mostra como o corte foi escolhido, quanto ele acha e quanto erra.

## A nota do ranking não serve de alarme

A primeira ideia era cortar pela nota do ranking, que é a semelhança com o código vulnerável menos
a semelhança com o corrigido. Ela ordena bem (AP 0,556), mas a diferença entre dois números
pequenos também é pequena: uma variante de verdade e uma função qualquer ficam com notas próximas.

A regra que entrou pede duas coisas ao mesmo tempo:

1. a função se parece com a falha em termos absolutos, e
2. está mais perto da falha do que da correção.

## Medição na Juliet

Escopo `cwe`, 870 sementes em 61 CWEs. O corte foi escolhido em 30 CWEs, com a exigência de que o
lado ruim do intervalo de 95% não passe de um aviso falso a cada cem funções sem relação, e
conferido nas outras 31, que não participaram da escolha:

| Critério | Corte | Variantes achadas | Já corrigidas que passam | Sem relação que passam |
|---|---|---|---|---|
| Nota do ranking | 0,35 | 3,5% [0,7; 7,0] | 0,0% [0,0; 0,0] | 1,0% [0,1; 2,1] |
| **Regra de aviso** | **0,60** | **19,6% [11,1; 29,2]** | **1,6% [0,0; 4,6]** | **0,3% [0,1; 0,6]** |

![O que passa de cada corte](figuras/fig7-operacao.png)

O intervalo reamostra as CWEs, e não as sementes, porque sementes da mesma CWE são parecidas entre
si. As taxas são por classe e não dependem de quantas variantes existem na amostra. A precisão
dependeria, e a proporção da Juliet não é a de um projeto de verdade, então ela não é informada.

**O corte perde quatro em cada cinco variantes.** Ele existe para avisar pouco e com motivo. Quem
investiga uma falha deve ler a lista, e não esperar o aviso.

## Em código de verdade

A Juliet é sintética. Para ver o comportamento fora dela, rodei o `rastro correcao` a partir de cada
commit de correção (`fix(`) que mexeu em Java ou PHP em cinco projetos meus, contra o código atual
de cada um, em 01/01/2027:

| Projeto | Commits | Funções que eles mudaram | Funções no projeto | Avisos |
|---|---|---|---|---|
| vitrine-bauru (Java) | 6 | 13 | 1.328 | 7 |
| feira-do-comando (Java) | 7 | 7 | 618 | 2 |
| alicerce (Java) | 2 | 2 | 112 | 0 |
| brecha (Java) | 1 | 0 | | 0 |
| KoraCRM (PHP) | 7 | 21 | 169 | 14 |

São 23 avisos em 25.363 comparações, 0,09%. Li os 23. **Um era defeito de verdade, que ninguém tinha
visto:** na feira-do-comando, um commit de novembro corrigiu o serviço de estoque, que respondia 500
quando o item não existia. O serviço de pagamentos tinha a mesma função, com o mesmo defeito, e
ficou para trás.

```
$ rastro correcao a505832 --repositorio feira-do-comando --top 3
2 funções mudadas em a5058323dbe4; 618 funções analisadas com jaccard_menos_correcao.

servico-estoque/.../EstoqueController.java:consultar
  1.  0.1673  servico-pagamentos/.../CobrancaController.java:45  consultar  <- muito parecida com a falha
  2.  0.0601  servico-pedidos/.../PedidoController.java:76  consultar
```

A correção, com o teste que falhava antes, está no commit
[`26f7039`](https://github.com/fabriciojunio/feira-do-comando/commit/26f7039). Não era
vulnerabilidade, era erro de tratamento. O mecanismo é o mesmo: a correção fechou um ponto e a cópia
continuou aberta.

Os outros 22 são funções parecidas que não precisavam da mudança ou que já a tinham. No KoraCRM, por exemplo, a correção
impediu editar tarefa de um titular anonimizado, e o rastro apontou `concluir` e `delete`, que seguem
sem a checagem. Elas não gravam dado pessoal, então está certo.

## O que o aviso não pega

Nos dois casos públicos do projeto, PHP e Spring, **o aviso não dispara**. A segunda falha não era
cópia da primeira: estava no lugar já corrigido, por um caminho novo, ou numa função diferente. Quem
mostra esses lugares são as duas listas do comando: a variante do Spring em 3º de 17 no ranking, e o
`main` do PHP e o construtor do Spring na lista de contornos.

## Reproduzir

```bash
rastro corte --juliet dados/juliet-java-1.3.zip --saida docs/dados/operacao.json
python -m rastro.avaliacao.figuras
```

Leva poucos minutos num notebook comum.
