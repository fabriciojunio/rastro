"""Ponto de operação: a partir de que semelhança vale a pena avisar.

O ranking serve a quem lê a lista de cima para baixo. Um aviso automático, no
CI por exemplo, não tem leitor: precisa de um corte, e aqui ele sai de medição.

As três taxas são por classe (das variantes, quantas passam; dos corrigidos,
quantos passam; dos sem relação, quantos passam), e por isso não dependem da
proporção de variantes da amostra, que na Juliet é muito maior que num projeto
de verdade. A precisão dependeria, e não é informada.

O corte é escolhido em metade das CWEs e conferido na outra metade: escolher e
medir no mesmo lugar daria um número melhor do que o real.
"""

import random
import statistics
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from rastro.aplicacao.aviso import semelhanca_de_aviso
from rastro.aplicacao.caracteristicas import CandidatoAnalisado, SementeAnalisada
from rastro.aplicacao.pontuadores import JaccardMenosCorrecao
from rastro.avaliacao.experimento import Tarefa
from rastro.avaliacao.metricas import Rotulo

CORTES = tuple(round(0.05 * i, 2) for i in range(1, 19))
ALARME_ACEITO = 0.01
"""Um aviso falso a cada cem funções sem relação com a falha."""
_REAMOSTRAS = 2000

Medida = Callable[[SementeAnalisada, CandidatoAnalisado], float]


def _nota_do_ranking(semente: SementeAnalisada, candidato: CandidatoAnalisado) -> float:
    return JaccardMenosCorrecao().pontuar(semente, [candidato])[0]


MEDIDAS: dict[str, Medida] = {
    "nota_do_ranking": _nota_do_ranking,
    "regra_de_aviso": semelhanca_de_aviso,
}


@dataclass(frozen=True, slots=True)
class Taxa:
    media: float
    inferior: float
    superior: float


@dataclass(frozen=True, slots=True)
class PontoDeOperacao:
    corte: float
    variantes: Taxa
    corrigidos: Taxa
    outros: Taxa


def _taxas_por_grupo(
    tarefas: Sequence[Tarefa], valores: Sequence[Sequence[float]], rotulo: Rotulo, corte: float
) -> dict[str, float]:
    """Por CWE: a média, entre as sementes, da fração de candidatos do rótulo que passa."""
    por_grupo: dict[str, list[float]] = defaultdict(list)
    for tarefa, da_tarefa in zip(tarefas, valores, strict=True):
        passou = [
            valor >= corte
            for valor, r in zip(da_tarefa, tarefa.rotulos, strict=True)
            if r is rotulo
        ]
        if passou:
            por_grupo[tarefa.grupo].append(sum(passou) / len(passou))
    return {grupo: statistics.fmean(fracoes) for grupo, fracoes in por_grupo.items()}


def _com_intervalo(por_grupo: Mapping[str, float], sorteio: random.Random) -> Taxa:
    """Média entre CWEs com IC 95%. Reamostra a CWE: sementes da mesma CWE são parecidas."""
    valores = [por_grupo[g] for g in sorted(por_grupo)]
    if not valores:
        return Taxa(0.0, 0.0, 0.0)
    medias = sorted(
        statistics.fmean(sorteio.choices(valores, k=len(valores))) for _ in range(_REAMOSTRAS)
    )
    return Taxa(
        statistics.fmean(valores),
        medias[int(0.025 * _REAMOSTRAS)],
        medias[int(0.975 * _REAMOSTRAS) - 1],
    )


def curva_de_operacao(
    tarefas: Sequence[Tarefa],
    medida: Medida,
    cortes: Sequence[float] = CORTES,
    semente_aleatoria: int = 42,
) -> list[PontoDeOperacao]:
    """O que passa de cada corte."""
    if not tarefas:
        raise ValueError("sem tarefas não há o que medir")
    valores = [[medida(t.semente, c) for c in t.candidatos] for t in tarefas]
    sorteio = random.Random(semente_aleatoria)
    return [
        PontoDeOperacao(
            corte,
            *(
                _com_intervalo(_taxas_por_grupo(tarefas, valores, rotulo, corte), sorteio)
                for rotulo in (Rotulo.VARIANTE, Rotulo.CORRIGIDO, Rotulo.OUTRO)
            ),
        )
        for corte in cortes
    ]


def escolher_corte(
    curva: Sequence[PontoDeOperacao], alarme_aceito: float = ALARME_ACEITO
) -> PontoDeOperacao | None:
    """O menor corte em que o alarme falso cabe no aceito, pelo pior lado do intervalo."""
    return next((p for p in curva if p.outros.superior <= alarme_aceito), None)


def dividir_por_grupo(
    tarefas: Sequence[Tarefa], semente_aleatoria: int = 42
) -> tuple[list[Tarefa], list[Tarefa]]:
    """Metade das CWEs para escolher o corte, metade para conferir."""
    grupos = sorted({t.grupo for t in tarefas})
    if len(grupos) < 2:
        raise ValueError("a divisão por CWE precisa de pelo menos duas CWEs")
    random.Random(semente_aleatoria).shuffle(grupos)
    escolha = set(grupos[: len(grupos) // 2])
    return (
        [t for t in tarefas if t.grupo in escolha],
        [t for t in tarefas if t.grupo not in escolha],
    )


def medir_operacao(tarefas: Sequence[Tarefa], semente_aleatoria: int = 42) -> dict[str, Any]:
    """Para cada medida: o corte escolhido numa metade das CWEs e o resultado dele na outra."""
    escolha, conferencia = dividir_por_grupo(tarefas, semente_aleatoria)
    relatorio: dict[str, Any] = {
        "alarme_aceito": ALARME_ACEITO,
        "cwes_da_escolha": len({t.grupo for t in escolha}),
        "cwes_da_conferencia": len({t.grupo for t in conferencia}),
        "tarefas": len(tarefas),
        "medidas": {},
    }
    for nome, medida in MEDIDAS.items():
        ponto = escolher_corte(
            curva_de_operacao(escolha, medida, semente_aleatoria=semente_aleatoria)
        )
        conferido = (
            curva_de_operacao(conferencia, medida, [ponto.corte], semente_aleatoria)[0]
            if ponto
            else None
        )
        relatorio["medidas"][nome] = {
            "na_escolha": asdict(ponto) if ponto else None,
            "na_conferencia": asdict(conferido) if conferido else None,
            "curva_completa": [
                asdict(p)
                for p in curva_de_operacao(tarefas, medida, semente_aleatoria=semente_aleatoria)
            ],
        }
    return relatorio
