from pathlib import Path

import pytest

from rastro.avaliacao.experimento import ConfiguracaoDasTarefas, Escopo, Tarefa, montar_tarefas
from rastro.avaliacao.metricas import Rotulo
from rastro.avaliacao.operacao import (
    CORTES,
    PontoDeOperacao,
    Taxa,
    curva_de_operacao,
    dividir_por_grupo,
    escolher_corte,
    medir_operacao,
)
from rastro.infraestrutura.arvore import AnalisadorDeCodigo
from rastro.infraestrutura.juliet import ler_casos


@pytest.fixture(scope="module")
def tarefas(juliet_da_sessao: Path) -> list[Tarefa]:
    analisador = AnalisadorDeCodigo()
    return montar_tarefas(
        list(ler_casos(juliet_da_sessao, analisador)),
        analisador,
        ConfiguracaoDasTarefas(escopo=Escopo.CWE, outros_por_tarefa=10),
    )


def _ponto(corte: float, alarme: float) -> PontoDeOperacao:
    zero = Taxa(0.0, 0.0, 0.0)
    return PontoDeOperacao(corte, zero, zero, Taxa(alarme / 2, 0.0, alarme))


def test_cada_taxa_conta_so_o_seu_rotulo(tarefas: list[Tarefa]) -> None:
    """Uma medida que dá 1 só à variante precisa passar 100%, 0% e 0%."""
    variantes = {
        id(c)
        for t in tarefas
        for c, r in zip(t.candidatos, t.rotulos, strict=True)
        if r is Rotulo.VARIANTE
    }
    tarefa = tarefas[0]
    ponto = curva_de_operacao([tarefa], lambda _, c: float(id(c) in variantes), [0.5])[0]
    assert (ponto.variantes.media, ponto.corrigidos.media) == (1.0, 0.0)


def test_subir_o_corte_nunca_deixa_passar_mais(tarefas: list[Tarefa]) -> None:
    curva = medir_operacao(tarefas)["medidas"]["regra_de_aviso"]["curva_completa"]
    for classe in ("variantes", "corrigidos", "outros"):
        medias = [p[classe]["media"] for p in curva]
        assert medias == sorted(medias, reverse=True)
    assert [p["corte"] for p in curva] == list(CORTES)


def test_intervalo_contem_a_media(tarefas: list[Tarefa]) -> None:
    for ponto in curva_de_operacao(tarefas, lambda _, c: len(c.funcao.codigo) % 7 / 7):
        for taxa in (ponto.variantes, ponto.corrigidos, ponto.outros):
            assert taxa.inferior <= taxa.media <= taxa.superior


def test_escolhe_o_menor_corte_pelo_pior_lado_do_intervalo() -> None:
    curva = [_ponto(0.1, 0.05), _ponto(0.2, 0.01), _ponto(0.3, 0.0)]
    escolhido = escolher_corte(curva)
    assert escolhido is not None
    assert escolhido.corte == 0.2
    # A média do primeiro ponto é 2,5%; com alarme de 3% ela caberia, o intervalo não.
    assert escolher_corte(curva, 0.03) == escolhido
    assert escolher_corte([_ponto(0.1, 0.5)]) is None


def test_nenhuma_cwe_escolhe_e_confere_o_corte(tarefas: list[Tarefa]) -> None:
    escolha, conferencia = dividir_por_grupo(tarefas)
    assert {t.grupo for t in escolha}.isdisjoint({t.grupo for t in conferencia})
    assert len(escolha) + len(conferencia) == len(tarefas)


def test_entrada_insuficiente_e_recusada(tarefas: list[Tarefa]) -> None:
    with pytest.raises(ValueError, match="sem tarefas"):
        curva_de_operacao([], lambda *_: 0.0)
    with pytest.raises(ValueError, match="duas CWEs"):
        dividir_por_grupo([t for t in tarefas if t.grupo == tarefas[0].grupo])
