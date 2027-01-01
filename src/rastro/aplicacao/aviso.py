"""Quando um candidato merece aviso, e não só um lugar na lista.

O ranking sempre tem um primeiro colocado, mesmo num projeto sem nenhuma
variante. Para avisar sem alguém lendo, a regra pede duas coisas: o candidato se
parece com a falha em termos absolutos, e está mais perto da falha do que da
correção. A semelhança mínima vem da medição em docs/operacao.md.
"""

from rastro.aplicacao.caracteristicas import NOMES, CandidatoAnalisado, SementeAnalisada, vetor

SEMELHANCA_MINIMA = 0.6

_FALHA = NOMES.index("sim_vulneravel")
_CORRIGIDO = NOMES.index("sim_corrigido")


def semelhanca_de_aviso(semente: SementeAnalisada, candidato: CandidatoAnalisado) -> float:
    """A semelhança com a falha, ou zero se o candidato está mais perto da correção."""
    x = vetor(semente, candidato)
    return x[_FALHA] if x[_FALHA] > x[_CORRIGIDO] else 0.0


def merece_aviso(
    semente: SementeAnalisada, candidato: CandidatoAnalisado, minima: float = SEMELHANCA_MINIMA
) -> bool:
    return semelhanca_de_aviso(semente, candidato) >= minima
