"""De um commit de correção para as sementes: uma por função que ele mudou."""

from collections import defaultdict
from collections.abc import Sequence

from rastro.dominio.modelos import Funcao, Semente


def sementes_da_correcao(
    identificador: str, antes: Sequence[Funcao], depois: Sequence[Funcao]
) -> list[Semente]:
    """Casa as funções das duas versões de um arquivo e fica com as que mudaram.

    O nome não basta: Java tem sobrecarga. Dentro do mesmo nome, as versões
    idênticas saem primeiro e as que sobram são casadas na ordem do arquivo. Se
    sobra quantidade diferente dos dois lados, a função foi criada ou apagada, e
    casar seria adivinhar.
    """
    por_nome_antes, por_nome_depois = _por_nome(antes), _por_nome(depois)
    sementes = []
    for nome, versoes_antigas in por_nome_antes.items():
        versoes_novas = list(por_nome_depois.get(nome, ()))
        mudaram = []
        for antiga in versoes_antigas:
            igual = next((n for n in versoes_novas if n.codigo == antiga.codigo), None)
            if igual is None:
                mudaram.append(antiga)
            else:
                versoes_novas.remove(igual)
        if len(mudaram) != len(versoes_novas):
            continue
        for antiga, nova in zip(mudaram, versoes_novas, strict=True):
            sementes.append(
                Semente(f"{identificador}:{nome}", antiga.linguagem, antiga.codigo, nova.codigo)
            )
    return sementes


def _por_nome(funcoes: Sequence[Funcao]) -> dict[str, list[Funcao]]:
    agrupadas: dict[str, list[Funcao]] = defaultdict(list)
    for funcao in funcoes:
        agrupadas[funcao.nome].append(funcao)
    return agrupadas
