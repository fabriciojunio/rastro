"""Saída em SARIF 2.1.0, o formato que o GitHub e os editores leem.

Cada semente vira uma regra, e cada candidato que merece aviso vira um
resultado. O nível é ``warning`` para a variante provável e ``note`` para o
lugar que recebeu a correção: nenhum dos dois é falha confirmada.
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from rastro import __version__
from rastro.dominio.modelos import Funcao

ESQUEMA = "https://json.schemastore.org/sarif-2.1.0.json"


@dataclass(frozen=True, slots=True)
class Achado:
    semente: str
    funcao: Funcao
    semelhanca: float
    recebeu_a_correcao: bool


def relatorio(sementes: Sequence[str], achados: Sequence[Achado]) -> dict[str, Any]:
    regras = list(dict.fromkeys(sementes))
    return {
        "$schema": ESQUEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rastro",
                        "version": __version__,
                        "informationUri": "https://github.com/fabriciojunio/rastro",
                        "rules": [_regra(s) for s in regras],
                    }
                },
                "results": [_resultado(a, regras.index(a.semente)) for a in achados],
            }
        ],
    }


def _regra(semente: str) -> dict[str, Any]:
    return {
        "id": semente,
        "shortDescription": {"text": f"Possível variante de {semente}"},
        "help": {
            "text": (
                "A função se parece com o código que tinha a falha. Compare com o commit da "
                "correção e confirme à mão antes de tratar como vulnerabilidade."
            )
        },
    }


def _resultado(achado: Achado, indice: int) -> dict[str, Any]:
    funcao = achado.funcao
    texto = (
        f"{funcao.nome} recebeu a mesma correção de {achado.semente}; confira se há contorno."
        if achado.recebeu_a_correcao
        else (
            f"{funcao.nome} se parece com a falha de {achado.semente} "
            f"(semelhança {achado.semelhanca:.2f}) e está mais perto dela do que da correção."
        )
    )
    caminho = funcao.caminho.replace("\\", "/")
    # Sem a linha: a impressão precisa sobreviver a uma edição acima da função.
    impressao = hashlib.sha256(f"{achado.semente}\0{caminho}\0{funcao.codigo}".encode())
    return {
        "ruleId": achado.semente,
        "ruleIndex": indice,
        "level": "note" if achado.recebeu_a_correcao else "warning",
        "message": {"text": texto},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(caminho)},
                    "region": {
                        "startLine": funcao.linha,
                        "endLine": funcao.linha + funcao.codigo.count("\n"),
                    },
                }
            }
        ],
        "partialFingerprints": {"rastro/v1": impressao.hexdigest()},
    }
