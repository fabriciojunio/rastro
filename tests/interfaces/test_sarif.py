from typing import Any

from rastro.dominio.modelos import Funcao, Linguagem
from rastro.interfaces.sarif import Achado, relatorio

CODIGO = "void a() {\n  x();\n}"


def _resultado(caminho: str = "A.java", linha: int = 7, correcao: bool = False) -> dict[str, Any]:
    funcao = Funcao("a", Linguagem.JAVA, caminho, linha, CODIGO)
    resultado: dict[str, Any] = relatorio(["CVE-1"], [Achado("CVE-1", funcao, 0.8, correcao)])[
        "runs"
    ][0]["results"][0]
    return resultado


def test_variante_e_aviso_e_corrigido_e_nota() -> None:
    assert _resultado()["level"] == "warning"
    assert "semelhança 0.80" in _resultado()["message"]["text"]
    assert _resultado(correcao=True)["level"] == "note"
    assert "contorno" in _resultado(correcao=True)["message"]["text"]


def test_regiao_cobre_a_funcao_inteira() -> None:
    assert _resultado()["locations"][0]["physicalLocation"]["region"] == {
        "startLine": 7,
        "endLine": 9,
    }


def test_endereco_usa_barra_normal_e_e_codificado() -> None:
    local = _resultado("código fonte\\A.java")["locations"][0]["physicalLocation"]
    assert local["artifactLocation"]["uri"] == "c%C3%B3digo%20fonte/A.java"


def test_impressao_nao_muda_quando_a_funcao_desce_no_arquivo() -> None:
    assert _resultado(linha=7)["partialFingerprints"] == _resultado(linha=90)["partialFingerprints"]


def test_uma_regra_por_semente_mesmo_sem_achado() -> None:
    execucao = relatorio(["CVE-1", "CVE-2", "CVE-1"], [])["runs"][0]
    assert [r["id"] for r in execucao["tool"]["driver"]["rules"]] == ["CVE-1", "CVE-2"]
    assert execucao["results"] == []
