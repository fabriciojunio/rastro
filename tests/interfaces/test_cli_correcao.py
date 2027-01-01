import json
import os
import subprocess
from pathlib import Path

import pytest

from rastro.avaliacao import operacao
from rastro.interfaces import cli
from rastro.interfaces.cli import principal

FALHA = """void buscar(String nome) {
    Statement s = conexao.createStatement();
    s.execute("select * from t where n='" + nome + "'");
  }"""
CORRECAO = """void buscar(String nome) {
    PreparedStatement s = conexao.prepareStatement("select * from t where n=?");
    s.setString(1, nome);
    s.execute();
  }"""
COPIA = FALHA.replace("buscar", "listar").replace("nome", "apelido")


def _git(pasta: Path, *argumentos: str) -> str:
    identidade = {
        f"GIT_{papel}_{campo}": valor
        for papel in ("AUTHOR", "COMMITTER")
        for campo, valor in (("NAME", "Teste"), ("EMAIL", "teste@example.com"))
    }
    comando = ["git", "-C", str(pasta), *argumentos]
    return subprocess.run(  # noqa: S603
        comando,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **identidade, "GIT_CONFIG_GLOBAL": os.devnull},
    ).stdout.strip()


@pytest.fixture
def repositorio(tmp_path: Path) -> Path:
    """A falha foi corrigida em Busca.java; a cópia em Lista.java ficou para trás."""
    pasta = tmp_path / "repo"
    pasta.mkdir()
    _git(pasta, "init", "-q")
    (pasta / "Busca.java").write_text(f"class Busca {{\n  {FALHA}\n}}", encoding="utf-8")
    (pasta / "Lista.java").write_text(f"class Lista {{\n  {COPIA}\n}}", encoding="utf-8")
    (pasta / "leia.md").write_text("um", encoding="utf-8")
    _git(pasta, "add", "-A")
    _git(pasta, "commit", "-q", "-m", "um")
    (pasta / "Busca.java").write_text(f"class Busca {{\n  {CORRECAO}\n}}", encoding="utf-8")
    (pasta / "leia.md").write_text("dois", encoding="utf-8")
    _git(pasta, "commit", "-q", "-am", "corrige")
    return pasta


def test_acha_a_copia_que_a_correcao_esqueceu(
    repositorio: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sarif = tmp_path / "saida" / "rastro.sarif"
    argumentos = ["correcao", "HEAD", "--repositorio", str(repositorio), "--id", "CVE-X"]
    assert principal([*argumentos, "--json", "--sarif", str(sarif)]) == 0
    saida = json.loads(capsys.readouterr().out)
    assert saida["commit"] == _git(repositorio, "rev-parse", "HEAD")
    (semente,) = saida["sementes"]
    assert semente["semente"] == "CVE-X:Busca.java:buscar"
    assert [(a["arquivo"], a["funcao"]) for a in semente["avisos"]] == [("Lista.java", "listar")]
    assert [c["funcao"] for c in semente["contornos"]] == ["buscar"]
    resultados = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert [r["level"] for r in resultados] == ["warning", "note"]


def test_saida_em_texto_marca_o_aviso(
    repositorio: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert principal(["correcao", "HEAD", "--repositorio", str(repositorio)]) == 0
    linhas = capsys.readouterr().out.splitlines()
    assert linhas[0].startswith("1 funções mudadas em")
    marcadas = [linha for linha in linhas if "muito parecida com a falha" in linha]
    assert len(marcadas) == 1
    assert "listar" in marcadas[0]


def test_arquivo_sarif_sai_tambem_de_variantes(repositorio: Path, tmp_path: Path) -> None:
    falha, correcao, sarif = (tmp_path / nome for nome in ("a.java", "b.java", "c.sarif"))
    falha.write_text(FALHA, encoding="utf-8")
    correcao.write_text(CORRECAO, encoding="utf-8")
    argumentos = ["variantes", "--id", "X", "--vulneravel", str(falha), "--corrigido"]
    argumentos += [str(correcao), "--alvo", str(repositorio), "--sarif", str(sarif)]
    assert principal(argumentos) == 0
    resultados = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert [r["level"] for r in resultados] == ["warning", "note"]


def test_alvo_pode_ser_outra_pasta(
    repositorio: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    alvo = tmp_path / "outro"
    alvo.mkdir()
    (alvo / "Outro.java").write_text(f"class Outro {{ {COPIA} }}", encoding="utf-8")
    argumentos = ["correcao", "HEAD", "--repositorio", str(repositorio), "--alvo", str(alvo)]
    assert principal([*argumentos, "--json"]) == 0
    saida = json.loads(capsys.readouterr().out)
    assert saida["funcoes_analisadas"] == 1
    assert saida["sementes"][0]["avisos"][0]["arquivo"] == "Outro.java"


@pytest.mark.parametrize("motivo", ["sem código", "arquivo grande"])
def test_commit_sem_funcao_para_comparar(
    repositorio: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    motivo: str,
) -> None:
    if motivo == "sem código":
        (repositorio / "leia.md").write_text("três", encoding="utf-8")
        _git(repositorio, "commit", "-q", "-am", "só texto")
    else:
        monkeypatch.setattr(cli, "TAMANHO_MAXIMO_DE_ARQUIVO", 10)
    assert principal(["correcao", "HEAD", "--repositorio", str(repositorio)]) == 2
    assert "não muda nenhuma função" in capsys.readouterr().err


def test_corte_grava_a_medicao(
    tmp_path: Path, juliet: tuple[Path, str], capsys: pytest.CaptureFixture[str]
) -> None:
    zip_juliet, sha256 = juliet
    saida = tmp_path / "r" / "operacao.json"
    argumentos = ["corte", "--juliet", str(zip_juliet), "--sha256", sha256, "--saida", str(saida)]
    assert principal(argumentos) == 0
    relatorio = json.loads(saida.read_text(encoding="utf-8"))
    assert set(relatorio["medidas"]) == {"nota_do_ranking", "regra_de_aviso"}
    assert "regra_de_aviso:" in capsys.readouterr().out


def test_corte_diz_quando_nenhum_cabe(
    tmp_path: Path,
    juliet: tuple[Path, str],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(operacao, "MEDIDAS", {"tudo_passa": lambda *_: 1.0})
    zip_juliet, sha256 = juliet
    saida = str(tmp_path / "o.json")
    argumentos = ["corte", "--juliet", str(zip_juliet), "--sha256", sha256, "--saida", saida]
    assert principal(argumentos) == 0
    assert "tudo_passa: nenhum corte cabe" in capsys.readouterr().out


def test_corte_sem_juliet_e_recusado(tmp_path: Path) -> None:
    assert principal(["corte", "--juliet", str(tmp_path / "nao.zip")]) == 2
