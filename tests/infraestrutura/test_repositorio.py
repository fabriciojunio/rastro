import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from rastro.infraestrutura.download import ErroDeUso
from rastro.infraestrutura.repositorio import Repositorio

Git = Callable[..., str]


@pytest.fixture
def git(tmp_path: Path) -> Git:
    """Um repositório vazio e uma função que roda o git nele, sem a configuração da máquina."""
    pasta = tmp_path / "repo"
    pasta.mkdir()
    ambiente = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Teste",
        "GIT_AUTHOR_EMAIL": "teste@example.com",
        "GIT_COMMITTER_NAME": "Teste",
        "GIT_COMMITTER_EMAIL": "teste@example.com",
    }

    def rodar(*argumentos: str) -> str:
        comando = ["git", "-C", str(pasta), *argumentos]
        return subprocess.run(  # noqa: S603
            comando, check=True, capture_output=True, text=True, env=ambiente
        ).stdout.strip()

    rodar("init", "-q")
    return rodar


def _gravar(git: Git, tmp_path: Path, arquivos: dict[str, str | None], mensagem: str) -> str:
    for nome, conteudo in arquivos.items():
        caminho = tmp_path / "repo" / nome
        if conteudo is None:
            caminho.unlink()
            continue
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(conteudo, encoding="utf-8", newline="\n")
    git("add", "-A")
    git("commit", "-q", "-m", mensagem)
    return git("rev-parse", "HEAD")


def test_le_o_arquivo_antes_e_depois(git: Git, tmp_path: Path) -> None:
    _gravar(git, tmp_path, {"código fonte/A.java": "antes: ção\n", "apagado.java": "x"}, "um")
    commit = _gravar(
        git,
        tmp_path,
        {"código fonte/A.java": "depois\n", "novo.java": "y", "apagado.java": None},
        "dois",
    )
    repositorio = Repositorio(tmp_path / "repo")
    assert repositorio.resolver("HEAD") == commit
    # Novo e apagado ficam de fora: falta um dos dois lados da correção.
    assert repositorio.arquivos_alterados(commit) == ["código fonte/A.java"]
    assert repositorio.antes_e_depois(commit, "código fonte/A.java") == (
        "antes: ção\n",
        "depois\n",
    )


def test_commit_que_parece_opcao_nao_vira_opcao(git: Git, tmp_path: Path) -> None:
    _gravar(git, tmp_path, {"A.java": "x"}, "um")
    with pytest.raises(ErroDeUso, match="commit não encontrado"):
        Repositorio(tmp_path / "repo").resolver("--help")


def test_primeiro_commit_nao_tem_versao_anterior(git: Git, tmp_path: Path) -> None:
    commit = _gravar(git, tmp_path, {"A.java": "x"}, "um")
    with pytest.raises(ErroDeUso, match="primeiro commit"):
        Repositorio(tmp_path / "repo").arquivos_alterados(commit)


def test_conversor_do_repositorio_nao_roda(git: Git, tmp_path: Path) -> None:
    """Um repositório de terceiros pode pedir um programa para mostrar o arquivo."""
    _gravar(git, tmp_path, {"A.java": "antes\n", ".gitattributes": "*.java diff=mau\n"}, "um")
    commit = _gravar(git, tmp_path, {"A.java": "depois\n"}, "dois")
    git("config", "diff.mau.textconv", "echo executou #")
    git("config", "diff.mau.command", "echo executou #")
    repositorio = Repositorio(tmp_path / "repo")
    assert repositorio.arquivos_alterados(commit) == ["A.java"]
    assert repositorio.antes_e_depois(commit, "A.java") == ("antes\n", "depois\n")


def test_arquivo_que_nao_existe(git: Git, tmp_path: Path) -> None:
    _gravar(git, tmp_path, {"A.java": "x"}, "um")
    with pytest.raises(ErroDeUso, match="o git recusou a leitura"):
        Repositorio(tmp_path / "repo").conteudo("HEAD", "B.java")


def test_pasta_que_nao_existe(tmp_path: Path) -> None:
    with pytest.raises(ErroDeUso, match="pasta não encontrada"):
        Repositorio(tmp_path / "nada")


@pytest.mark.parametrize(
    ("falha", "mensagem"),
    [
        (FileNotFoundError(), "o git não está instalado"),
        (subprocess.TimeoutExpired("git", 60), "demorou demais"),
    ],
)
def test_problema_com_o_git_vira_mensagem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, falha: Exception, mensagem: str
) -> None:
    def quebrar(*_: Any, **__: Any) -> None:
        raise falha

    monkeypatch.setattr(subprocess, "run", quebrar)
    with pytest.raises(ErroDeUso, match=mensagem):
        Repositorio(tmp_path).conteudo("HEAD", "A.java")
