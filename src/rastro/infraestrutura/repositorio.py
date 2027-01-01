"""Leitura de um commit com o git: que arquivos ele mudou e como eram antes e depois.

Só leitura, e só com comandos que devolvem o conteúdo gravado. ``cat-file`` e
``diff-tree`` não aplicam filtro, conversor de texto nem ferramenta externa de
diff, que um repositório de terceiros poderia ter configurado para rodar código.
"""

import os
import subprocess
from pathlib import Path

from rastro.infraestrutura.download import ErroDeUso

_TEMPO_LIMITE = 60


class Repositorio:
    def __init__(self, pasta: Path) -> None:
        if not pasta.is_dir():
            raise ErroDeUso(f"pasta não encontrada: {pasta}")
        self._pasta = pasta

    def resolver(self, commit: str) -> str:
        """O hash completo do commit."""
        try:
            return self._git(
                "rev-parse", "--verify", "--quiet", "--end-of-options", f"{commit}^{{commit}}"
            ).strip()
        except ErroDeUso as erro:
            raise ErroDeUso(f"commit não encontrado em {self._pasta}: {commit}") from erro

    def arquivos_alterados(self, commit: str) -> list[str]:
        """Os arquivos que existem antes e depois do commit, comparado ao primeiro pai.

        Arquivo novo não tem versão vulnerável, e arquivo apagado não tem correção.
        """
        try:
            self._git("rev-parse", "--verify", "--quiet", f"{commit}^1")
        except ErroDeUso as erro:
            raise ErroDeUso("o primeiro commit não tem versão anterior para comparar") from erro
        saida = self._git(
            "diff-tree",
            "-r",
            "-z",
            "--name-only",
            "--diff-filter=M",
            "--no-ext-diff",
            "--no-textconv",
            "--no-commit-id",
            f"{commit}^1",
            commit,
        )
        return [nome for nome in saida.split("\0") if nome]

    def conteudo(self, commit: str, caminho: str) -> str:
        return self._git("cat-file", "blob", f"{commit}:{caminho}")

    def antes_e_depois(self, commit: str, caminho: str) -> tuple[str, str]:
        return self.conteudo(f"{commit}^1", caminho), self.conteudo(commit, caminho)

    def _git(self, *argumentos: str) -> str:
        ambiente = {
            **os.environ,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
        comando = ["git", "-C", str(self._pasta), "-c", "core.fsmonitor=false", *argumentos]
        try:
            # Lista de argumentos, sem shell: nome de arquivo estranho continua sendo só um nome.
            resultado = subprocess.run(  # noqa: S603
                comando, capture_output=True, check=False, env=ambiente, timeout=_TEMPO_LIMITE
            )
        except FileNotFoundError as erro:
            raise ErroDeUso("o git não está instalado") from erro
        except subprocess.TimeoutExpired as erro:
            raise ErroDeUso("o git demorou demais para responder") from erro
        if resultado.returncode != 0:
            detalhe = resultado.stderr.decode("utf-8", errors="replace").strip()
            raise ErroDeUso(f"o git recusou a leitura: {detalhe or 'sem detalhe'}")
        return resultado.stdout.decode("utf-8", errors="replace")
