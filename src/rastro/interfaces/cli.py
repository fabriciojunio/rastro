"""Linha de comando do rastro.

``rastro variantes``: o uso do dia a dia. Recebe a semente (o arquivo
vulnerável e o corrigido) e uma pasta de código, e lista as funções mais
parecidas com a falha e menos parecidas com a correção.

``rastro correcao``: a mesma busca a partir do commit que corrigiu a falha.

``rastro experimento``: o experimento do TCC sobre a Juliet Java 1.3.
"""

import argparse
import io
import json
import statistics
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rastro import __version__
from rastro.aplicacao.aviso import SEMELHANCA_MINIMA, semelhanca_de_aviso
from rastro.aplicacao.caracteristicas import (
    NOMES,
    CandidatoAnalisado,
    analisar_candidato,
    analisar_semente,
)
from rastro.aplicacao.contornos import CandidatoAContorno, candidatos_a_contorno
from rastro.aplicacao.correcao import sementes_da_correcao
from rastro.aplicacao.pontuadores import (
    CARACTERISTICAS_SEM_CORRECAO,
    CloneExato,
    Jaccard,
    JaccardMenosCorrecao,
    ModeloAprendido,
    Pontuador,
)
from rastro.avaliacao.casos import CASOS, avaliar_caso
from rastro.avaliacao.experimento import (
    ConfiguracaoDasTarefas,
    ConfiguracaoDoModelo,
    Escopo,
    comparar,
    importancia_por_permutacao,
    montar_tarefas,
    resumir,
    validacao_cruzada,
)
from rastro.avaliacao.metricas import Rotulo
from rastro.avaliacao.operacao import medir_operacao
from rastro.dominio.modelos import Funcao, Linguagem, Semente, SementeInvalida
from rastro.infraestrutura.arvore import AnalisadorDeCodigo
from rastro.infraestrutura.download import ErroDeUso, baixar, conferir_hash
from rastro.infraestrutura.juliet import SHA256_JULIET_JAVA_1_3, URL_JULIET_JAVA_1_3, ler_casos
from rastro.infraestrutura.repositorio import Repositorio
from rastro.interfaces.sarif import Achado
from rastro.interfaces.sarif import relatorio as relatorio_sarif

EXTENSOES = {
    Linguagem.JAVA: (".java",),
    Linguagem.PHP: (".php",),
    Linguagem.C: (".c", ".h"),
}
# Arquivo maior que isso é gerado ou minificado, e só atrasaria a análise.
TAMANHO_MAXIMO_DE_ARQUIVO = 2 * 1024 * 1024


def _ler(caminho: Path) -> str:
    if not caminho.is_file():
        raise ErroDeUso(f"arquivo não encontrado: {caminho}")
    return caminho.read_text(encoding="utf-8", errors="replace")


def _funcoes_do_alvo(
    alvo: Path, linguagem: Linguagem, analisador: AnalisadorDeCodigo
) -> list[Funcao]:
    if not alvo.is_dir():
        raise ErroDeUso(f"pasta não encontrada: {alvo}")
    funcoes = []
    for arquivo in sorted(alvo.rglob("*")):
        if (
            arquivo.is_symlink()
            or not arquivo.is_file()
            or arquivo.suffix.lower() not in EXTENSOES[linguagem]
            or arquivo.stat().st_size > TAMANHO_MAXIMO_DE_ARQUIVO
        ):
            continue
        codigo = arquivo.read_text(encoding="utf-8", errors="replace")
        funcoes.extend(analisador.funcoes(codigo, linguagem, str(arquivo.relative_to(alvo))))
    return funcoes


def _modelo_treinado(juliet: Path, sha256: str, analisador: AnalisadorDeCodigo) -> ModeloAprendido:
    """O modelo do resultado principal: treinado no escopo cwe, o caso real de variante."""
    conferir_hash(juliet, sha256)
    configuracao = ConfiguracaoDasTarefas(escopo=Escopo.CWE)
    tarefas = montar_tarefas(list(ler_casos(juliet, analisador)), analisador, configuracao)
    modelo = ModeloAprendido("modelo_completo", NOMES)
    modelo.treinar(
        [(t.semente, t.candidatos, [r is Rotulo.VARIANTE for r in t.rotulos]) for t in tarefas]
    )
    return modelo


def _trecho_da_semente(
    caminho: Path, funcao: str | None, linguagem: Linguagem, analisador: AnalisadorDeCodigo
) -> str:
    """O arquivo inteiro, ou só a função pedida quando vêm os arquivos completos do patch."""
    codigo = _ler(caminho)
    if funcao is None:
        return codigo
    for encontrada in analisador.funcoes(codigo, linguagem, str(caminho)):
        if encontrada.nome == funcao:
            return encontrada.codigo
    raise ErroDeUso(f"a função {funcao} não está em {caminho}")


@dataclass(frozen=True, slots=True)
class Busca:
    """O resultado de procurar uma semente num conjunto de funções."""

    semente: str
    ranking: list[tuple[CandidatoAnalisado, float]]
    contornos: list[CandidatoAContorno]
    avisos: list[tuple[CandidatoAnalisado, float]]


def _buscar(
    semente: Semente,
    candidatos: Sequence[CandidatoAnalisado],
    pontuador: Pontuador,
    analisador: AnalisadorDeCodigo,
    top: int,
) -> Busca:
    analisada = analisar_semente(semente, analisador)
    notas = pontuador.pontuar(analisada, candidatos)
    ordem = sorted(range(len(candidatos)), key=lambda i: (-notas[i], candidatos[i].funcao.caminho))
    avisos = [(c, semelhanca_de_aviso(analisada, c)) for c in candidatos]
    return Busca(
        semente=semente.identificador,
        ranking=[(candidatos[i], notas[i]) for i in ordem[:top]],
        contornos=candidatos_a_contorno(analisada, candidatos)[:top],
        avisos=sorted(
            (a for a in avisos if a[1] >= SEMELHANCA_MINIMA),
            key=lambda a: (-a[1], a[0].funcao.caminho, a[0].funcao.linha),
        ),
    )


def _em_json(busca: Busca) -> dict[str, Any]:
    return {
        "candidatos": [
            {
                "posicao": posicao,
                "nota": round(nota, 4),
                "arquivo": c.funcao.caminho,
                "linha": c.funcao.linha,
                "funcao": c.funcao.nome,
            }
            for posicao, (c, nota) in enumerate(busca.ranking, start=1)
        ],
        "contornos": [
            {
                "arquivo": c.candidato.funcao.caminho,
                "linha": c.candidato.funcao.linha,
                "funcao": c.candidato.funcao.nome,
                "semelhanca_com_o_corrigido": round(c.semelhanca, 4),
                "correcao_presente": round(c.correcao_presente, 4),
            }
            for c in busca.contornos
        ],
        "avisos": [
            {
                "arquivo": c.funcao.caminho,
                "linha": c.funcao.linha,
                "funcao": c.funcao.nome,
                "semelhanca": round(semelhanca, 4),
            }
            for c, semelhanca in busca.avisos
        ],
    }


def _imprimir_busca(busca: Busca) -> None:
    avisados = {id(c) for c, _ in busca.avisos}
    for posicao, (c, nota) in enumerate(busca.ranking, start=1):
        marca = "  <- muito parecida com a falha" if id(c) in avisados else ""
        print(
            f"{posicao:>3}. {nota:>7.4f}  {c.funcao.caminho}:{c.funcao.linha}  "
            f"{c.funcao.nome}{marca}"
        )
    if busca.contornos:
        print()
        print("Receberam a correção; confira se há contorno:")
        for contorno in busca.contornos:
            funcao = contorno.candidato.funcao
            print(f"     {funcao.caminho}:{funcao.linha}  {funcao.nome}")


def _gravar_sarif(destino: Path, buscas: Sequence[Busca]) -> None:
    achados = [
        achado
        for busca in buscas
        for achado in (
            *(Achado(busca.semente, c.funcao, s, False) for c, s in busca.avisos),
            *(
                Achado(busca.semente, c.candidato.funcao, c.semelhanca, True)
                for c in busca.contornos
            ),
        )
    ]
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(
        json.dumps(relatorio_sarif([b.semente for b in buscas], achados), ensure_ascii=False),
        encoding="utf-8",
    )


def _pontuador(argumentos: argparse.Namespace, analisador: AnalisadorDeCodigo) -> Pontuador:
    if argumentos.treinar_com:
        return _modelo_treinado(Path(argumentos.treinar_com), argumentos.sha256, analisador)
    return JaccardMenosCorrecao()


def comando_variantes(argumentos: argparse.Namespace) -> int:
    linguagem = Linguagem(argumentos.linguagem)
    analisador = AnalisadorDeCodigo()
    vulneravel, corrigido = (
        _trecho_da_semente(Path(arquivo), argumentos.funcao_da_semente, linguagem, analisador)
        for arquivo in (argumentos.vulneravel, argumentos.corrigido)
    )
    try:
        semente = Semente(argumentos.id, linguagem, vulneravel, corrigido)
    except SementeInvalida as erro:
        raise ErroDeUso(str(erro)) from erro
    funcoes = _funcoes_do_alvo(Path(argumentos.alvo), linguagem, analisador)
    pontuador = _pontuador(argumentos, analisador)
    candidatos = [analisar_candidato(f, analisador) for f in funcoes]
    busca = _buscar(semente, candidatos, pontuador, analisador, argumentos.top)
    if argumentos.sarif:
        _gravar_sarif(Path(argumentos.sarif), [busca])
    if argumentos.json:
        saida = {"pontuador": pontuador.nome, "funcoes_analisadas": len(funcoes), **_em_json(busca)}
        print(json.dumps(saida, ensure_ascii=False))
    else:
        print(f"{len(funcoes)} funções analisadas com {pontuador.nome}.")
        _imprimir_busca(busca)
    return 0


def _linguagem_do_arquivo(caminho: str) -> Linguagem | None:
    sufixo = Path(caminho).suffix.lower()
    return next((ling for ling, sufixos in EXTENSOES.items() if sufixo in sufixos), None)


def comando_correcao(argumentos: argparse.Namespace) -> int:
    """As sementes saem do próprio commit: cada função que ele mudou é uma."""
    repositorio = Repositorio(Path(argumentos.repositorio))
    commit = repositorio.resolver(argumentos.commit)
    analisador = AnalisadorDeCodigo()
    sementes: list[Semente] = []
    for caminho in repositorio.arquivos_alterados(commit):
        linguagem = _linguagem_do_arquivo(caminho)
        if linguagem is None:
            continue
        antes, depois = repositorio.antes_e_depois(commit, caminho)
        if max(len(antes), len(depois)) > TAMANHO_MAXIMO_DE_ARQUIVO:
            continue
        sementes.extend(
            sementes_da_correcao(
                f"{argumentos.id or commit[:12]}:{caminho}",
                analisador.funcoes(antes, linguagem, caminho),
                analisador.funcoes(depois, linguagem, caminho),
            )
        )
    if not sementes:
        raise ErroDeUso("o commit não muda nenhuma função de Java, PHP ou C")
    pontuador = _pontuador(argumentos, analisador)
    alvo = Path(argumentos.alvo or argumentos.repositorio)
    candidatos = {
        linguagem: [
            analisar_candidato(f, analisador) for f in _funcoes_do_alvo(alvo, linguagem, analisador)
        ]
        for linguagem in {s.linguagem for s in sementes}
    }
    buscas = [
        _buscar(s, candidatos[s.linguagem], pontuador, analisador, argumentos.top) for s in sementes
    ]
    analisadas = sum(len(c) for c in candidatos.values())
    if argumentos.sarif:
        _gravar_sarif(Path(argumentos.sarif), buscas)
    if argumentos.json:
        saida = {
            "commit": commit,
            "pontuador": pontuador.nome,
            "funcoes_analisadas": analisadas,
            "sementes": [{"semente": b.semente, **_em_json(b)} for b in buscas],
        }
        print(json.dumps(saida, ensure_ascii=False))
        return 0
    print(
        f"{len(sementes)} funções mudadas em {commit[:12]}; "
        f"{analisadas} funções analisadas com {pontuador.nome}."
    )
    for busca in buscas:
        print()
        print(busca.semente)
        _imprimir_busca(busca)
    return 0


def comando_corte(argumentos: argparse.Namespace) -> int:
    juliet = Path(argumentos.juliet)
    if not juliet.is_file():
        raise ErroDeUso(f"{juliet} não existe; rode antes: rastro experimento --baixar")
    conferir_hash(juliet, argumentos.sha256)
    analisador = AnalisadorDeCodigo()
    tarefas = montar_tarefas(
        list(ler_casos(juliet, analisador)), analisador, ConfiguracaoDasTarefas(escopo=Escopo.CWE)
    )
    relatorio = medir_operacao(tarefas)
    saida = Path(argumentos.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(json.dumps(relatorio, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for nome, medida in relatorio["medidas"].items():
        ponto = medida["na_conferencia"]
        if ponto is None:
            print(f"{nome}: nenhum corte cabe no alarme aceito")
            continue
        print(
            f"{nome}: corte {ponto['corte']:.2f}, acha {ponto['variantes']['media']:.1%} das "
            f"variantes e passa {ponto['outros']['media']:.1%} dos sem relação"
        )
    return 0


def comando_experimento(argumentos: argparse.Namespace) -> int:
    juliet = Path(argumentos.juliet)
    if not juliet.is_file():
        if not argumentos.baixar:
            raise ErroDeUso(f"{juliet} não existe; use --baixar para buscar no NIST SARD")
        baixar(URL_JULIET_JAVA_1_3, juliet, argumentos.sha256)
    conferir_hash(juliet, argumentos.sha256)
    cwes = frozenset(argumentos.cwes.split(",")) if argumentos.cwes else None
    inicio = time.perf_counter()
    analisador = AnalisadorDeCodigo()
    casos = list(ler_casos(juliet, analisador, cwes))
    configuracao = ConfiguracaoDasTarefas(
        Escopo(argumentos.escopo),
        argumentos.parentes,
        argumentos.outros,
        argumentos.semente,
        argumentos.ngrama,
    )
    tarefas = montar_tarefas(casos, analisador, configuracao)
    preparo = time.perf_counter() - inicio
    baselines: list[Pontuador] = [CloneExato(), Jaccard(), JaccardMenosCorrecao()]
    modelos = [
        ConfiguracaoDoModelo("modelo_sem_correcao", CARACTERISTICAS_SEM_CORRECAO),
        ConfiguracaoDoModelo("modelo_completo", NOMES),
    ]
    linhas = validacao_cruzada(tarefas, baselines, modelos, argumentos.dobras, argumentos.semente)
    resumo = resumir(linhas)
    comparacoes = {
        f"modelo_completo x {outro}": {
            metrica: comparar(linhas, "modelo_completo", outro, metrica)
            for metrica in ("mrr", "recall@10", "corrigidos@10")
        }
        for outro in sorted(resumo)
        if outro != "modelo_completo"
    }
    importancias = importancia_por_permutacao(
        tarefas, modelos[-1], argumentos.dobras, argumentos.semente
    )
    importancia = {
        nome: {
            "media": statistics.fmean(d[nome] for d in importancias),
            "desvio": statistics.pstdev(d[nome] for d in importancias),
        }
        for nome in sorted(NOMES, key=lambda n: -statistics.fmean(d[n] for d in importancias))
    }
    relatorio: dict[str, Any] = {
        "configuracao": {
            "juliet_sha256": argumentos.sha256,
            "cwes": sorted({t.grupo for t in tarefas}),
            "metodos_rotulados": len(casos),
            "tarefas": len(tarefas),
            "candidatos_por_tarefa": sorted({len(t.candidatos) for t in tarefas}),
            "escopo": argumentos.escopo,
            "parentes_por_tarefa": argumentos.parentes,
            "tamanho_do_ngrama": argumentos.ngrama,
            "outros_por_tarefa": argumentos.outros,
            "dobras": argumentos.dobras,
            "semente_aleatoria": argumentos.semente,
            "caracteristicas": list(NOMES),
        },
        "tempo_segundos": {
            "preparo": round(preparo, 1),
            "total": round(time.perf_counter() - inicio, 1),
        },
        "resumo": resumo,
        "comparacoes": comparacoes,
        "importancia_modelo_completo": importancia,
        "por_tarefa": linhas,
    }
    saida = Path(argumentos.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(json.dumps(relatorio, ensure_ascii=False, indent=2), encoding="utf-8")
    _imprimir_resumo(relatorio)
    return 0


def comando_caso(argumentos: argparse.Namespace) -> int:
    caso = CASOS[argumentos.nome]
    analisador = AnalisadorDeCodigo()
    pontuadores: list[Pontuador] = [CloneExato(), Jaccard(), JaccardMenosCorrecao()]
    if argumentos.treinar_com:
        pontuadores.append(
            _modelo_treinado(Path(argumentos.treinar_com), argumentos.sha256, analisador)
        )
    resultado = avaliar_caso(caso, Path(argumentos.dados), analisador, pontuadores)
    if argumentos.json:
        print(json.dumps(resultado, ensure_ascii=False))
        return 0
    print(f"{resultado['caso']}: {resultado['descricao']}")
    total = resultado["funcoes_no_alvo"]
    for nome, posicoes in resultado["posicao"].items():
        for funcao, posicao in posicoes.items():
            print(f"  {nome:<24} {funcao} na posição {posicao} de {total}")
    for funcao, esta in resultado["na_lista_de_contornos"].items():
        print(f"  {funcao} na lista de onde procurar contorno: {'sim' if esta else 'não'}")
    for funcao, avisa in resultado["receberia_aviso"].items():
        print(f"  {funcao} passaria do corte de aviso: {'sim' if avisa else 'não'}")
    return 0


def _imprimir_resumo(relatorio: dict[str, Any]) -> None:
    config = relatorio["configuracao"]
    print(f"{config['tarefas']} tarefas em {len(config['cwes'])} CWEs")
    colunas = ("recall@1", "recall@10", "mrr", "ap", "corrigidos@10")
    print(f"{'pontuador':<22}" + "".join(f"{c:>15}" for c in colunas))
    for nome, metricas in relatorio["resumo"].items():
        print(f"{nome:<22}" + "".join(f"{metricas[c]['media']:>15.3f}" for c in colunas))


def _opcoes_de_busca(comando: argparse.ArgumentParser) -> None:
    comando.add_argument("--top", type=int, default=20)
    comando.add_argument("--json", action="store_true", help="saída em JSON")
    comando.add_argument("--sarif", help="grava também os avisos em SARIF 2.1.0 neste arquivo")
    comando.add_argument(
        "--treinar-com", help="zip da Juliet Java 1.3 para treinar o modelo antes de ranquear"
    )
    comando.add_argument("--sha256", default=SHA256_JULIET_JAVA_1_3)


def montar_analisador_de_argumentos() -> argparse.ArgumentParser:
    raiz = argparse.ArgumentParser(prog="rastro", description=__doc__)
    raiz.add_argument("--version", action="version", version=f"rastro {__version__}")
    sub = raiz.add_subparsers(dest="comando", required=True)

    variantes = sub.add_parser("variantes", help="procura variantes de uma falha conhecida")
    variantes.add_argument(
        "--id", required=True, help="identificador da semente, ex. CVE-2024-4577"
    )
    variantes.add_argument("--vulneravel", required=True, help="arquivo com a função vulnerável")
    variantes.add_argument("--corrigido", required=True, help="arquivo com a função corrigida")
    variantes.add_argument("--alvo", required=True, help="pasta com o código a analisar")
    variantes.add_argument(
        "--funcao",
        dest="funcao_da_semente",
        help="nome da função quando --vulneravel e --corrigido são arquivos inteiros",
    )
    variantes.add_argument(
        "--linguagem", choices=[ling.value for ling in Linguagem], default="java"
    )
    _opcoes_de_busca(variantes)
    variantes.set_defaults(funcao=comando_variantes)

    correcao = sub.add_parser(
        "correcao", help="procura variantes das funções que um commit corrigiu"
    )
    correcao.add_argument("commit", help="o commit da correção")
    correcao.add_argument("--repositorio", default=".", help="pasta do repositório (padrão: esta)")
    correcao.add_argument("--alvo", help="pasta com o código a analisar (padrão: o repositório)")
    correcao.add_argument("--id", help="identificador da falha, ex. CVE-2024-4577")
    _opcoes_de_busca(correcao)
    correcao.set_defaults(funcao=comando_correcao)

    corte = sub.add_parser("corte", help="mede a semelhança mínima usada nos avisos")
    corte.add_argument("--juliet", default="dados/juliet-java-1.3.zip")
    corte.add_argument("--sha256", default=SHA256_JULIET_JAVA_1_3)
    corte.add_argument("--saida", default="resultados/operacao.json")
    corte.set_defaults(funcao=comando_corte)

    experimento = sub.add_parser("experimento", help="roda o experimento sobre a Juliet")
    experimento.add_argument("--juliet", default="dados/juliet-java-1.3.zip")
    experimento.add_argument("--baixar", action="store_true", help="baixa do NIST SARD se faltar")
    experimento.add_argument("--sha256", default=SHA256_JULIET_JAVA_1_3)
    experimento.add_argument("--cwes", help="lista separada por vírgula; padrão: todas")
    experimento.add_argument(
        "--escopo",
        choices=[e.value for e in Escopo],
        default=Escopo.FAMILIA.value,
        help="familia: variantes de fluxo (quase clones); cwe: outras famílias da mesma CWE",
    )
    experimento.add_argument("--parentes", type=int, default=300, help="só no escopo cwe")
    experimento.add_argument("--outros", type=int, default=200)
    experimento.add_argument("--dobras", type=int, default=5)
    experimento.add_argument("--semente", type=int, default=42)
    experimento.add_argument(
        "--ngrama", type=int, default=3, help="tamanho do n-grama de tokens (padrão 3)"
    )
    experimento.add_argument("--saida", default="resultados/experimento.json")
    experimento.set_defaults(funcao=comando_experimento)

    caso = sub.add_parser("caso", help="roda um caso real de vulnerabilidade recorrente")
    caso.add_argument("nome", choices=sorted(CASOS))
    caso.add_argument("--dados", default="dados/casos")
    caso.add_argument("--json", action="store_true")
    caso.add_argument(
        "--treinar-com", help="zip da Juliet Java 1.3 para incluir o modelo treinado nela"
    )
    caso.add_argument("--sha256", default=SHA256_JULIET_JAVA_1_3)
    caso.set_defaults(funcao=comando_caso)
    return raiz


def principal(argv: Sequence[str] | None = None) -> int:
    # No Windows, com a saída redirecionada, o Python usaria a página de código do
    # sistema e os acentos sairiam trocados.
    for fluxo in (sys.stdout, sys.stderr):
        if isinstance(fluxo, io.TextIOWrapper):
            fluxo.reconfigure(encoding="utf-8")
    argumentos = montar_analisador_de_argumentos().parse_args(argv)
    if getattr(argumentos, "top", 1) < 1:
        print("erro: --top precisa ser pelo menos 1", file=sys.stderr)
        return 2
    try:
        codigo: int = argumentos.funcao(argumentos)
    except ErroDeUso as erro:
        print(f"erro: {erro}", file=sys.stderr)
        return 2
    return codigo
