import pytest

from rastro.aplicacao.aviso import merece_aviso, semelhanca_de_aviso
from rastro.aplicacao.caracteristicas import analisar_candidato, analisar_semente
from rastro.dominio.modelos import Funcao, Linguagem, Semente
from rastro.infraestrutura.arvore import AnalisadorDeCodigo

FALHA = """void buscar(String nome) {
    Statement s = conexao.createStatement();
    s.execute("select * from t where n='" + nome + "'");
}"""
CORRECAO = """void buscar(String nome) {
    PreparedStatement s = conexao.prepareStatement("select * from t where n=?");
    s.setString(1, nome);
    s.execute();
}"""
COPIA_DA_FALHA = FALHA.replace("nome", "apelido").replace("buscar", "listar")
COPIA_DA_CORRECAO = CORRECAO.replace("nome", "apelido").replace("buscar", "listar")
SEM_RELACAO = "int soma(int a, int b) { return a + b; }"


def _semelhanca(codigo: str) -> tuple[float, bool]:
    analisador = AnalisadorDeCodigo()
    semente = analisar_semente(Semente("x", Linguagem.JAVA, FALHA, CORRECAO), analisador)
    candidato = analisar_candidato(Funcao("f", Linguagem.JAVA, "A.java", 1, codigo), analisador)
    return semelhanca_de_aviso(semente, candidato), merece_aviso(semente, candidato)


def test_avisa_a_copia_da_falha_com_outros_nomes() -> None:
    semelhanca, avisa = _semelhanca(COPIA_DA_FALHA)
    assert semelhanca == pytest.approx(1.0)
    assert avisa


def test_nao_avisa_quem_ja_tem_a_correcao() -> None:
    """Sem olhar a correção, o código corrigido também se parece com a falha."""
    assert _semelhanca(COPIA_DA_CORRECAO) == (0.0, False)


def test_nao_avisa_codigo_sem_relacao() -> None:
    assert not _semelhanca(SEM_RELACAO)[1]
