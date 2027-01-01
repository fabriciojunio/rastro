from rastro.aplicacao.correcao import sementes_da_correcao
from rastro.dominio.modelos import Funcao, Linguagem


def _f(nome: str, codigo: str, linha: int = 1) -> Funcao:
    return Funcao(nome, Linguagem.JAVA, "A.java", linha, codigo)


def test_so_a_funcao_que_mudou_vira_semente() -> None:
    antes = [_f("a", "void a() { 1; }"), _f("b", "void b() { 2; }")]
    depois = [_f("a", "void a() { 1; }"), _f("b", "void b() { 3; }")]
    sementes = sementes_da_correcao("CVE", antes, depois)
    assert [(s.identificador, s.vulneravel, s.corrigido) for s in sementes] == [
        ("CVE:b", "void b() { 2; }", "void b() { 3; }")
    ]


def test_sobrecarga_casa_com_a_versao_certa() -> None:
    """A primeira sobrecarga não mudou: casar pela ordem trocaria as duas."""
    antes = [_f("a", "void a(int x) { 1; }"), _f("a", "void a(long x) { 2; }")]
    depois = [_f("a", "void a(long x) { 3; }"), _f("a", "void a(int x) { 1; }")]
    sementes = sementes_da_correcao("CVE", antes, depois)
    assert [(s.vulneravel, s.corrigido) for s in sementes] == [
        ("void a(long x) { 2; }", "void a(long x) { 3; }")
    ]


def test_funcao_criada_ou_apagada_nao_e_adivinhada() -> None:
    antes = [_f("apagada", "void apagada() { 1; }"), _f("a", "void a() { 1; }")]
    depois = [
        _f("nova", "void nova() { 1; }"),
        _f("a", "void a() { 2; }"),
        _f("a", "void a(int x) { 3; }"),
    ]
    assert sementes_da_correcao("CVE", antes, depois) == []
