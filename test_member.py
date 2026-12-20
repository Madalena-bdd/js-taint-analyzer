import unittest

import esprima

from member import full_name
from policy import Policy
from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Correr:  python -m unittest test_member -v


def expressao(codigo):
    """A AST da primeira expressão de `codigo` (ex.: "a.b.c;")."""
    return esprima.parseScript(codigo, loc=True).toDict()["body"][0]["expression"]


def padrao(sources, sinks, sanitizers=()):
    return Policy([{"vulnerability": "A", "sources": list(sources),
                    "sanitizers": list(sanitizers), "sinks": list(sinks),
                    "implicit": "no"}])


class Registos:
    """Guarda só os pares (fonte, sink); não depende de vulnerabilities.py."""
    def __init__(self):
        self.pares = set()

    def add(self, padrao, fonte, sink, fluxo):
        self.pares.add((fonte[0], fonte[1], sink[0], sink[1]))


def analisa(codigo, policy):
    arvore = esprima.parseScript(codigo, loc=True).toDict()
    vulns = Registos()
    exec_stmt(arvore, policy, MultiLabelling(), vulns, MultiLabel())
    return vulns.pares


class TestFullName(unittest.TestCase):
    def test_identificador(self):
        self.assertEqual(full_name(expressao("a;")), "a")

    def test_campo(self):
        self.assertEqual(full_name(expressao("document.URL;")), "document.URL")

    def test_encadeado(self):
        self.assertEqual(full_name(expressao("window.location.hash;")),
                         "window.location.hash")

    def test_metodo(self):
        # o callee de uma chamada: o nome do método inclui o objeto
        self.assertEqual(full_name(expressao("a.b.c();")["callee"]), "a.b.c")

    def test_this(self):
        self.assertEqual(full_name(expressao("this.x;")), "this.x")

    def test_parenteses_retos_nao_tratado(self):
        with self.assertRaises(NotImplementedError):
            full_name(expressao("a[i];"))


class TestLerCampo(unittest.TestCase):
    def test_campo_que_e_fonte_reporta_pelo_nome_do_padrao(self):
        # slice 10a: a = document.URL; ... document.write(a)
        r = analisa("a = document.URL;\ndocument.write(a);",
                    padrao(["document.URL"], ["document.write"]))
        self.assertEqual(r, {("document.URL", 1, "document.write", 2)})

    def test_fonte_curta_casa_com_o_campo(self):
        # a fonte "location" casa com window.location.hash
        r = analisa("x = window.location.hash;\ne(x);", padrao(["location"], ["e"]))
        self.assertEqual(r, {("location", 1, "e", 2)})

    def test_campo_nao_instanciado_reporta_pelo_nome_completo(self):
        r = analisa("x = obj.campo;\ne(x);", padrao([], ["e"]))
        self.assertEqual(r, {("obj.campo", 1, "e", 2)})

    def test_campo_atribuido_tem_a_etiqueta_atribuida(self):
        r = analisa("o.f = c();\ne(o.f);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})

    def test_campo_limpo_depois_de_atribuido(self):
        r = analisa("o.f = \"\";\ne(o.f);", padrao([], ["e"]))
        self.assertEqual(r, set())

    def test_campo_de_variavel_atribuida_vem_da_variavel(self):
        # x = c(); e(x.length): x.length depende de x
        r = analisa("x = c();\ne(x.length);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})


class TestObjetoDoMetodo(unittest.TestCase):
    def test_objeto_nunca_atribuido_nao_e_fonte(self):
        # slice 12: c = lib.sanitize(a) -> lib é o nome de uma função, não uma leitura
        r = analisa("c = lib.sanitize(1);\ne(c);", padrao([], ["e"]))
        self.assertEqual(r, set())

    def test_objeto_atribuido_passa_para_o_resultado(self):
        r = analisa("x = c();\ny = x.trim();\ne(y);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_metodo_de_uma_fonte_e_fonte(self):
        # o exemplo do enunciado: window.location.hash.substring(...)
        r = analisa("name = window.location.hash.substring(8);\ndocument.write(name);",
                    padrao(["window.location.hash"], ["document.write"]))
        self.assertEqual(r, {("window.location.hash", 1, "document.write", 2)})


if __name__ == "__main__":
    unittest.main()
