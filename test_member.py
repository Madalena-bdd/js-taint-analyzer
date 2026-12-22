import unittest

import esprima

from member import full_name
from policy import Policy
from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Run:  python -m unittest test_member -v


def expressao(codigo):
    """The AST of the first expression of `codigo` (e.g. "a.b.c;")."""
    return esprima.parseScript(codigo, loc=True).toDict()["body"][0]["expression"]


def padrao(sources, sinks, sanitizers=()):
    return Policy([{"vulnerability": "A", "sources": list(sources),
                    "sanitizers": list(sanitizers), "sinks": list(sinks),
                    "implicit": "no"}])


class Registos:
    """Keeps only the (source, sink) pairs; does not depend on vulnerabilities.py."""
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
        # the callee of a call: the method name includes the object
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
        # the source "location" matches window.location.hash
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
        # x = c(); e(x.length): x.length depends on x
        r = analisa("x = c();\ne(x.length);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})


class TestObjetoDoMetodo(unittest.TestCase):
    def test_objeto_nunca_atribuido_nao_e_fonte(self):
        # slice 12: c = lib.sanitize(a) -> lib is a function name, not a read
        r = analisa("c = lib.sanitize(1);\ne(c);", padrao([], ["e"]))
        self.assertEqual(r, set())

    def test_objeto_atribuido_passa_para_o_resultado(self):
        r = analisa("x = c();\ny = x.trim();\ne(y);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_metodo_de_uma_fonte_e_fonte(self):
        # the example from the spec: window.location.hash.substring(...)
        r = analisa("name = window.location.hash.substring(8);\ndocument.write(name);",
                    padrao(["window.location.hash"], ["document.write"]))
        self.assertEqual(r, {("window.location.hash", 1, "document.write", 2)})


class TestNamelessObject(unittest.TestCase):
    """The object is the result of a call, so it has no full name: f().field"""

    def test_name_keeps_the_known_segments(self):
        self.assertEqual(full_name(expressao("f(1).a.b;")), "().a.b")

    def test_assignment_to_a_field_sink(self):
        r = analisa('document.getElementById("a").innerHTML = document.URL;',
                    padrao(["document.URL"], ["innerHTML"]))
        self.assertEqual(r, {("document.URL", 1, "innerHTML", 1)})

    def test_method_sink(self):
        r = analisa('document.getElementById("a").setAttribute("href", c());',
                    padrao(["c"], [{"name": "setAttribute", "args": [1]}]))
        self.assertEqual(r, {("c", 1, "setAttribute", 1)})

    def test_field_that_is_a_source(self):
        r = analisa('x = document.getElementById("a").value;\ne(x);',
                    padrao(["value"], ["e"]))
        self.assertEqual(r, {("value", 1, "e", 2)})

    def test_field_carries_the_label_of_the_call(self):
        r = analisa("e(f(c()).a.b);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 1)})

    def test_method_on_a_nested_field_carries_the_label_of_the_call(self):
        r = analisa("e(f(c()).a.trim());", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 1)})

    def test_field_is_not_a_default_source(self):
        r = analisa("e(f().a);", padrao([], ["e"]))
        self.assertEqual(r, set())

    def test_sink_inside_the_target_is_checked(self):
        r = analisa("e(c()).x = 1;", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 1)})

    def test_clean_write_does_not_clean_another_object(self):
        # g("a") and g("b") are different objects: the field is not remembered
        r = analisa('g(c()).x = "";\ne(g(c()).x);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 2)})

    def test_chained_assignment(self):
        r = analisa("a = f().x = c();\ne(a);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})


class TestAssigningTheObject(unittest.TestCase):
    """x = e also changes the fields of x: x.f now belongs to the new value."""

    def test_tainted_object_taints_a_clean_field(self):
        r = analisa('x.f = "";\nx = c();\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_clean_object_cleans_a_tainted_field(self):
        r = analisa('x.f = c();\nx = "";\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_field_assigned_after_the_object_keeps_its_value(self):
        r = analisa('x = c();\nx.f = "";\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_in_one_branch_only_both_values_are_possible(self):
        r = analisa('g = 1;\nx.f = c();\nif (g) { x = d(); }\ne(x.f);',
                    padrao(["c", "d"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 4), ("d", 3, "e", 4)})

    def test_only_whole_segments(self):
        # xy.f is not a field of x
        r = analisa('xy.f = c();\nx = "";\ne(xy.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})


if __name__ == "__main__":
    unittest.main()