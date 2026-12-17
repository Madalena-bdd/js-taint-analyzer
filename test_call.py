import sys
import types
import unittest

import esprima

# member.py (da Madalena B.) ainda não existe. Aqui criamos um de mentira,
# para o "from member import full_name" do eval_expr encontrar este.
_member = types.ModuleType("member")
def _full_name(node):
    # constrói "a.b.c" a partir de um MemberExpression encadeado
    if node["type"] == "Identifier":
        return node["name"]
    return _full_name(node["object"]) + "." + node["property"]["name"]
_member.full_name = _full_name
sys.modules["member"] = _member

from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Correr:  python -m unittest test_call -v


# ----- ajudas para os testes -----

class FakePolicy:
    # policy falsa com fontes, sanitizadores e sinks (a verdadeira é da Madalena B.)

    def __init__(self, patterns):
        self.patterns = patterns

    def pattern_names(self):
        return list(self.patterns)

    def sources_matching(self, full_name):
        return self._match("sources", full_name)

    def sanitizers_matching(self, full_name):
        return self._match("sanitizers", full_name)

    def sinks_matching(self, full_name):
        out = {}
        for p, d in self.patterns.items():
            found = []
            for s in d.get("sinks", []):
                if isinstance(s, str):
                    name, args = s, None
                else:
                    name, args = s["name"], s["args"]
                if self._contains(full_name, name):
                    found.append((name, args))
            if found:
                out[p] = found
        return out

    def is_implicit(self, padrao):
        return self.patterns[padrao].get("implicit") == "yes"

    def _match(self, kind, full_name):
        out = {}
        for p, d in self.patterns.items():
            names = [n for n in d.get(kind, []) if self._contains(full_name, n)]
            if names:
                out[p] = names
        return out

    @staticmethod
    def _contains(full_name, name):
        a, b = full_name.split("."), name.split(".")
        return any(a[i:i + len(b)] == b for i in range(len(a) - len(b) + 1))


class FakeVulns:
    def __init__(self):
        self.registos = []

    def add(self, padrao, fonte, sink, fluxo):
        self.registos.append((padrao, fonte, sink, fluxo))


def analisa(codigo, policy, mlg=None):
    arvore = esprima.parseScript(codigo, loc=True).toDict()
    vulns = FakeVulns()
    estado = exec_stmt(arvore, policy, mlg or MultiLabelling(), vulns, MultiLabel())
    return estado, vulns


def fontes(estado, variavel, padrao):
    return set(estado.get(variavel).labels[padrao].sources)


LIMPO = (False, frozenset())
IMPLICITO = (True, frozenset())


# ----- chamadas que são sinks -----

class TestCallSink(unittest.TestCase):
    def test_sink_simples(self):
        # alert(a): a é fonte, alert é sink
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["alert"]}})
        _, vulns = analisa("alert(a);", pol)
        self.assertEqual(vulns.registos, [("A", ("a", 1), ("alert", 1), LIMPO)])

    def test_sink_metodo(self):
        # document.write(a): sink é um método
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["document.write"]}})
        _, vulns = analisa("document.write(a);", pol)
        self.assertEqual(vulns.registos, [("A", ("a", 1), ("document.write", 1), LIMPO)])

    def test_argumento_limpo_nao_regista(self):
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["alert"]}})
        _, vulns = analisa("alert(1);", pol)
        self.assertEqual(vulns.registos, [])

    def test_so_o_argumento_sensivel(self):
        # setAttribute só é sink no argumento 1 (o segundo)
        pol = FakePolicy({"A": {"sources": ["a", "b"], "sanitizers": [],
                                "sinks": [{"name": "setAttribute", "args": [1]}]}})
        _, vulns = analisa("el.setAttribute(a, b);", pol)
        self.assertEqual(vulns.registos, [("A", ("b", 1), ("setAttribute", 1), LIMPO)])


# ----- o objeto conta para o resultado -----

class TestCallObjeto(unittest.TestCase):
    def test_metodo_leva_a_etiqueta_do_objeto(self):
        # y = texto.substring(0): o resultado herda a fonte do objeto (texto)
        pol = FakePolicy({"A": {"sources": ["texto"], "sanitizers": [], "sinks": ["out"]}})
        estado, _ = analisa("y = texto.substring(0);\nout = y;", pol)
        self.assertIn(("texto", 1), fontes(estado, "y", "A"))


# ----- sanitizador -----

class TestCallSanitizador(unittest.TestCase):
    def test_sanitizador_marca_o_fluxo(self):
        # y = escape(a): o a passa por escape; depois out = y regista o fluxo com o sanitizador
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": ["escape"], "sinks": ["out"]}})
        _, vulns = analisa("y = escape(a);\nout = y;", pol)
        self.assertEqual(vulns.registos,
                         [("A", ("a", 1), ("out", 2), (False, frozenset({("escape", 1)})))])


# ----- sink dentro de if (implícito) -----

class TestCallImplicito(unittest.TestCase):
    def test_sink_de_chamada_dentro_de_if_sujo(self):
        # if (c) { alert(1); }: o argumento é limpo, mas depende de c (implícito)
        pol = FakePolicy({"A": {"sources": ["c"], "sanitizers": [], "sinks": ["alert"],
                                "implicit": "yes"}})
        _, vulns = analisa("if (c) {\nalert(1);\n}", pol)
        self.assertEqual(vulns.registos, [("A", ("c", 1), ("alert", 2), IMPLICITO)])


class TestCallFonte(unittest.TestCase):
    def test_funcao_fonte_suja_o_resultado(self):
        # c() é uma fonte: o resultado fica contaminado e chega ao sink e
        pol = FakePolicy({"A": {"sources": ["c"], "sanitizers": [], "sinks": ["e"]}})
        _, vulns = analisa("b = c();\ne(b);", pol)
        self.assertEqual(vulns.registos, [("A", ("c", 1), ("e", 2), LIMPO)])

    def test_funcao_desconhecida_nao_e_fonte(self):
        # decodeURIComponent não está nos sources: não contamina (decisão #4)
        pol = FakePolicy({"A": {"sources": ["c"], "sanitizers": [], "sinks": ["e"]}})
        _, vulns = analisa("b = decodeURIComponent(1);\ne(b);", pol)
        self.assertEqual(vulns.registos, [])


# ----- Sanitizador dentro de região implícita cobre o pc -----

class TestCallSanitizadorImplicito(unittest.TestCase):
    def test_sanitizador_sob_pc_sujo_cobre_o_implicito(self):
        # dentro de if (b), x = s(c): o s deve sanitizar também o implícito de b
        pol = FakePolicy({"A": {"sources": ["b", "c"], "sanitizers": ["s"],
                                "sinks": ["out"], "implicit": "yes"}})
        _, vulns = analisa("if (b) {\nx = s(c);\nout = x;\n}", pol)
        regs = set(vulns.registos)
        self.assertIn(("A", ("b", 1), ("out", 3), (True, frozenset({("s", 2)}))), regs)
        self.assertIn(("A", ("c", 2), ("out", 3), (False, frozenset({("s", 2)}))), regs)
        self.assertIn(("A", ("b", 1), ("out", 3), (True, frozenset())), regs)      

if __name__ == "__main__":
    unittest.main()