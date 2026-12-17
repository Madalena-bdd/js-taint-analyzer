import sys
import types
import unittest

import esprima

# member.py (da Madalena B.) ainda não existe: member de mentira para os testes.
_member = types.ModuleType("member")
def _full_name(node):
    if node["type"] == "Identifier":
        return node["name"]
    return _full_name(node["object"]) + "." + node["property"]["name"]
_member.full_name = _full_name
sys.modules["member"] = _member

from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Correr:  python -m unittest test_campos -v


class FakePolicy:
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


LIMPO = (False, frozenset())


class TestCampos(unittest.TestCase):
    def test_atribuir_a_um_campo_sink_regista(self):
        # div.innerHTML = a : innerHTML é sink, a é fonte; reporta pelo nome do padrão
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["innerHTML"]}})
        _, vulns = analisa("div.innerHTML = a;", pol)
        self.assertEqual(vulns.registos, [("A", ("a", 1), ("innerHTML", 1), LIMPO)])

    def test_campo_fica_guardado_pelo_nome_completo(self):
        # depois de div.innerHTML = a, o estado guarda a etiqueta sob "div.innerHTML"
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": []}})
        estado, _ = analisa("div.innerHTML = a;", pol)
        self.assertEqual(set(estado.get("div.innerHTML").labels["A"].sources), {("a", 1)})

    def test_campo_limpo_nao_regista(self):
        pol = FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["innerHTML"]}})
        _, vulns = analisa("div.innerHTML = 1;", pol)
        self.assertEqual(vulns.registos, [])


if __name__ == "__main__":
    unittest.main()