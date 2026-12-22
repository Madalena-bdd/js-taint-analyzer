import unittest

import esprima

from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Run:  python -m unittest test_exec_stmt -v


# ----- test helpers -----

class FakePolicy:
    # simplified policy just for the tests (the real one is in policy.py)
    # same as in test_eval_expr.py, but with sinks_matching and is_implicit

    def __init__(self, patterns):
        self.patterns = patterns

    def pattern_names(self):
        return list(self.patterns)

    def sources_matching(self, full_name):
        return self._match("sources", full_name)

    def sanitizers_matching(self, full_name):
        return self._match("sanitizers", full_name)

    def sinks_matching(self, full_name):
        # returns {padrao: [(name, args)]}, with args = None if all of them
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
    # just keeps in a list whatever it is told to record

    def __init__(self):
        self.registos = []

    def add(self, padrao, fonte, sink, fluxo):
        self.registos.append((padrao, fonte, sink, fluxo))


def policy_ab():
    return FakePolicy({
        "A": {"sources": ["a"], "sanitizers": ["clean"], "sinks": ["out"]},
        "B": {"sources": ["b"], "sanitizers": ["clean2"], "sinks": ["out"]},
    })


def policy_so_a():
    return FakePolicy({"A": {"sources": ["a"], "sanitizers": [], "sinks": ["out"]}})


def policy_implicito():
    # A wants implicit flows, B does not
    return FakePolicy({
        "A": {"sources": ["a"], "sanitizers": [], "sinks": ["out"], "implicit": "yes"},
        "B": {"sources": ["b"], "sanitizers": [], "sinks": ["out"], "implicit": "no"},
    })


def analisa(codigo, policy=None, mlg=None):
    # parses the js and runs exec_stmt; returns the final state and the vulns
    arvore = esprima.parseScript(codigo, loc=True).toDict()
    vulns = FakeVulns()
    estado = exec_stmt(arvore, policy or policy_ab(), mlg or MultiLabelling(),
                       vulns, MultiLabel())
    return estado, vulns


def fontes(estado, variavel, padrao):
    # sources (name, line) the variable has in that pattern
    return set(estado.get(variavel).labels[padrao].sources)


LIMPO = (False, frozenset())       # explicit flow and no sanitizers
IMPLICITO = (True, frozenset())    # implicit flow and no sanitizers


# ----- assignments -----

class TestAtribuicao(unittest.TestCase):
    def test_variavel_fica_com_a_fonte(self):
        estado, _ = analisa("x = a;")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_literal_fica_limpo(self):
        estado, _ = analisa("x = 1;")
        self.assertEqual(estado.get("x").labels, {})

    def test_atribuicao_substitui_a_etiqueta_antiga(self):
        estado, _ = analisa("x = a;\nx = 1;")
        self.assertEqual(estado.get("x").labels, {})

    def test_mais_igual_junta_a_antiga(self):
        estado, _ = analisa("x = a;\nx += b;")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1), ("b", 2)})

    def test_atribuicao_encadeada_contamina_os_dois(self):
        # x = y = a: the chained assignment taints both, and y is not a false source
        estado, _ = analisa("x = y = a;")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})
        self.assertEqual(fontes(estado, "y", "A"), {("a", 1)})


# ----- order -----

class TestOrdem(unittest.TestCase):
    def test_a_etiqueta_passa_de_instrucao_em_instrucao(self):
        estado, _ = analisa("x = a;\ny = x;")
        self.assertEqual(fontes(estado, "y", "A"), {("a", 1)})

    def test_sink_antes_da_atribuicao_nao_ve_a_fonte(self):
        # out = x comes before x = a, so the source is x itself
        _, vulns = analisa("out = x;\nx = a;", policy=policy_so_a())
        self.assertEqual(vulns.registos, [("A", ("x", 1), ("out", 1), LIMPO)])


# ----- sinks that are variables -----

class TestSink(unittest.TestCase):
    def test_atribuir_a_um_sink_regista_o_fluxo(self):
        _, vulns = analisa("x = a;\nout = x;", policy=policy_so_a())
        self.assertEqual(vulns.registos, [("A", ("a", 1), ("out", 2), LIMPO)])

    def test_atribuir_algo_limpo_a_um_sink_nao_regista_nada(self):
        _, vulns = analisa("out = 1;", policy=policy_so_a())
        self.assertEqual(vulns.registos, [])


# ----- blocks and expressions -----

class TestBlocoEExpressao(unittest.TestCase):
    def test_bloco_com_chavetas(self):
        estado, _ = analisa("{ x = a; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_expressao_sem_atribuicao_nao_muda_o_estado(self):
        estado, _ = analisa("a + b;")
        self.assertEqual(estado.map, {})

    def test_nao_altera_o_estado_recebido(self):
        mlg = MultiLabelling()
        analisa("x = a;", mlg=mlg)
        self.assertIsNone(mlg.get("x"))


# ----- if -----

class TestIf(unittest.TestCase):
    def test_if_com_else_junta_os_dois_ramos(self):
        estado, _ = analisa("if (c) { x = a; } else { x = b; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1), ("b", 1)})

    def test_if_sem_else_mantem_o_valor_de_antes(self):
        # if the if does not run, x keeps a
        estado, _ = analisa("x = a;\nif (c) { x = 1; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_if_sem_chavetas(self):
        estado, _ = analisa("if (c) x = a;")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_os_ramos_partem_do_mesmo_estado(self):
        # in the else, the x = a from the other branch did not happen
        estado, _ = analisa("if (c) { x = a; } else { y = x; }")
        self.assertEqual(fontes(estado, "y", "A"), {("x", 1)})

    def test_nao_altera_o_estado_recebido(self):
        mlg = MultiLabelling()
        analisa("if (c) { x = a; }", mlg=mlg)
        self.assertIsNone(mlg.get("x"))


# ----- implicit flows -----

class TestImplicito(unittest.TestCase):
    def test_atribuicao_dentro_do_if_depende_da_condicao(self):
        estado, _ = analisa("if (c) { x = 1; }", policy=policy_implicito())
        self.assertEqual(estado.get("x").labels["A"].sources, {("c", 1): {IMPLICITO}})

    def test_padrao_sem_implicit_nao_ve_a_condicao(self):
        estado, _ = analisa("if (c) { x = 1; }", policy=policy_implicito())
        self.assertNotIn("B", estado.get("x").labels)

    def test_if_dentro_de_if_junta_as_condicoes(self):
        estado, _ = analisa("if (c) { if (d) { x = 1; } }", policy=policy_implicito())
        self.assertEqual(fontes(estado, "x", "A"), {("c", 1), ("d", 1)})

    def test_sink_dentro_do_if(self):
        _, vulns = analisa("if (c) { out = 1; }", policy=policy_implicito())
        self.assertEqual(vulns.registos, [("A", ("c", 1), ("out", 1), IMPLICITO)])

    def test_sink_depois_do_if_ja_nao_depende_da_condicao(self):
        _, vulns = analisa("if (c) { y = 1; }\nout = 2;", policy=policy_implicito())
        self.assertEqual(vulns.registos, [])


# ----- while -----

class TestWhile(unittest.TestCase):
    def test_corpo_que_contamina_variavel(self):
        estado, _ = analisa("while (c) { x = a; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_fluxo_que_so_aparece_na_segunda_volta(self):
        # on the 1st iteration y is clean; on the 2nd it has the a the body put in it
        _, vulns = analisa("while (c) { out = y;\ny = a; }", policy=policy_so_a())
        self.assertIn(("A", ("a", 2), ("out", 1), LIMPO), vulns.registos)

    def test_zero_iteracoes_mantem_o_estado_de_antes(self):
        # x comes from before the while; if the body does not run, it stays
        estado, _ = analisa("x = a;\nwhile (c) { x = b; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1), ("b", 2)})

    def test_nao_altera_o_estado_recebido(self):
        mlg = MultiLabelling()
        analisa("while (c) { x = a; }", mlg=mlg)
        self.assertIsNone(mlg.get("x"))


# ----- implicit while -----

class TestWhileImplicito(unittest.TestCase):
    def test_atribuicao_no_corpo_depende_da_condicao(self):
        estado, _ = analisa("while (c) { x = 1; }", policy=policy_implicito())
        self.assertEqual(fontes(estado, "x", "A"), {("c", 1)})

    def test_padrao_sem_implicit_nao_ve_a_condicao(self):
        estado, _ = analisa("while (c) { x = 1; }", policy=policy_implicito())
        self.assertNotIn("B", estado.get("x").labels)

# ----- do while -----

class TestDoWhile(unittest.TestCase):
    def test_corpo_corre_sempre_x_nao_e_fonte_por_defeito(self):
        # do { x = a; } while (c): the body always runs, so x
        # is always assigned
        pol = FakePolicy({"A": {"sources": ["a", "c"], "sanitizers": [],
                                "sinks": ["sink"], "implicit": "yes"}})
        _, vulns = analisa("do {\nx = a;\n} while (c);\nsink(x);", pol)
        fontes = {fonte[0] for (_, fonte, _, _) in vulns.registos}
        self.assertIn("a", fontes)       # explicit flow
        self.assertIn("c", fontes)       # implicit flow from the condition
        self.assertNotIn("x", fontes)    # x does not appear (body always runs)


# ----- for -----

class TestFor(unittest.TestCase):
    def test_corpo_contamina_a_variavel(self):
        estado, _ = analisa("for (i = 0; c; i = i + 1) { x = a; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})

    def test_zero_iteracoes_mantem_o_estado_de_antes(self):
        # if the body does not run, the previous x stays
        estado, _ = analisa("x = a;\nfor (i = 0; c; i = i + 1) { x = b; }")
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1), ("b", 2)})

    def test_condicao_implicita_entra_no_corpo(self):
        # the condition is a source -> the x assigned inside depends on it
        estado, _ = analisa("for (i = 0; a; i = i + 1) { x = 1; }",
                            policy=policy_implicito())
        self.assertEqual(fontes(estado, "x", "A"), {("a", 1)})


# ----- robustness -----

class TestRobustez(unittest.TestCase):
    def test_statement_fora_do_subconjunto_nao_rebenta(self):
        # 'let' (VariableDeclaration) is out of subset: must not crash,
        # and the following statements keep being analysed
        estado, _ = analisa("let x = 1;\ny = a;")
        self.assertEqual(fontes(estado, "y", "A"), {("a", 2)})

    def test_leitura_com_indice_nao_rebenta(self):
        # x = a[0]: bracket access [] reads the whole array
        estado, _ = analisa("x = a[0];\ny = a;")
        self.assertEqual(fontes(estado, "y", "A"), {("a", 2)})

    def test_alvo_com_indice_nao_rebenta(self):
        # a[0] = b: b reaches the array; a was never assigned, so it is still a source
        estado, _ = analisa("a[0] = b;\ny = a;")
        self.assertEqual(fontes(estado, "y", "A"), {("a", 2), ("b", 1)})

    def test_callee_com_indice_nao_rebenta(self):
        # arr[0](): callee with no name, does not crash
        estado, _ = analisa("x = arr[0](a);\ny = x;")
        self.assertEqual(fontes(estado, "y", "A"), {("a", 1)})

if __name__ == "__main__":
    unittest.main()