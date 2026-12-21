import unittest

from eval_expr import eval_expr
from multilabel import MultiLabel
from multilabelling import MultiLabelling
# Correr:  python -m unittest test_eval_expr -v


# ---------- ajudas para os testes (não fazem parte do projeto) ----------
def loc(line):
    return {"start": {"line": line, "column": 0}, "end": {"line": line, "column": 1}}


def ident(name, line=1):
    """Nó Identifier, como o esprima o devolve."""
    return {"type": "Identifier", "name": name, "loc": loc(line)}


def lit(value, line=1):
    """Nó Literal."""
    return {"type": "Literal", "value": value, "raw": repr(value), "loc": loc(line)}


def unary(op, arg, line=1):
    return {"type": "UnaryExpression", "operator": op, "argument": arg,
            "prefix": True, "loc": loc(line)}


def binary(op, left, right, line=1):
    return {"type": "BinaryExpression", "operator": op, "left": left,
            "right": right, "loc": loc(line)}


class FakePolicy:
    """Uma Policy simplificada só para os testes (a real está em policy.py).

    patterns = {"A": {"sources": [...], "sanitizers": [...], "sinks": [...]}}
    Um nome do padrão casa com um nome completo se for uma sequência de
    segmentos inteiros (separados por pontos) desse nome.
    """

    def __init__(self, patterns):
        self.patterns = patterns

    def pattern_names(self):
        return list(self.patterns)

    def sources_matching(self, full_name):
        return self._match("sources", full_name)

    def sanitizers_matching(self, full_name):
        return self._match("sanitizers", full_name)

    def _match(self, kind, full_name):
        """Devolve {padrão: [nomes do padrão que casam]}, só com os que casam."""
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

    def is_implicit(self, pattern):
        return self.patterns[pattern].get("implicit", False)


def policy_ab():
    return FakePolicy({
        "A": {"sources": ["a"], "sanitizers": ["clean"], "sinks": ["out"]},
        "B": {"sources": ["b"], "sanitizers": ["clean2"], "sinks": ["out"]},
    })


def run(node, policy=None, mlg=None):
    """Chama o eval_expr com valores por defeito para o que o teste não usa."""
    return eval_expr(node, policy or policy_ab(), mlg or MultiLabelling(),
                     vulns=None, pc=MultiLabel())


FLUXO_INICIAL = {(False, frozenset())}


# ---------- Literal ----------
class TestLiteral(unittest.TestCase):
    def test_literal_nao_tem_fontes(self):
        self.assertEqual(run(lit(42)).labels, {})

    def test_literal_de_texto_tambem_nao(self):
        self.assertEqual(run(lit("abc")).labels, {})


# ---------- Identifier ----------
class TestIdentifier(unittest.TestCase):
    def test_variavel_ja_atribuida_devolve_a_sua_etiqueta(self):
        mlg = MultiLabelling()
        m = MultiLabel()
        m.add_source(["A"], "a", 1)
        mlg.set("x", m)
        r = run(ident("x", line=5), mlg=mlg)
        self.assertEqual(r.labels["A"].sources, {("a", 1): FLUXO_INICIAL})

    def test_o_resultado_e_uma_copia(self):
        mlg = MultiLabelling()
        m = MultiLabel()
        m.add_source(["A"], "a", 1)
        mlg.set("x", m)
        r = run(ident("x"), mlg=mlg)
        r.add_source(["A"], "z", 9)               # mexe no resultado
        self.assertEqual(set(mlg.get("x").labels["A"].sources), {("a", 1)})

    def test_variavel_atribuida_com_etiqueta_vazia_nao_e_fonte(self):
        mlg = MultiLabelling()
        mlg.set("x", MultiLabel())                # x = 42
        r = run(ident("x"), mlg=mlg)
        self.assertEqual(r.labels, {})

    def test_variavel_nunca_atribuida_e_fonte_em_todos_os_padroes(self):
        r = run(ident("w", line=3))               # w nunca foi atribuída
        self.assertEqual(set(r.labels), {"A", "B"})
        for p in ("A", "B"):
            self.assertEqual(r.labels[p].sources, {("w", 3): FLUXO_INICIAL})

    def test_a_linha_e_a_de_leitura(self):
        r = run(ident("w", line=7))
        self.assertEqual(set(r.labels["A"].sources), {("w", 7)})

    def test_sem_padroes_nao_ha_nada(self):
        r = run(ident("w"), policy=FakePolicy({}))
        self.assertEqual(r.labels, {})

    def test_variavel_atribuida_cujo_nome_e_fonte_continua_a_ser_fonte(self):
        mlg = MultiLabelling()
        mlg.set("a", MultiLabel())               # a = "";  (etiqueta vazia)
        r = run(ident("a", line=4), mlg=mlg)     # lê a na linha 4
        self.assertEqual(r.labels["A"].sources, {("a", 4): FLUXO_INICIAL})
        self.assertNotIn("B", r.labels)

    def test_mantem_a_etiqueta_guardada_e_junta_a_fonte(self):
        mlg = MultiLabelling()
        m = MultiLabel()
        m.add_source(["A"], "z", 1)
        mlg.set("a", m)
        r = run(ident("a", line=4), mlg=mlg)
        self.assertEqual(set(r.labels["A"].sources), {("z", 1), ("a", 4)})
    
    def test_variavel_so_atribuida_num_ramo_tambem_e_fonte(self):
        mlg = MultiLabelling()
        mlg.set("d", MultiLabel())                  # d = "";  só num ramo
        mlg = mlg.combine(MultiLabelling())         # o outro ramo não atribui d
        r = run(ident("d", line=2), mlg=mlg)        # e(d);
        for p in ("A", "B"):
            self.assertEqual(r.labels[p].sources, {("d", 2): FLUXO_INICIAL})

    def test_mantem_tambem_a_etiqueta_guardada(self):
        a = MultiLabelling()
        m = MultiLabel()
        m.add_source(["A"], "z", 1)
        a.set("d", m)
        mlg = a.combine(MultiLabelling())
        r = run(ident("d", line=2), mlg=mlg)
        self.assertEqual(set(r.labels["A"].sources), {("z", 1), ("d", 2)})

# ---------- UnaryExpression ----------
class TestUnary(unittest.TestCase):
    def test_o_resultado_tem_a_etiqueta_do_operando(self):
        r = run(unary("!", ident("w", line=2)))
        self.assertEqual(r.labels["A"].sources, {("w", 2): FLUXO_INICIAL})

    def test_operando_literal_nao_tem_fontes(self):
        self.assertEqual(run(unary("-", lit(1))).labels, {})


# ---------- BinaryExpression ----------
class TestBinary(unittest.TestCase):
    def test_junta_as_etiquetas_dos_dois_lados(self):
        r = run(binary("+", ident("u", 1), ident("v", 2)))
        self.assertEqual(set(r.labels["A"].sources), {("u", 1), ("v", 2)})

    def test_literal_de_um_lado_so_traz_o_outro(self):
        r = run(binary("+", lit("x"), ident("v", 2)))
        self.assertEqual(set(r.labels["A"].sources), {("v", 2)})

    def test_dois_literais_nao_tem_fontes(self):
        self.assertEqual(run(binary("+", lit(1), lit(2))).labels, {})

    def test_o_estado_nao_muda(self):
        mlg = MultiLabelling()
        m = MultiLabel()
        m.add_source(["A"], "a", 1)
        mlg.set("x", m)
        run(binary("+", ident("x"), ident("y")), mlg=mlg)
        self.assertEqual(set(mlg.get("x").labels["A"].sources), {("a", 1)})
        self.assertIsNone(mlg.get("y"))

def logical(op, left, right, line=1):
    return {"type": "LogicalExpression", "operator": op, "left": left,
            "right": right, "loc": loc(line)}

# ---------- LogicalExpression ----------
class TestLogical(unittest.TestCase):
    def test_junta_as_etiquetas_dos_dois_lados(self):
        r = run(logical("||", ident("u", 1), ident("v", 2)))
        self.assertEqual(set(r.labels["A"].sources), {("u", 1), ("v", 2)})

    def test_dois_literais_nao_tem_fontes(self):
        self.assertEqual(run(logical("&&", lit(1), lit(2))).labels, {})

def conditional(test, consequent, alternate, line=1):
    return {"type": "ConditionalExpression", "test": test,
            "consequent": consequent, "alternate": alternate, "loc": loc(line)}

def policy_implicito():
    return FakePolicy({
        "A": {"sources": ["a"], "sanitizers": [], "sinks": [], "implicit": True},
        "B": {"sources": ["b"], "sanitizers": [], "sinks": [], "implicit": False},
    })

# ---------- ConditionalExpression ----------
class TestConditional(unittest.TestCase):
    def test_junta_os_dois_valores(self):
        r = run(conditional(lit(1), ident("u", 1), ident("v", 2)))
        self.assertEqual(set(r.labels["A"].sources), {("u", 1), ("v", 2)})

    def test_dois_literais_nao_tem_fontes(self):
        self.assertEqual(run(conditional(lit(1), lit(2), lit(3))).labels, {})
    
    def test_condicao_entra_como_fluxo_implicito_so_no_padrao_implicit(self):
        r = run(conditional(ident("c", 1), lit(1), lit(2)), policy=policy_implicito())
        self.assertEqual(r.labels["A"].sources, {("c", 1): {(True, frozenset())}})
        self.assertNotIn("B", r.labels)

    def test_valores_continuam_explicitos(self):
        r = run(conditional(ident("c", 1), ident("u", 2), lit(0)), policy=policy_implicito())
        self.assertEqual(r.labels["A"].sources[("u", 2)], FLUXO_INICIAL)
        self.assertEqual(r.labels["A"].sources[("c", 1)], {(True, frozenset())})


# ---------- Robustez ----------
class TestRobustez(unittest.TestCase):
    def test_expressao_fora_do_subconjunto_devolve_etiqueta_vazia(self):
        # 'i++' (UpdateExpression) está fora do subconjunto: não deve rebentar,
        # devolve uma etiqueta vazia
        no = {"type": "UpdateExpression", "operator": "++",
              "argument": ident("i"), "prefix": False, "loc": loc(1)}
        self.assertEqual(run(no).labels, {})


if __name__ == "__main__":
    unittest.main()