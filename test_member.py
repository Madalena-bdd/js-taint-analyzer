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

    def test_brackets(self):
        self.assertEqual(full_name(expressao("a[i];")), "a")
        self.assertEqual(full_name(expressao("a[0].b;")), "a.b")
        self.assertEqual(full_name(expressao('a["b"];')), "a.b")
        self.assertEqual(full_name(expressao('a["b.c"];')), "a")

    def test_no_name(self):
        with self.assertRaises(NotImplementedError):
            full_name(expressao("f();"))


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


class TestBrackets(unittest.TestCase):
    def test_read_an_element_of_a_tainted_array(self):
        r = analisa("a = c();\ne(a[0]);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})

    def test_array_joins_its_elements(self):
        r = analisa("a = [1, , c()];\ne(a);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})

    def test_write_taints_the_array(self):
        r = analisa("a = [];\na[0] = c();\ne(a[1]);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_clean_write_does_not_clean_the_other_elements(self):
        r = analisa('a = c();\na[0] = "";\ne(a[1]);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_clean_write_to_a_field_of_an_element(self):
        # els[0].x and els[1].x are different fields
        r = analisa('els = c();\nels[0].x = "";\ne(els[1].x);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_clean_write_does_not_clean_the_fields(self):
        r = analisa('a.f = c();\na[0] = "";\ne(a.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_assigning_the_whole_array_cleans_it(self):
        r = analisa("a = c();\na = [];\ne(a[0]);", padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_array_never_assigned_is_still_a_default_source(self):
        r = analisa("a[0] = 1;\ne(a[1]);", padrao([], ["e"]))
        self.assertEqual(r, {("a", 2, "e", 2)})

    def test_position_flows_to_the_value_read(self):
        r = analisa("a = [1, 2];\ne(a[c()]);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 2)})

    def test_position_flows_to_the_array_written(self):
        r = analisa("a = [];\na[c()] = 1;\ne(a);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_string_is_the_same_field_as_the_dot(self):
        r = analisa('o = {};\no["f"] = c();\ne(o.f);\no["f"] = "";\ne(o.f);',
                    padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_string_matches_source_and_sinks(self):
        r = analisa('x = document["URL"];\ndocument["write"](x);\nel["innerHTML"] = x;',
                    padrao(["document.URL"], ["document.write", "innerHTML"]))
        self.assertEqual(r, {("document.URL", 1, "document.write", 2),
                             ("document.URL", 1, "innerHTML", 3)})

    def test_field_sink_of_an_element(self):
        r = analisa("els[0].innerHTML = c();", padrao(["c"], ["innerHTML"]))
        self.assertEqual(r, {("c", 1, "innerHTML", 1)})

    def test_method_of_an_element(self):
        r = analisa("a = [c()];\ne(a[0].trim());", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})

    def test_sinks_inside_brackets_are_checked(self):
        r = analisa("a = [];\na[e(c())] = 1;", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 2)})

    def test_brackets_on_a_nameless_object(self):
        r = analisa("e(f(c())[0]);\nf()[0] = 1;", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 1)})

    def test_chained_assignment_does_not_read_the_old_array(self):
        r = analisa("a = c();\nb = a[0] = 1;\ne(b);", padrao(["c"], ["e"]))
        self.assertEqual(r, set())


class TestFieldAssignedInOneBranch(unittest.TestCase):
    """If the branch does not run, x.f still comes from x."""

    def test_field_keeps_the_value_of_the_object(self):
        r = analisa('x = c();\nif (1) { x.f = ""; }\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_field_of_a_clean_object_is_not_a_default_source(self):
        r = analisa('x = "";\nif (1) { x.f = c(); }\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_in_a_while(self):
        r = analisa('x = c();\nwhile (1) { x.f = ""; }\ne(x.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 3)})

    def test_object_never_assigned_is_still_a_default_source(self):
        r = analisa('if (1) { x.f = ""; }\ne(x.f);', padrao([], ["e"]))
        self.assertEqual(r, {("x.f", 2, "e", 2)})


class TestFieldOfAMaybeAssignedObject(unittest.TestCase):
    """If x may not have been assigned, x.f may not have been either."""

    def test_field_is_also_a_default_source(self):
        r = analisa("if (1) { x = c(); }\ne(x.f);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2), ("x.f", 2, "e", 2)})

    def test_reported_by_the_pattern_name(self):
        r = analisa("if (1) { x = 1; }\ne(x.f);", padrao(["f"], ["e"]))
        self.assertEqual(r, {("f", 2, "e", 2)})

    def test_assigned_in_both_branches(self):
        r = analisa("if (1) { x = c(); } else { x = 1; }\ne(x.f);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})


class TestObjectCarriesItsFields(unittest.TestCase):
    """Whoever receives the object also receives its fields."""

    def test_object_with_a_tainted_field(self):
        r = analisa('o = "";\no.f = c();\ne(o);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_object_never_assigned(self):
        r = analisa("o.f = c();\ne(o);", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2), ("o", 2, "e", 2)})

    def test_nested_fields(self):
        r = analisa('o = "";\no.a.b = c();\ne(o);\ne(o.a);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3), ("c", 2, "e", 4)})

    def test_copy_of_the_object(self):
        r = analisa('o = "";\no.f = c();\np = o;\ne(p.f);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 4)})

    def test_other_field_is_not_tainted(self):
        r = analisa('o = "";\no.f = c();\ne(o.g);', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_cleaned_field(self):
        r = analisa('o = "";\no.f = c();\no.f = "";\ne(o);', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_only_whole_segments(self):
        r = analisa('o = "";\nox.f = c();\ne(o);', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_unknown_position_may_be_any_field(self):
        r = analisa('o = "";\nk = "f";\no.f = c();\ne(o[k]);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 3, "e", 4)})

    def test_method_of_the_object(self):
        # the method may use any field of its object
        r = analisa('o = "";\no.f = c();\ny = o.m();\ne(y);', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 4)})

    def test_method_of_a_field(self):
        r = analisa('o.a = "";\no.a.f = c();\ne(o.a.m());', padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 2, "e", 3)})

    def test_method_of_an_object_never_assigned(self):
        # comes from the field, but o itself is not a source (official slice 12)
        r = analisa("o.f = c();\ne(o.m());", padrao(["c"], ["e"]))
        self.assertEqual(r, {("c", 1, "e", 2)})

    def test_method_of_another_field_is_not_tainted(self):
        r = analisa('o.a = "";\no.b = c();\ne(o.a.m());', padrao(["c"], ["e"]))
        self.assertEqual(r, set())

    def test_tainted_field_does_not_taint_the_sink_method(self):
        # only the arguments of a sink are sensitive, not its object
        r = analisa('o.f = c();\no.e("x");', padrao(["c"], ["e"]))
        self.assertEqual(r, set())


if __name__ == "__main__":
    unittest.main()