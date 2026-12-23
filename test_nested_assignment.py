import unittest

import esprima

from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
from policy import Policy
from vulnerabilities import Vulnerabilities
# Run:  python -m unittest test_nested_assignment -v


def analisa(codigo, implicit="no"):
    """{(source, line, sink, line)} for the sources c and d, sanitizer s and sink e."""
    policy = Policy([{"vulnerability": "A", "sources": ["c", "d"],
                      "sanitizers": ["s"], "sinks": ["e", "innerHTML"],
                      "implicit": implicit}])
    vulns = Vulnerabilities()
    arvore = esprima.parseScript(codigo, loc=True).toDict()
    exec_stmt(arvore, policy, MultiLabelling(), vulns, MultiLabel())
    return {(*fonte, *sink): fluxos for (_, fonte, sink), fluxos in vulns.registos.items()}


class TestNestedAssignment(unittest.TestCase):
    """An assignment inside another expression: it has a value and changes the state."""

    def fluxos(self, codigo, esperado, implicit="no"):
        self.assertEqual(set(analisa(codigo, implicit)), esperado)

    def test_in_an_argument(self):
        self.fluxos("e(x = c());", {("c", 1, "e", 1)})

    def test_variable_is_assigned_after_the_call(self):
        self.fluxos("f(x = c());\ne(x);", {("c", 1, "e", 2)})

    def test_replaces_the_old_value(self):
        self.fluxos('x = c();\nf(x = "");\ne(x);', set())

    def test_in_an_operand(self):
        self.fluxos("y = (x = c()) + 1;\ne(y);\ne(x);", {("c", 1, "e", 2), ("c", 1, "e", 3)})

    def test_left_operand_is_read_before(self):
        self.fluxos('x = c();\ny = x + (x = "");\ne(y);\ne(x);', {("c", 1, "e", 3)})

    def test_object_is_read_before_the_arguments(self):
        self.fluxos('x = c();\ny = x.f(x = "");\ne(y);', {("c", 1, "e", 3)})

    def test_target_is_a_sink(self):
        self.fluxos("f(div.innerHTML = c());", {("c", 1, "innerHTML", 1)})

    def test_compound(self):
        self.fluxos("x = c();\nf(x += 1);\ne(x);", {("c", 1, "e", 3)})

    def test_chained_value_is_evaluated_once(self):
        # e(w) runs before w[0] is assigned: w is only read on line 1, unsanitized
        r = analisa("x = w[0] = s(e(w));")
        self.assertEqual(r, {("w", 1, "e", 1): {(False, frozenset())}})

    def test_through_a_sanitizer(self):
        r = analisa("e(s(x = c()));\ne(x);")
        self.assertEqual(r, {("c", 1, "e", 1): {(False, frozenset({("s", 1)}))},
                             ("c", 1, "e", 2): {(False, frozenset())}})

    def test_the_given_state_does_not_change(self):
        mlg = MultiLabelling()
        arvore = esprima.parseScript("f(x = 1);\nif (y = 1) {}\nwhile (z = 1) {}", loc=True).toDict()
        exec_stmt(arvore, Policy([]), mlg, Vulnerabilities(), MultiLabel())
        self.assertEqual(mlg.map, {})

    # ----- if -----

    def test_in_the_condition_of_an_if(self):
        self.fluxos("if (x = c()) {\ne(x);\n}\ne(x);", {("c", 1, "e", 2), ("c", 1, "e", 4)})

    def test_condition_of_an_if_is_implicit(self):
        r = analisa("if (x = c()) {\ny = 1;\n} else {\ny = 2;\n}\ne(y);", "yes")
        self.assertEqual(r, {("c", 1, "e", 6): {(True, frozenset())}})

    # ----- while -----

    def test_in_the_condition_of_a_while(self):
        self.fluxos("while (x = c()) {\ne(x);\n}\ne(x);", {("c", 1, "e", 2), ("c", 1, "e", 4)})

    def test_condition_replaces_what_the_body_assigned(self):
        # x = d() is always lost: the condition runs again before anyone reads x
        self.fluxos("while (x = c()) {\nx = d();\n}\ne(x);", {("c", 1, "e", 4)})

    def test_while_propagates_from_the_body_to_the_condition(self):
        self.fluxos('y = "";\nwhile (x = y) {\ny = c();\n}\ne(x);', {("c", 3, "e", 5)})

    # ----- parts that may not run -----

    def test_logical_right_side_may_not_run(self):
        self.fluxos('x = c();\ny = 1 && (x = "");\ne(x);', {("c", 1, "e", 3)})

    def test_logical_left_side_always_runs(self):
        self.fluxos('x = c();\ny = (x = "") && 1;\ne(x);', set())

    def test_conditional_joins_the_two_branches(self):
        self.fluxos('x = "";\ny = 1 ? (x = c()) : (x = d());\ne(x);',
                    {("c", 2, "e", 3), ("d", 2, "e", 3)})

    def test_conditional_one_branch_does_not_change_the_other(self):
        self.fluxos('x = c();\ny = 1 ? (x = "") : x;\ne(y);', {("c", 1, "e", 3)})


if __name__ == "__main__":
    unittest.main()
