import json
import unittest

from vulnerabilities import Vulnerabilities
# Run:  python -m unittest test_vulnerabilities -v

LIMPO = (False, frozenset())
IMPLICITO = (True, frozenset())


def sanitizado(*sans, implicito=False):
    return (implicito, frozenset(sans))


class TestVulnerabilities(unittest.TestCase):
    def test_vazio(self):
        self.assertEqual(Vulnerabilities().to_output(), [])

    def test_um_fluxo(self):
        # the 1a example from the spec: c (line 2) -> e (line 4)
        v = Vulnerabilities()
        v.add("A", ("c", 2), ("e", 4), LIMPO)
        self.assertEqual(v.to_output(), [
            {"vulnerability": "A_1", "source": ["c", 2], "sink": ["e", 4],
             "flows": [["explicit", []]]}])

    def test_mesmo_fluxo_duas_vezes_fica_uma(self):
        # z = y + y: the same flow arrives by two paths
        v = Vulnerabilities()
        v.add("A", ("c", 1), ("e", 4), sanitizado(("s", 2)))
        v.add("A", ("c", 1), ("e", 4), sanitizado(("s", 2)))
        self.assertEqual(v.to_output()[0]["flows"], [["explicit", [["s", 2]]]])

    def test_fluxos_diferentes_no_mesmo_par(self):
        # explicit, implicit and sanitized are 3 flows of the same object
        v = Vulnerabilities()
        v.add("A", ("c", 1), ("e", 5), LIMPO)
        v.add("A", ("c", 1), ("e", 5), IMPLICITO)
        v.add("A", ("c", 1), ("e", 5), sanitizado(("s", 3)))
        out = v.to_output()
        self.assertEqual(len(out), 1)
        self.assertCountEqual(out[0]["flows"], [
            ["explicit", []], ["implicit", []], ["explicit", [["s", 3]]]])

    def test_mesmo_sanitizador_em_linhas_diferentes(self):
        v = Vulnerabilities()
        v.add("A", ("c", 1), ("e", 5), sanitizado(("s", 2)))
        v.add("A", ("c", 1), ("e", 5), sanitizado(("s", 3)))
        self.assertEqual(len(v.to_output()[0]["flows"]), 2)

    def test_varios_sanitizadores_no_mesmo_fluxo(self):
        v = Vulnerabilities()
        v.add("A", ("c", 1), ("e", 3), sanitizado(("s1", 1), ("s2", 2)))
        self.assertEqual(v.to_output()[0]["flows"],
                         [["explicit", [["s1", 1], ["s2", 2]]]])

    def test_um_objeto_por_par_fonte_sink(self):
        # the example from the spec: the same source read on lines 1 and 2
        v = Vulnerabilities()
        v.add("DOM XSS", ("window.location.hash", 1), ("document.write", 3), LIMPO)
        v.add("DOM XSS", ("window.location.hash", 2), ("document.write", 3), LIMPO)
        out = v.to_output()
        self.assertEqual([o["vulnerability"] for o in out], ["DOM XSS_1", "DOM XSS_2"])
        self.assertEqual({tuple(o["source"]) for o in out},
                         {("window.location.hash", 1), ("window.location.hash", 2)})

    def test_numeracao_e_por_padrao(self):
        v = Vulnerabilities()
        v.add("A", ("a", 1), ("e", 3), LIMPO)
        v.add("B", ("b", 2), ("e", 3), LIMPO)
        v.add("A", ("b", 2), ("e", 3), LIMPO)
        nomes = sorted(o["vulnerability"] for o in v.to_output())
        self.assertEqual(nomes, ["A_1", "A_2", "B_1"])

    def test_output_e_json_valido(self):
        v = Vulnerabilities()
        v.add("A", ("c", 1), ("e", 3), sanitizado(("s", 2), implicito=True))
        texto = json.dumps(v.to_output())
        self.assertEqual(json.loads(texto)[0]["flows"], [["implicit", [["s", 2]]]])


if __name__ == "__main__":
    unittest.main()