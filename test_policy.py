import json
import os
import tempfile
import unittest

from policy import Policy, casa
# Run:  python -m unittest test_policy -v


# patterns from the spec example (section "Vulnerability patterns")
PADROES = [
    {
        "vulnerability": "Command Injection",
        "sources": ["req.headers", "fs.readFile"],
        "sanitizers": ["shellescape"],
        "sinks": ["child_process.exec", "child_process.execSync"],
        "implicit": "no",
    },
    {
        "vulnerability": "DOM XSS",
        "sources": ["document.referrer", "document.URL", "window.location.hash"],
        "sanitizers": ["DOMPurify.sanitize"],
        "sinks": ["document.write", "innerHTML", {"name": "setAttribute", "args": [1]}],
        "implicit": "yes",
    },
]


# ----- matching names: the spec examples, one by one -----

class TestCasa(unittest.TestCase):
    def test_innerHTML(self):
        self.assertTrue(casa("innerHTML", "innerHTML"))
        self.assertTrue(casa("div.innerHTML", "innerHTML"))
        self.assertTrue(casa("document.body.innerHTML", "innerHTML"))
        self.assertTrue(casa("div.innerHTML.length", "innerHTML"))

    def test_DOMPurify(self):
        self.assertTrue(casa("DOMPurify.sanitize", "DOMPurify.sanitize"))
        self.assertTrue(casa("window.DOMPurify.sanitize", "DOMPurify.sanitize"))
        self.assertFalse(casa("x.sanitize", "DOMPurify.sanitize"))
        self.assertFalse(casa("DOMPurify", "DOMPurify.sanitize"))

    def test_document_write(self):
        self.assertTrue(casa("document.write", "document.write"))
        self.assertTrue(casa("window.document.write", "document.write"))
        self.assertFalse(casa("write", "document.write"))
        self.assertFalse(casa("w.write", "document.write"))

    def test_segmentos_inteiros(self):
        self.assertFalse(casa("isURL", "URL"))
        self.assertFalse(casa("mysanitize", "sanitize"))
        self.assertFalse(casa("document.URLs", "document.URL"))

    def test_fonte_casa_com_os_seus_campos(self):
        self.assertTrue(casa("window.location.hash", "window.location"))
        self.assertTrue(casa("window.location.hash.substring", "window.location"))

    def test_segmentos_seguidos(self):
        # "a.c" does not match "a.b.c": the segments must be consecutive
        self.assertFalse(casa("a.b.c", "a.c"))


# ----- the Policy -----

class TestPolicy(unittest.TestCase):
    def setUp(self):
        self.policy = Policy(PADROES)

    def test_pattern_names(self):
        self.assertEqual(self.policy.pattern_names(), ["Command Injection", "DOM XSS"])

    def test_sources_matching(self):
        self.assertEqual(self.policy.sources_matching("window.location.hash"),
                         {"DOM XSS": ["window.location.hash"]})
        self.assertEqual(self.policy.sources_matching("x"), {})

    def test_fonte_em_varios_padroes(self):
        p = Policy([
            {"vulnerability": "A", "sources": ["a"], "sanitizers": [], "sinks": [], "implicit": "no"},
            {"vulnerability": "B", "sources": ["a"], "sanitizers": [], "sinks": [], "implicit": "no"},
        ])
        self.assertEqual(p.sources_matching("a"), {"A": ["a"], "B": ["a"]})

    def test_varios_nomes_do_mesmo_padrao(self):
        # spec: with the sources location and hash, reading window.location.hash
        # gives both sources
        p = Policy([{"vulnerability": "A", "sources": ["location", "hash"],
                     "sanitizers": [], "sinks": [], "implicit": "no"}])
        self.assertEqual(p.sources_matching("window.location.hash"),
                         {"A": ["location", "hash"]})

    def test_sanitizers_matching(self):
        self.assertEqual(self.policy.sanitizers_matching("window.DOMPurify.sanitize"),
                         {"DOM XSS": ["DOMPurify.sanitize"]})
        self.assertEqual(self.policy.sanitizers_matching("sanitize"), {})

    def test_sink_simples_tem_args_none(self):
        self.assertEqual(self.policy.sinks_matching("document.write"),
                         {"DOM XSS": [("document.write", None)]})

    def test_sink_campo(self):
        self.assertEqual(self.policy.sinks_matching("div.innerHTML"),
                         {"DOM XSS": [("innerHTML", None)]})

    def test_sink_com_args(self):
        self.assertEqual(self.policy.sinks_matching("element.setAttribute"),
                         {"DOM XSS": [("setAttribute", [1])]})

    def test_sink_que_nao_casa(self):
        self.assertEqual(self.policy.sinks_matching("write"), {})

    def test_is_implicit(self):
        self.assertTrue(self.policy.is_implicit("DOM XSS"))
        self.assertFalse(self.policy.is_implicit("Command Injection"))

    def test_nao_altera_os_padroes(self):
        # changing what the Policy returns must not break the Policy
        self.policy.sinks_matching("element.setAttribute")["DOM XSS"][0][1].append(7)
        self.assertEqual(self.policy.sinks_matching("element.setAttribute"),
                         {"DOM XSS": [("setAttribute", [1])]})

    def test_from_file(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = os.path.join(pasta, "p.json")
            with open(caminho, "w") as f:
                json.dump(PADROES, f)
            p = Policy.from_file(caminho)
        self.assertEqual(p.pattern_names(), ["Command Injection", "DOM XSS"])


if __name__ == "__main__":
    unittest.main()