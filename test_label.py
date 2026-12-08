import unittest

from label import Label
# Correr:  python -m unittest test_label -v


class TestAddSource(unittest.TestCase):
    def test_nova_fonte_tem_fluxo_explicito_sem_sanitizadores(self):
        l = Label()
        l.add_source("a", 1)
        self.assertEqual(l.sources, {("a", 1): {(False, frozenset())}})

    def test_mesma_fonte_duas_vezes_nao_duplica(self):
        l = Label()
        l.add_source("a", 1)
        l.add_source("a", 1)
        self.assertEqual(len(l.sources), 1)
        self.assertEqual(len(l.sources[("a", 1)]), 1)

    def test_fontes_diferentes_sao_chaves_diferentes(self):
        l = Label()
        l.add_source("a", 1)
        l.add_source("a", 2)  # mesma nome, outra linha
        l.add_source("b", 2)
        self.assertEqual(set(l.sources), {("a", 1), ("a", 2), ("b", 2)})


class TestAddSanitizer(unittest.TestCase):
    def test_todos_os_fluxos_ganham_o_sanitizador(self):
        l = Label()
        l.sources = {("a", 1): {(False, frozenset()),
                                (False, frozenset({("s1", 2)}))}}
        r = l.add_sanitizer("s2", 3)
        self.assertEqual(r.sources, {("a", 1): {
            (False, frozenset({("s2", 3)})),
            (False, frozenset({("s1", 2), ("s2", 3)}))}})

    def test_o_original_nao_muda(self):
        l = Label()
        l.add_source("a", 1)
        l.add_sanitizer("s", 2)
        self.assertEqual(l.sources, {("a", 1): {(False, frozenset())}})


class TestCombine(unittest.TestCase):
    def test_mesma_fonte_junta_os_fluxos(self):
        x = Label()
        x.add_source("document.URL", 1)
        y = x.add_sanitizer("DOMPurify.sanitize", 2)
        z = x.combine(y)
        self.assertEqual(z.sources, {("document.URL", 1): {
            (False, frozenset()),
            (False, frozenset({("DOMPurify.sanitize", 2)}))}})

    def test_fontes_diferentes_ficam_as_duas(self):
        a = Label()
        a.add_source("a", 1)
        b = Label()
        b.add_source("b", 2)
        self.assertEqual(set(a.combine(b).sources), {("a", 1), ("b", 2)})

    def test_os_originais_nao_mudam(self):
        a = Label()
        a.add_source("a", 1)
        b = Label()
        b.add_source("b", 2)
        a.combine(b)
        self.assertEqual(set(a.sources), {("a", 1)})
        self.assertEqual(set(b.sources), {("b", 2)})


class TestCopy(unittest.TestCase):
    def test_copia_e_igual(self):
        l = Label()
        l.add_source("a", 1)
        self.assertEqual(l.copy().sources, l.sources)

    def test_copia_e_independente(self):
        l = Label()
        l.add_source("a", 1)
        c = l.copy()
        c.add_source("b", 2)                       # nova chave na cópia
        c.sources[("a", 1)].add((True, frozenset()))  # novo fluxo na cópia
        self.assertEqual(l.sources, {("a", 1): {(False, frozenset())}})


class TestMarkImplicit(unittest.TestCase):
    def test_todos_os_fluxos_passam_a_implicitos(self):
        l = Label()
        l.sources = {("y", 1): {(False, frozenset()),
                                (False, frozenset({("s", 2)}))}}
        r = l.mark_implicit()
        self.assertEqual(r.sources, {("y", 1): {
            (True, frozenset()),
            (True, frozenset({("s", 2)}))}})

    def test_o_original_nao_muda(self):
        l = Label()
        l.add_source("y", 1)
        l.mark_implicit()
        self.assertEqual(l.sources, {("y", 1): {(False, frozenset())}})


if __name__ == "__main__":
    unittest.main()
