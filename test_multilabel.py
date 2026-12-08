import unittest

from multilabel import MultiLabel

# Correr:  python -m unittest test_multilabel -v
# (precisa do label.py completo na mesma pasta)


def com_fonte(padrao, nome, linha):
    """Ajuda para os testes: MultiLabel com uma fonte num padrão."""
    m = MultiLabel()
    m.add_source([padrao], nome, linha)
    return m


class TestAddSource(unittest.TestCase):
    def test_so_nos_padroes_indicados(self):
        m = MultiLabel()
        m.add_source(["A"], "a", 1)
        self.assertEqual(set(m.labels), {"A"})
        self.assertEqual(m.labels["A"].sources,
                         {("a", 1): {(False, frozenset())}})

    def test_o_mesmo_nome_pode_ser_fonte_de_dois_padroes(self):
        m = MultiLabel()
        m.add_source(["A", "B"], "x", 3)
        self.assertEqual(set(m.labels), {"A", "B"})
        self.assertEqual(m.labels["A"].sources, m.labels["B"].sources)

    def test_lista_vazia_nao_cria_nada(self):
        m = MultiLabel()
        m.add_source([], "x", 3)
        self.assertEqual(m.labels, {})


class TestAddSanitizer(unittest.TestCase):
    def test_so_o_padrao_do_sanitizador_muda(self):
        m = MultiLabel()
        m.add_source(["A", "B"], "x", 1)
        r = m.add_sanitizer(["A"], "clean", 2)
        self.assertEqual(r.labels["A"].sources, {("x", 1): {
            (False, frozenset({("clean", 2)}))}})
        self.assertEqual(r.labels["B"].sources, {("x", 1): {
            (False, frozenset())}})

    def test_padrao_sem_label_nao_cria_label(self):
        m = com_fonte("A", "a", 1)
        r = m.add_sanitizer(["B"], "clean", 2)
        self.assertEqual(set(r.labels), {"A"})
        self.assertEqual(r.labels["A"].sources, {("a", 1): {
            (False, frozenset())}})

    def test_o_original_nao_muda(self):
        m = com_fonte("A", "a", 1)
        m.add_sanitizer(["A"], "clean", 2)
        self.assertEqual(m.labels["A"].sources, {("a", 1): {
            (False, frozenset())}})



class TestCombine(unittest.TestCase):
    def test_une_padrao_a_padrao(self):
        m1 = com_fonte("A", "a", 1)
        m2 = m1.add_sanitizer(["A"], "clean", 2)
        m2.add_source(["B"], "b", 2)
        r = m1.combine(m2)
        self.assertEqual(r.labels["A"].sources, {("a", 1): {
            (False, frozenset()),
            (False, frozenset({("clean", 2)}))}})
        self.assertEqual(set(r.labels), {"A", "B"})

    def test_os_originais_nao_mudam(self):
        m1 = com_fonte("A", "a", 1)
        m2 = com_fonte("B", "b", 2)
        m1.combine(m2)
        self.assertEqual(set(m1.labels), {"A"})
        self.assertEqual(set(m2.labels), {"B"})



class TestCopy(unittest.TestCase):
    def test_copia_e_independente(self):
        m = com_fonte("A", "a", 1)
        c = m.copy()
        c.add_source(["A"], "b", 2)       # mexe num Label da cópia
        c.add_source(["B"], "c", 3)       # cria um Label novo na cópia
        self.assertEqual(set(m.labels), {"A"})
        self.assertEqual(set(m.labels["A"].sources), {("a", 1)})


class TestMarkImplicit(unittest.TestCase):
    def test_todos_os_labels_ficam_implicitos(self):
        m = MultiLabel()
        m.add_source(["A", "B"], "y", 1)
        r = m.mark_implicit()
        for p in ("A", "B"):
            self.assertEqual(r.labels[p].sources, {("y", 1): {
                (True, frozenset())}})

    def test_o_original_nao_muda(self):
        m = com_fonte("A", "y", 1)
        m.mark_implicit()
        self.assertEqual(m.labels["A"].sources, {("y", 1): {
            (False, frozenset())}})


if __name__ == "__main__":
    unittest.main()
