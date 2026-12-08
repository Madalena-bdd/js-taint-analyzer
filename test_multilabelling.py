import unittest

from multilabel import MultiLabel
from multilabelling import MultiLabelling

# Correr:  python -m unittest test_multilabelling -v
# (precisa do label.py e do multilabel.py completos na mesma pasta)


def ml(padrao, nome, linha):
    """Ajuda para os testes: MultiLabel com uma fonte num padrão."""
    m = MultiLabel()
    m.add_source([padrao], nome, linha)
    return m


class TestGetSet(unittest.TestCase):
    def test_variavel_desconhecida_devolve_none(self):
        self.assertIsNone(MultiLabelling().get("x"))

    def test_set_e_get(self):
        mlg = MultiLabelling()
        mlg.set("x", ml("A", "a", 1))
        self.assertEqual(mlg.get("x").labels["A"].sources,
                         {("a", 1): {(False, frozenset())}})

    def test_set_substitui_o_que_la_estava(self):
        mlg = MultiLabelling()
        mlg.set("x", ml("A", "a", 1))
        mlg.set("x", ml("B", "b", 2))          # x = outra coisa
        self.assertEqual(set(mlg.get("x").labels), {"B"})

    def test_set_guarda_uma_copia(self):
        mlg = MultiLabelling()
        m = ml("A", "a", 1)
        mlg.set("x", m)
        m.add_source(["A"], "z", 9)            # mexe no objeto original
        self.assertEqual(set(mlg.get("x").labels["A"].sources), {("a", 1)})


class TestCopy(unittest.TestCase):
    def test_copia_tem_o_mesmo_conteudo(self):
        mlg = MultiLabelling()
        mlg.set("x", ml("A", "a", 1))
        c = mlg.copy()
        self.assertEqual(c.get("x").labels["A"].sources,
                         mlg.get("x").labels["A"].sources)

    def test_variavel_nova_na_copia_nao_aparece_no_original(self):
        mlg = MultiLabelling()
        mlg.set("x", ml("A", "a", 1))
        c = mlg.copy()
        c.set("y", ml("B", "b", 2))
        self.assertIsNone(mlg.get("y"))

    def test_copia_profunda(self):
        mlg = MultiLabelling()
        mlg.set("x", ml("A", "a", 1))
        c = mlg.copy()
        c.get("x").add_source(["A"], "z", 9)   # mexe DENTRO do MultiLabel da cópia
        self.assertEqual(set(mlg.get("x").labels["A"].sources), {("a", 1)})


class TestCombine(unittest.TestCase):
    def test_variavel_nos_dois_junta_as_etiquetas(self):
        m1 = MultiLabelling()
        m1.set("x", ml("A", "a", 1))
        m2 = MultiLabelling()
        m2.set("x", ml("A", "b", 2))
        r = m1.combine(m2)
        self.assertEqual(set(r.get("x").labels["A"].sources),
                         {("a", 1), ("b", 2)})

    def test_variavel_so_num_dos_lados_fica(self):
        m1 = MultiLabelling()
        m1.set("x", ml("A", "a", 1))
        m2 = MultiLabelling()
        m2.set("y", ml("B", "b", 2))
        r = m1.combine(m2)
        self.assertIsNotNone(r.get("x"))
        self.assertIsNotNone(r.get("y"))

    def test_os_originais_nao_mudam(self):
        m1 = MultiLabelling()
        m1.set("x", ml("A", "a", 1))
        m2 = MultiLabelling()
        m2.set("x", ml("A", "b", 2))
        m1.combine(m2)
        self.assertEqual(set(m1.get("x").labels["A"].sources), {("a", 1)})
        self.assertEqual(set(m2.get("x").labels["A"].sources), {("b", 2)})


if __name__ == "__main__":
    unittest.main()
