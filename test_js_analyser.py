import unittest

from js_analyser import output_path, parse_args, parse_slice, write_output, main
import os
import tempfile
import json


class TestOutputPath(unittest.TestCase):
    def test_usa_o_nome_do_slice_na_pasta_output(self):
        self.assertEqual(output_path("foo/slice_1.js"), "./output/slice_1.output.json")

    def test_slice_na_pasta_atual(self):
        self.assertEqual(output_path("slice_2.js"), "./output/slice_2.output.json")

    def test_nome_com_pontos(self):
        self.assertEqual(output_path("a/b/my.slice.js"), "./output/my.slice.output.json")


class TestParseArgs(unittest.TestCase):
    def test_dois_argumentos(self):
        self.assertEqual(parse_args(["js_analyser.py", "a.js", "p.json"]),
                         ("a.js", "p.json"))

    def test_poucos_argumentos(self):
        with self.assertRaises(SystemExit):
            parse_args(["js_analyser.py", "a.js"])

    def test_demasiados_argumentos(self):
        with self.assertRaises(SystemExit):
            parse_args(["js_analyser.py", "a.js", "p.json", "x"])


class TestParseSlice(unittest.TestCase):
    def test_devolve_a_ast_do_slice(self):
        with tempfile.TemporaryDirectory() as pasta:   # temporary folder, deleted at the end
            caminho = os.path.join(pasta, "s.js")
            with open(caminho, "w") as f:
                f.write("x = a;\ny = x;")
            ast = parse_slice(caminho)
        self.assertEqual(ast["type"], "Program")
        self.assertEqual(len(ast["body"]), 2)

    def test_a_ast_tem_as_linhas(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = os.path.join(pasta, "s.js")
            with open(caminho, "w") as f:
                f.write("x = a;\ny = x;")
            ast = parse_slice(caminho)
        self.assertEqual(ast["body"][1]["loc"]["start"]["line"], 2)


class TestWriteOutput(unittest.TestCase):
    def test_escreve_o_json_e_cria_a_pasta(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = os.path.join(pasta, "output", "s.output.json")  # the output folder does not exist yet
            resultado = [{"vulnerability": "X_1", "source": ["a", 1],
                          "sink": ["out", 2], "flows": [["explicit", []]]}]
            write_output(resultado, caminho)
            with open(caminho) as f:
                lido = json.load(f)
        self.assertEqual(lido, resultado)

class TestMain(unittest.TestCase):
    def test_fluxo_simples_de_ponta_a_ponta(self):
        antes = os.getcwd()
        with tempfile.TemporaryDirectory() as pasta:
            caminho_slice = os.path.join(pasta, "s.js")
            caminho_padroes = os.path.join(pasta, "p.json")
            with open(caminho_slice, "w") as f:
                f.write("a = b();\ne(a);\n")
            with open(caminho_padroes, "w") as f:
                json.dump([{"vulnerability": "A", "sources": ["b"],
                            "sanitizers": [], "sinks": ["e"],
                            "implicit": "no"}], f)
            os.chdir(pasta)                       # the output goes to ./output
            try:
                main(["js_analyser.py", caminho_slice, caminho_padroes])
            finally:
                os.chdir(antes)                   # always goes back to the previous folder
            with open(os.path.join(pasta, "output", "s.output.json")) as f:
                saida = json.load(f)
        self.assertEqual(saida, [{
            "vulnerability": "A_1",
            "source": ["b", 1],
            "sink": ["e", 2],
            "flows": [["explicit", []]],
        }])

if __name__ == "__main__":
    unittest.main()