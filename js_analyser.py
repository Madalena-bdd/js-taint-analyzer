"""js_analyser: ferramenta de análise de taint para slices de JavaScript.

    python3 ./js_analyser.py <slice>.js <patterns>.json
    escreve ./output/<slice>.output.json
"""

import json
import os
import sys

import esprima
from eval_stmt import exec_stmt
from multilabel import MultiLabel
from multilabelling import MultiLabelling
from policy import Policy
from vulnerabilities import Vulnerabilities

def output_path(slice_path):
    """Caminho do ficheiro de saída para um slice: ./output/<slice>.output.json"""
    nome = os.path.basename(slice_path)       # "foo/slice_1.js" → "slice_1.js"
    base, extensao = os.path.splitext(nome)   # "slice_1.js" → base = "slice_1", extensao = ".js"
    return f"./output/{base}.output.json"

def parse_args(argv):
    """Valida os argumentos da linha de comandos: exatamente <slice>.js e <patterns>.json.
    Devolve (caminho_do_slice, caminho_dos_padroes)."""
    if len(argv) != 3:
        sys.exit("uso: python3 js_analyser.py <slice>.js <patterns>.json")
    return (argv[1], argv[2])

def parse_slice(caminho):
    """Lê o slice JavaScript e devolve a AST (dicionário) do esprima, com as linhas."""
    with open(caminho) as f:        # abre o ficheiro e fecha-o sozinho no fim
        codigo = f.read()           # o texto todo do ficheiro
    return esprima.parseScript(codigo, loc=True).toDict()

def write_output(resultado, caminho):
    """Escreve a lista de vulnerabilidades em JSON, criando a pasta se não existir."""
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "w") as f:
        json.dump(resultado, f, indent=2)

def main(argv):
    caminho_slice, caminho_padroes = parse_args(argv)
    arvore = parse_slice(caminho_slice)
    policy = Policy.from_file(caminho_padroes)
    vulns = Vulnerabilities()
    exec_stmt(arvore, policy, MultiLabelling(), vulns, MultiLabel())
    write_output(vulns.to_output(), output_path(caminho_slice))

if __name__ == "__main__":
    main(sys.argv)