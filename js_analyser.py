"""js_analyser: taint analysis tool for JavaScript slices.

    python3 ./js_analyser.py <slice>.js <patterns>.json
    writes ./output/<slice>.output.json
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
    """Output file path for a slice: ./output/<slice>.output.json"""
    nome = os.path.basename(slice_path)       # "foo/slice_1.js" -> "slice_1.js"
    base, extensao = os.path.splitext(nome)   # "slice_1.js" -> base = "slice_1", extensao = ".js"
    return f"./output/{base}.output.json"

def parse_args(argv):
    """Validates the command-line arguments: exactly <slice>.js and <patterns>.json.
    Returns (slice path, patterns path)."""
    # To accept another argument: change this check and the return, and main
    if len(argv) != 3:
        sys.exit("uso: python3 js_analyser.py <slice>.js <patterns>.json")
    return (argv[1], argv[2])

def parse_slice(caminho):
    """Reads the JavaScript slice and returns the esprima AST (dict), with line info."""
    with open(caminho) as f:        # opens the file and closes it automatically at the end
        codigo = f.read()           # the whole file text
    return esprima.parseScript(codigo, loc=True).toDict()

def write_output(resultado, caminho):
    """Writes the list of vulnerabilities as JSON, creating the folder if needed."""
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