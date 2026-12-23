"""End-to-end tests: runs js_analyser.py on every slice of the repository and
compares the output with the expected one, using slices/validate.py.

    python3 -m unittest test_slices

A new slice needs no code: a folder with <slice>.js, <slice>.patterns.json and
<slice>.output.json in one of the folders below is found automatically.
"""

import glob
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

RAIZ = os.path.dirname(os.path.abspath(__file__))
VALIDATE = os.path.join(RAIZ, "slices", "validate.py")


def run(args, pasta):
    """Runs a Python script inside `pasta`, as in the command line."""
    return subprocess.run([sys.executable] + args, cwd=pasta, timeout=60,
                          capture_output=True, text=True)


def check_slice(caminho):
    """Analyses the slice and returns what is wrong ("" if nothing is)."""
    base = caminho[:-len(".js")]                  # "slices/T33-01/ordem"
    with tempfile.TemporaryDirectory() as pasta:  # the output goes to pasta/output
        r = run([os.path.join(RAIZ, "js_analyser.py"), caminho, base + ".patterns.json"], pasta)
        if r.returncode != 0 or r.stderr:
            return "js_analyser.py failed:\n" + r.stderr

        saida = os.path.join(pasta, "output", os.path.basename(base) + ".output.json")
        v = run([VALIDATE, "-o", saida, "-t", base + ".output.json"], pasta)
        # validate.py exits with 0 even if the flows differ: we have to read what it prints
        if v.returncode != 0 or "MISSING FLOWS" in v.stdout or "WRONG FLOWS" in v.stdout:
            return v.stdout + v.stderr
    return ""


class TestSlices(unittest.TestCase):
    def check_folder(self, nome):
        """Checks all the slices of a folder; each one that fails is reported by its path."""
        caminhos = sorted(glob.glob(os.path.join(RAIZ, nome, "*", "*.js")))
        self.assertTrue(caminhos, f"no slices in {nome}")
        with ThreadPoolExecutor(4) as executor:   # 4 at a time, to be faster
            erros = list(executor.map(check_slice, caminhos))
        for caminho, erro in zip(caminhos, erros):
            with self.subTest(slice=os.path.relpath(caminho, RAIZ)):
                if erro:
                    self.fail(erro)

    def test_official(self):
        self.check_folder("slices-official")

    def test_community(self):
        self.check_folder("slices")

    def test_bonus(self):
        self.check_folder("slices-bonus")


if __name__ == "__main__":
    unittest.main()
