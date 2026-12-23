"""Vulnerabilities: collects the illegal flows found and generates the output.

During the analysis, whenever a tainted value reaches a sink,
eval_expr / eval_stmt calls:

    vulns.add(padrao, fonte, sink, fluxo)

  padrao  pattern name                    e.g. "DOM XSS"
  fonte   (name, line)                    e.g. ("document.URL", 1)
  sink    (name, line)                    e.g. ("document.write", 3)
  fluxo   (is_implicit, sanitizers)       e.g. (False, frozenset({("DOMPurify.sanitize", 2)}))

At the end, to_output() returns the list in the spec format (section Output):
  - one object per (pattern, source, sink);
  - "vulnerability" = pattern name + "_" + number (1, 2, ... per pattern);
  - "flows" = the different flows, each ["explicit" | "implicit", [[san, line], ...]].
"""


class Vulnerabilities:
    def __init__(self):
        # (pattern, source, sink) -> set of flows
        # it is a set: the same flow by two paths is kept only once
        self.registos = {}

    def add(self, padrao, fonte, sink, fluxo):
        """Records an illegal flow from `fonte` to `sink` in pattern `padrao`."""
        # To change what is reported (e.g. ignore the sanitized flows: if fluxo[1]: return): here
        chave = (padrao, tuple(fonte), tuple(sink))
        self.registos.setdefault(chave, set()).add(fluxo)

    def to_output(self):
        """The list of vulnerabilities in the output format (ready for json.dump).
        The order does not matter to validate.py, but we sort it so the result
        is always the same (easy to compare and test)."""
        resultado = []
        contador = {}                              # pattern -> last number used
        for padrao, fonte, sink in sorted(self.registos):
            contador[padrao] = contador.get(padrao, 0) + 1   # A_1, A_2, B_1, ...
            fluxos = self.registos[(padrao, fonte, sink)]
            # one object of the output; a new output key goes here
            resultado.append({
                "vulnerability": f"{padrao}_{contador[padrao]}",
                "source": [fonte[0], fonte[1]],
                "sink": [sink[0], sink[1]],
                "flows": sorted(_fluxo_para_json(f) for f in fluxos),
            })
        return resultado


def _fluxo_para_json(fluxo):
    """(True, frozenset({("s", 3)}))  ->  ["implicit", [["s", 3]]]"""
    # To change how each flow is written in the output: here
    implicito, sanitizadores = fluxo
    tipo = "implicit" if implicito else "explicit"
    # sorted() turns the frozenset into a list: JSON has no sets
    return [tipo, sorted([nome, linha] for nome, linha in sanitizadores)]