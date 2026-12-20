"""Vulnerabilities: junta os fluxos ilegais encontrados e gera o output.

Durante a análise, sempre que um valor contaminado chega a um sink,
o eval_expr / eval_stmt chama:

    vulns.add(padrao, fonte, sink, fluxo)

  padrao  nome do padrão                  ex.: "DOM XSS"
  fonte   (nome, linha)                   ex.: ("document.URL", 1)
  sink    (nome, linha)                   ex.: ("document.write", 3)
  fluxo   (é_implícito, sanitizadores)    ex.: (False, frozenset({("DOMPurify.sanitize", 2)}))

No fim, to_output() devolve a lista no formato do enunciado (secção Output):
  - UM objeto por cada (padrão, fonte, sink);
  - "vulnerability" = nome do padrão + "_" + número (1, 2, ... por padrão);
  - "flows" = os fluxos DIFERENTES, cada um ["explicit" | "implicit", [[san, linha], ...]].
"""


class Vulnerabilities:
    def __init__(self):
        # (padrão, fonte, sink) -> conjunto de fluxos
        # é um conjunto: o mesmo fluxo por dois caminhos fica só uma vez
        self.registos = {}

    def add(self, padrao, fonte, sink, fluxo):
        """Regista um fluxo ilegal de `fonte` para `sink` no padrão `padrao`."""
        chave = (padrao, tuple(fonte), tuple(sink))
        self.registos.setdefault(chave, set()).add(fluxo)

    def to_output(self):
        """A lista de vulnerabilidades no formato do output (pronta para json.dump).
        A ordem não interessa ao validate.py, mas ordenamos para o resultado
        ser sempre igual (fácil de comparar e de testar)."""
        resultado = []
        contador = {}                              # padrão -> último número usado
        for padrao, fonte, sink in sorted(self.registos):
            contador[padrao] = contador.get(padrao, 0) + 1
            fluxos = self.registos[(padrao, fonte, sink)]
            resultado.append({
                "vulnerability": f"{padrao}_{contador[padrao]}",
                "source": [fonte[0], fonte[1]],
                "sink": [sink[0], sink[1]],
                "flows": sorted(_fluxo_para_json(f) for f in fluxos),
            })
        return resultado


def _fluxo_para_json(fluxo):
    """(True, frozenset({("s", 3)}))  ->  ["implicit", [["s", 3]]]"""
    implicito, sanitizadores = fluxo
    tipo = "implicit" if implicito else "explicit"
    return [tipo, sorted([nome, linha] for nome, linha in sanitizadores)]
