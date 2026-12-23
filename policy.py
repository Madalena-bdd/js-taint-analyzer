"""Policy: the vulnerability patterns and the questions about names.

Answers questions like "is this name a source / sanitizer / sink of which
patterns?", using the name-matching rule from the spec (section "Vulnerability
patterns"): a pattern name matches every full name that contains it as a
sequence of whole segments (separated by dots).

    casa("window.location.hash", "location.hash")  -> True
    casa("isURL", "URL")                           -> False

Format of each pattern, as it comes in the JSON:
    {"vulnerability": "DOM XSS",
     "sources":    ["document.URL", ...],
     "sanitizers": ["DOMPurify.sanitize", ...],
     "sinks":      ["document.write", {"name": "setAttribute", "args": [1]}],
     "implicit":   "yes"}

Used by eval_expr.py and eval_stmt.py through:
    pattern_names(), sources_matching(nome), sanitizers_matching(nome),
    sinks_matching(nome), is_implicit(padrao)
"""

import json


def casa(nome_completo, nome_padrao):
    """True if nome_padrao appears in nome_completo as a sequence of whole
    segments. E.g. "document.write" matches "window.document.write", but not
    "w.write" nor "write"."""
    # To change how names match, change only this function
    # (e.g. to ignore upper/lower case: nome_completo.lower() and nome_padrao.lower())
    completo = nome_completo.split(".")   # "a.b.c" -> ["a", "b", "c"]
    procura = nome_padrao.split(".")
    n = len(procura)
    # try each position where the sequence can start
    for i in range(len(completo) - n + 1):
        if completo[i:i + n] == procura:          # whole segments: "URL" is not "isURL"
            return True
    return False


class Policy:
    def __init__(self, padroes):
        """`padroes` is the list of patterns read from the JSON (each one a dict).
        Stores them by name; the spec guarantees the names are unique."""
        self.padroes = {}                         # pattern name -> dict
        for p in padroes:
            self.padroes[p["vulnerability"]] = p

    @classmethod
    def from_file(cls, caminho):
        """Creates the Policy from the JSON patterns file."""
        with open(caminho) as f:
            return cls(json.load(f))

    def pattern_names(self):
        """The names of all patterns, e.g. ["A", "B"]."""
        return list(self.padroes)

    def sources_matching(self, nome_completo):
        """{pattern: [the pattern's sources that match nome_completo]}.
        Only the patterns where some name matched appear."""
        return self._casam("sources", nome_completo)

    def sanitizers_matching(self, nome_completo):
        """{pattern: [the pattern's sanitizers that match nome_completo]}."""
        return self._casam("sanitizers", nome_completo)

    def sinks_matching(self, nome_completo):
        """{pattern: [(sink_name, args)]}.
        A sink in the JSON is a string ("document.write": all arguments are
        sensitive -> args = None) or an object {"name": ..., "args": [...]}
        (only those positions, counted from 0, are sensitive)."""
        r = {}
        for padrao, p in self.padroes.items():
            encontrados = []
            for sink in p.get("sinks", []):
                # To change the format of the sinks in the JSON: here
                if isinstance(sink, str):         # "document.write"
                    nome, args = sink, None
                else:                             # {"name": "setAttribute", "args": [1]}
                    nome, args = sink["name"], list(sink["args"])
                if casa(nome_completo, nome):
                    encontrados.append((nome, args))   # name as in the pattern, not in the code
            if encontrados:
                r[padrao] = encontrados
        return r

    def is_implicit(self, padrao):
        """True if the pattern wants implicit flows ("implicit": "yes")."""
        # To turn implicit flows on (or off) in all the patterns: return True (or False)
        return self.padroes[padrao].get("implicit") == "yes"

    def _casam(self, tipo, nome_completo):
        """For "sources" or "sanitizers": {pattern: [the pattern's names that match]}."""
        r = {}
        for padrao, p in self.padroes.items():
            # there may be more than one: "location" and "hash" in window.location.hash
            nomes = [n for n in p.get(tipo, []) if casa(nome_completo, n)]
            if nomes:
                r[padrao] = nomes
        return r