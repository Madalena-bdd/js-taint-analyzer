"""Label: a história de uma variável para UM padrão.

Estrutura:  fonte -> conjunto de fluxos
  fonte = (nome, linha)                       ex.: ("window.location.hash", 1)
  fluxo = (é_implícito, sanitizadores)        ex.: (False, frozenset({("DOMPurify.sanitize", 3)}))
"""


class Label:
    def __init__(self):
        self.sources = {}  # fonte -> conjunto de fluxos

    def add_source(self, name, line):
        """Regista a fonte (name, line) com um fluxo explícito e sem sanitizadores.
        Se a fonte já existir, mantém os fluxos que lá estão."""
        pos = (name, line)
        flows = self.sources.setdefault(pos, set())
        flows.add((False, frozenset()))

    def add_sanitizer(self, name, line):
        """Devolve um Label NOVO onde todos os fluxos passam também pelo
        sanitizador (name, line). Este Label não muda."""
        r = Label()
        for pos, flows in self.sources.items():
            novos = set()
            for implicito, sans in flows:
                novos.add((implicito, sans | {(name, line)}))
            r.sources[pos] = novos
        return r

    def combine(self, other):
        """Devolve um Label NOVO com a união dos fluxos de self e de other,
        fonte a fonte. Nenhum dos dois muda."""
        r = self.copy()
        for pos, flows in other.sources.items():
            r.sources.setdefault(pos, set()).update(flows)
        return r

    def copy(self):
        """Devolve um Label NOVO igual a este, completamente independente."""
        r = Label()
        r.sources = {pos: set(f) for pos, f in self.sources.items()}
        return r

    def mark_implicit(self):
        """Devolve um Label NOVO onde todos os fluxos são implícitos
        (mantendo os sanitizadores). Este Label não muda."""
        r = Label()
        for pos, flows in self.sources.items():
            novos = set()
            for _, sans in flows:
                novos.add((True, sans))
            r.sources[pos] = novos
        return r
