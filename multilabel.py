"""MultiLabel: um Label por padrão.

Estrutura:  nome do padrão -> Label
Só existe entrada para os padrões em que alguma coisa chegou à variável.
Um padrão sem entrada equivale a "nada a registar".
"""

from label import Label


class MultiLabel:
    def __init__(self):
        self.labels = {}  # nome do padrão -> Label

    def add_source(self, patterns, name, line):
        """`patterns` = nomes dos padrões que têm `name` como fonte (é o que a
        Policy devolve). Para cada um, regista a fonte (name, line)."""
        for p in patterns:
            label = self.labels.setdefault(p, Label())
            label.add_source(name, line)

    def add_sanitizer(self, patterns, name, line):
        """`patterns` = nomes dos padrões que têm `name` como sanitizador.
        Devolve um MultiLabel NOVO: nos padrões de `patterns` que já têm Label,
        aplica o sanitizador; os restantes ficam iguais (e não se criam Labels
        novos). Este MultiLabel não muda."""
        r = MultiLabel()
        for p, label in self.labels.items():
            if p in patterns:
                r.labels[p] = label.add_sanitizer(name, line)
            else:
                r.labels[p] = label.copy()
        return r

    def combine(self, other):
        """Devolve um MultiLabel NOVO com a união, padrão a padrão.
        Nenhum dos dois muda."""
        r = self.copy()
        for p, label in other.labels.items():
            if p in r.labels:
                r.labels[p] = r.labels[p].combine(label)
            else:
                r.labels[p] = label.copy()
        return r

    def copy(self):
        """Devolve um MultiLabel NOVO, completamente independente."""
        r = MultiLabel()
        for p, label in self.labels.items():
            r.labels[p] = label.copy()
        return r

    def mark_implicit(self):
        """Devolve um MultiLabel NOVO onde todos os fluxos são implícitos."""
        r = MultiLabel()
        for p, label in self.labels.items():
            r.labels[p] = label.mark_implicit()
        return r
