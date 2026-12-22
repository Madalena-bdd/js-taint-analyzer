"""MultiLabel: one Label per pattern.

Structure:  pattern name -> Label
There is only an entry for the patterns where something reached the variable.
A pattern with no entry means "nothing to record".
"""

from label import Label


class MultiLabel:
    def __init__(self):
        self.labels = {}  # pattern name -> Label

    def add_source(self, patterns, name, line):
        """`patterns` = names of the patterns that have `name` as a source (what
        the Policy returns). For each one, records the source (name, line)."""
        for p in patterns:
            label = self.labels.setdefault(p, Label())
            label.add_source(name, line)

    def add_sanitizer(self, patterns, name, line):
        """`patterns` = names of the patterns that have `name` as a sanitizer.
        Returns a new MultiLabel: in the patterns of `patterns` that already
        have a Label, applies the sanitizer; the rest stay the same (and no new
        Labels are created). This MultiLabel does not change."""
        r = MultiLabel()
        for p, label in self.labels.items():
            if p in patterns:
                r.labels[p] = label.add_sanitizer(name, line)
            else:
                r.labels[p] = label.copy()
        return r

    def combine(self, other):
        """Returns a new MultiLabel with the union, pattern by pattern.
        Neither of them changes."""
        r = self.copy()
        for p, label in other.labels.items():
            if p in r.labels:
                r.labels[p] = r.labels[p].combine(label)
            else:
                r.labels[p] = label.copy()
        return r

    def copy(self):
        """Returns a new MultiLabel, completely independent."""
        r = MultiLabel()
        for p, label in self.labels.items():
            r.labels[p] = label.copy()
        return r

    def mark_implicit(self):
        """Returns a new MultiLabel where every flow is implicit."""
        r = MultiLabel()
        for p, label in self.labels.items():
            r.labels[p] = label.mark_implicit()
        return r