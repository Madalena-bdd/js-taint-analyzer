"""MultiLabelling: the analysis "state". Map variable -> MultiLabel.

There are only entries for variables that have already been assigned.
A variable with no entry is a not-yet-instantiated variable.
"""


class MultiLabelling:
    def __init__(self):
        self.map = {}  # variable name -> MultiLabel
        self.maybe = set()  # variables in the map that may not have been assigned

    def get(self, name):
        """Returns the variable's MultiLabel, or None if it was not assigned yet."""
        return self.map.get(name)

    def set(self, name, multilabel):
        """Assigns the MultiLabel to the variable, replacing whatever was there.
        Stores a copy, so the variable is not tied to the object it received.
        The fields of the variable are replaced too: after x = e, x.f comes from e."""
        for n in [name] + [n for n in self.map if n.startswith(name + ".")]:
            self.map[n] = multilabel.copy()
            self.maybe.discard(n)

    def copy(self):
        """Returns a new MultiLabelling, completely independent
        (deep copy: even the MultiLabels inside are copies)."""
        r = MultiLabelling()
        r.maybe = set(self.maybe)
        for n, m in self.map.items():
            r.map[n] = m.copy()
        return r

    def combine(self, other):
        """Returns a new MultiLabelling with the union, variable by variable
        (used to join the two branches of an if). Neither of them changes."""
        r = self.copy()
        r.maybe = self.maybe | other.maybe | (set(self.map) ^ set(other.map))
        for n, m in other.map.items():
            if n in r.map:
                r.map[n] = r.map[n].combine(m)
            else:
                r.map[n] = m.copy()
        return r

    def may_be_uninstantiated(self, name):
        """True if the variable may not have been assigned yet
        (never was, or was only assigned in one of the branches)."""
        return name not in self.map or name in self.maybe