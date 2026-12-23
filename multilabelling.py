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
        for n in [name] + self.fields(name):
            self.map[n] = multilabel.copy()
            self.maybe.discard(n)

    def update(self, other):
        """Replaces the whole state with the one of `other`."""
        self.map = other.map
        self.maybe = other.maybe

    def copy(self):
        """Returns a new MultiLabelling, completely independent
        (deep copy: even the MultiLabels inside are copies)."""
        r = MultiLabelling()
        r.maybe = set(self.maybe)
        for n, m in self.map.items():
            r.map[n] = m.copy()
        return r

    def fields(self, name):
        """The names of the assigned fields of `name`: "x" -> ["x.f", "x.g.h"]."""
        return [n for n in self.map if n.startswith(name + ".")]

    def assigned_prefix(self, name):
        """The longest prefix of `name` already assigned, or None.
        "a.b.c" with a.b assigned -> "a.b"."""
        partes = name.split(".")
        for i in range(len(partes), 0, -1):       # from longest to shortest
            prefixo = ".".join(partes[:i])
            if prefixo in self.map:
                return prefixo
        return None

    def combine(self, other):
        """Returns a new MultiLabelling with the union, variable by variable
        (used to join the two branches of an if). Neither of them changes.
        A field assigned in only one of them (x.f) has, in the other, the value
        of its object (x); if there is none, it may be uninstantiated."""
        r = MultiLabelling()
        for n in set(self.map) | set(other.map):
            for estado in (self, other):
                prefixo = estado.assigned_prefix(n)
                # not assigned on this side: if (c) { x = 1; } e(x);
                if prefixo is None or prefixo in estado.maybe:
                    r.maybe.add(n)
                if prefixo is not None:
                    m = estado.map[prefixo]
                    r.map[n] = r.map[n].combine(m) if n in r.map else m.copy()
        return r

    def may_be_uninstantiated(self, name):
        """True if the variable may not have been assigned yet
        (never was, or was only assigned in one of the branches)."""
        return name not in self.map or name in self.maybe