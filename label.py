"""Label: the history of a variable for one pattern.

Structure:  source -> set of flows
  source = (name, line)                       e.g. ("window.location.hash", 1)
  flow = (is_implicit, sanitizers)            e.g. (False, frozenset({("DOMPurify.sanitize", 3)}))
"""


class Label:
    def __init__(self):
        # To keep more information in each flow, change the pair (is_implicit, sanitizers)
        # in add_source, add_sanitizer and mark_implicit, and in vulnerabilities.py (_fluxo_para_json)
        self.sources = {}  # source -> set of flows

    def add_source(self, name, line):
        """Records the source (name, line) with an explicit flow and no sanitizers.
        If the source already exists, keeps the flows already there."""
        pos = (name, line)
        flows = self.sources.setdefault(pos, set())
        flows.add((False, frozenset()))

    def add_sanitizer(self, name, line):
        """Returns a new Label where every flow also passes through the
        sanitizer (name, line). This Label does not change."""
        r = Label()
        for pos, flows in self.sources.items():
            novos = set()
            for implicito, sans in flows:
                # | creates a new frozenset; the same sanitizer in another line is another flow
                novos.add((implicito, sans | {(name, line)}))
            r.sources[pos] = novos
        return r

    def combine(self, other):
        """Returns a new Label with the union of the flows of self and other,
        source by source. Neither of them changes."""
        r = self.copy()
        for pos, flows in other.sources.items():
            r.sources.setdefault(pos, set()).update(flows)
        return r

    def copy(self):
        """Returns a new Label equal to this one, completely independent."""
        r = Label()
        r.sources = {pos: set(f) for pos, f in self.sources.items()}
        return r

    def mark_implicit(self):
        """Returns a new Label where every flow is implicit (keeping the
        sanitizers). This Label does not change."""
        r = Label()
        for pos, flows in self.sources.items():
            novos = set()
            for _, sans in flows:
                novos.add((True, sans))
            r.sources[pos] = novos
        return r