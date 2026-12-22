"""member: the full name of a field access (MemberExpression).

    full_name(node) -> "window.location.hash"

In esprima, a.b.c is a "left-leaning" tree:

    MemberExpression                      (a.b).c
      object:   MemberExpression          a.b
                  object:   Identifier a
                  property: Identifier b
      property: Identifier c

So the full name is the object's name + "." + the property's name.
We only handle dot access (a.b); bracket access (a[i]) is bonus.

If the object has no name (e.g. the result of a call), the segment NAMELESS
takes its place: f(1).innerHTML -> "().innerHTML". The known segments can still
match the patterns, and "()" never matches, as it is not a valid JS name.
"""

NAMELESS = "()"


def full_name(node):
    kind = node["type"]
    if kind == "Identifier":
        return node["name"]
    if kind == "ThisExpression":                  # this.x
        return "this"
    if kind == "MemberExpression":
        if node["computed"]:                      # a[i]: not mandatory (bonus)
            raise NotImplementedError("acesso com [] ainda não tratado")
        try:
            objeto = full_name(node["object"])
        except NotImplementedError:               # f().b, a[i].b: object with no name
            objeto = NAMELESS
        return objeto + "." + node["property"]["name"]
    raise NotImplementedError(f"nome ainda não tratado: {kind}")


def is_nameless(nome):
    """True if the full name starts at an object with no name: "().innerHTML"."""
    return nome.split(".")[0] == NAMELESS
