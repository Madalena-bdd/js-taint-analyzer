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
"""


def full_name(node):
    kind = node["type"]
    if kind == "Identifier":
        return node["name"]
    if kind == "ThisExpression":                  # this.x
        return "this"
    if kind == "MemberExpression":
        if node["computed"]:                      # a[i]: not mandatory (bonus)
            raise NotImplementedError("acesso com [] ainda não tratado")
        return full_name(node["object"]) + "." + node["property"]["name"]
    raise NotImplementedError(f"nome ainda não tratado: {kind}")