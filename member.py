"""member: the full name of a field access (MemberExpression).

    full_name(node) -> "window.location.hash"

In esprima, a.b.c is a "left-leaning" tree:

    MemberExpression                      (a.b).c
      object:   MemberExpression          a.b
                  object:   Identifier a
                  property: Identifier b
      property: Identifier c

So the full name is the object's name + "." + the property's name.
Bracket access (bonus):
- a["b"] is the same field as a.b, so it has the same name: "a.b";
- in a[i] and a[0] we don't know (or don't track) the position, so the whole
  array is treated as one variable: "a".

If the object has no name (e.g. the result of a call), the segment NAMELESS
takes its place: f(1).innerHTML -> "().innerHTML". The known segments can still
match the patterns, and "()" never matches, as it is not a valid JS name.
"""

import re

NAMELESS = "()"
JS_NAME = re.compile(r"[A-Za-z_$][\w$]*")


def full_name(node):
    kind = node["type"]
    if kind == "Identifier":                      # x
        return node["name"]
    if kind == "ThisExpression":                  # this.x
        return "this"
    if kind == "MemberExpression":
        try:                                      # recursive: a.b.c -> name of a.b + ".c"
            objeto = full_name(node["object"])
        except NotImplementedError:               # f().b: object with no name
            objeto = NAMELESS
        campo = field_name(node)
        if campo is None:                         # a[i]: the whole array
            return objeto
        return objeto + "." + campo
    raise NotImplementedError(f"node with no name: {kind}")


def field_name(node):
    """The accessed field: "b" in a.b and in a["b"]; None in a[i] and a[0]."""
    prop = node["property"]
    if not node["computed"]:                      # computed is True with []
        return prop["name"]
    if prop["type"] == "Literal" and isinstance(prop["value"], str) \
            and JS_NAME.fullmatch(prop["value"]):
        return prop["value"]
    return None                                   # a[i], a[0], a["b.c"]


def positions(node):
    """The expressions between [] that are not field names: a[i].b[j] -> j, i."""
    r = []
    while node["type"] == "MemberExpression":
        if field_name(node) is None:
            r.append(node["property"])
        node = node["object"]                     # from right to left: a[i].b[j], a[i].b, a[i]
    return r


def is_nameless(nome):
    """True if the full name starts at an object with no name: "().innerHTML"."""
    return nome.split(".")[0] == NAMELESS
