"""member: o nome completo de um acesso a campo (MemberExpression).

    full_name(node) -> "window.location.hash"

No esprima, a.b.c é uma árvore "virada para a esquerda":

    MemberExpression                      (a.b).c
      object:   MemberExpression          a.b
                  object:   Identifier a
                  property: Identifier b
      property: Identifier c

Por isso o nome completo é o nome do object + "." + o nome da property.
Só tratamos o acesso com ponto (a.b); o acesso com [] (a[i]) é bónus.
"""


def full_name(node):
    kind = node["type"]
    if kind == "Identifier":
        return node["name"]
    if kind == "ThisExpression":                  # this.x
        return "this"
    if kind == "MemberExpression":
        if node["computed"]:                      # a[i]: não é obrigatório (bónus)
            raise NotImplementedError("acesso com [] ainda não tratado")
        return full_name(node["object"]) + "." + node["property"]["name"]
    raise NotImplementedError(f"nome ainda não tratado: {kind}")
