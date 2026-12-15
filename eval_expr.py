"""eval_expr: percorre uma EXPRESSÃO da AST e devolve o MultiLabel do seu valor.

    eval_expr(node, policy, mlg, vulns, pc) -> MultiLabel

  node    a expressão (um dicionário da AST do esprima, com "type" e "loc")
  policy  a Policy : diz que nomes são fontes/sanitizadores/sinks
  mlg     o MultiLabelling: o estado atual (variável -> MultiLabel)
  vulns   as Vulnerabilities onde se guardam os fluxos ilegais (para os sinks)
  pc      o MultiLabel das condições à volta (para os sinks; ainda não usado)

Regra de ouro: o que vem de mlg.get() só se LÊ. Se for preciso mexer, copia-se.
"""

from multilabel import MultiLabel


def eval_expr(node, policy, mlg, vulns, pc):
    kind = node["type"]
    if kind == "Literal":
        return _literal(node)
    if kind == "Identifier":
        return _identifier(node, policy, mlg)
    if kind == "UnaryExpression":
        return _unary(node, policy, mlg, vulns, pc)
    if kind in ("BinaryExpression", "LogicalExpression"):
        return _binary(node, policy, mlg, vulns, pc)
    if kind == "ConditionalExpression":
        return _conditional(node, policy, mlg, vulns, pc)
    raise NotImplementedError(f"expressão ainda não tratada: {kind}")


def _literal(node):
    """Um valor escrito no código (42, "abc") não vem de nenhuma fonte."""
    return MultiLabel()


def _identifier(node, policy, mlg):
    """Uma variável.
    - Já foi atribuída: devolve uma CÓPIA da etiqueta que tem (mesmo que vazia).
    - Nunca foi atribuída: é uma fonte por defeito, em TODOS os padrões.
      Para cada padrão, se o nome casa com fontes desse padrão, regista-se
      cada uma pelo nome do padrão; senão, pelo nome completo da variável.
    A fonte tem a linha onde a variável é LIDA: node["loc"]["start"]["line"].
    """
    name = node["name"]
    line = node["loc"]["start"]["line"]
    atual = mlg.get(name)                        # None se a variável nunca foi atribuída
    if atual is not None:
        return atual.copy()                      # a etiqueta que a variável já tem
    ml = MultiLabel()
    matches = policy.sources_matching(name)      # {padrão: [nomes do padrão que casaram]}
    for p in policy.pattern_names():             # em TODOS os padrões
        nomes = matches.get(p) or [name]
        for n in nomes:
            ml.add_source([p], n, line)
    return ml


def _unary(node, policy, mlg, vulns, pc):
    """-x, !x: o resultado tem a etiqueta do operando (node["argument"])."""
    return eval_expr(node["argument"], policy, mlg, vulns, pc)


def _binary(node, policy, mlg, vulns, pc):
    """x + y: junta as etiquetas dos dois lados (node["left"], node["right"])."""
    left = eval_expr(node["left"], policy, mlg, vulns, pc)
    right = eval_expr(node["right"], policy, mlg, vulns, pc)
    return MultiLabel.combine(left, right)

def _conditional(node, policy, mlg, vulns, pc):
    """c ? a : b: junta as etiquetas dos dois valores possíveis (node["consequent"] e node["alternate"]).
    A condição fica para a parte implícita."""
    from eval_stmt import _pc_implicito
    left = eval_expr(node["consequent"], policy, mlg, vulns, pc)
    right = eval_expr(node["alternate"], policy, mlg, vulns, pc)
    test = eval_expr(node["test"], policy, mlg, vulns, pc)
    implicito = _pc_implicito(test, policy)
    valores = MultiLabel.combine(left, right)
    return MultiLabel.combine(implicito, valores)
