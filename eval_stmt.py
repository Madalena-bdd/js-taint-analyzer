"""exec_stmt: walks an AST statement and returns the state after it.

    exec_stmt(node, policy, mlg, vulns, pc) -> MultiLabelling

  node    the statement (an esprima AST dict, with "type" and "loc")
  policy  the Policy: says which names are sources/sanitizers/sinks
  mlg     the MultiLabelling before the statement (variable -> MultiLabel)
  vulns   the Vulnerabilities where illegal flows are stored
  pc      the MultiLabel of the surrounding if/while conditions (for implicit flows)

Returns the MultiLabelling after the statement. Does not change the given mlg.
"""

from eval_expr import eval_expr, eval_positions
from member import full_name, is_nameless, positions
from multilabel import MultiLabel


def exec_stmt(node, policy, mlg, vulns, pc):
    # one "if" per esprima node type; a new statement goes here + a _name function
    kind = node["type"]
    if kind in ("Program", "BlockStatement"):
        return _block(node, policy, mlg, vulns, pc)       # { s1; s2; }
    if kind == "ExpressionStatement":
        return _expression(node, policy, mlg, vulns, pc)  # f(x);  x = y;
    if kind == "IfStatement":
        return _if(node, policy, mlg, vulns, pc)          # if (c) {} else {}
    if kind == "WhileStatement":
        return _while(node, policy, mlg, vulns, pc)       # while (c) {}
    if kind == "DoWhileStatement":
        return _do_while(node, policy, mlg, vulns, pc)    # do {} while (c);
    if kind == "ForStatement":
        return _for(node, policy, mlg, vulns, pc)         # for (i; c; u) {}
    # not handled: switch, break, for...in, function, let/const/var
    return mlg.copy()


def _block(node, policy, mlg, vulns, pc):
    """The program or a { } block: the statements of node["body"], in order.
    Each one receives the state the previous one left."""
    estado = mlg.copy()
    for instrucao in node["body"]:
        estado = exec_stmt(instrucao, policy, estado, vulns, pc)
    return estado


def _expression(node, policy, mlg, vulns, pc):
    """f(x); or x = y; (the expression is in node["expression"]).
    - Assignment: changes the state.
    - Anything else: the state stays the same, but it is still evaluated,
      because there may be a sink inside."""
    expr = node["expression"]
    if expr["type"] == "AssignmentExpression":
        return _assignment(expr, policy, mlg, vulns, pc)
    eval_expr(expr, policy, mlg, vulns, pc)
    return mlg.copy()


def _if(node, policy, mlg, vulns, pc):
    """if (node["test"]) node["consequent"] else node["alternate"].
    Each branch runs from the same state and at the end the two are joined."""
    teste = eval_expr(node["test"], policy, mlg, vulns, pc)
    # pc of the branches = outer pc (nested ifs) + this condition
    pc_dentro = pc.combine(_pc_implicito(teste, policy))

    estado_if = exec_stmt(node["consequent"], policy, mlg, vulns, pc_dentro)
    alternate = node.get("alternate")             # without else, esprima omits the key
    if alternate is not None:
        estado_else = exec_stmt(alternate, policy, mlg, vulns, pc_dentro)
    else:                                         # if with no else: the state stays the same
        estado_else = mlg.copy()
    # either branch may run; after the if we are back to the outer pc
    return estado_if.combine(estado_else)


def _pc_implicito(teste, policy):
    """The part of the condition's label that goes into the pc: only the
    patterns with implicit = yes, with the flows marked as implicit."""
    r = MultiLabel()
    for padrao, label in teste.labels.items():
        if policy.is_implicit(padrao):
            r.labels[padrao] = label.mark_implicit()
    return r


def _assignment(expr, policy, mlg, vulns, pc):
    """x = e, x += e, obj.field = e (expr["left"] = expr["right"]).
    The target gets the value's label, plus the pc's."""
    alvo = expr["left"]
    direita = expr["right"]
    if direita["type"] == "AssignmentExpression":   # a = b = e: do b = e first
        mlg = _assignment(direita, policy, mlg, vulns, pc)
        nome_direita = _nome_do_alvo(direita["left"])
        valor = mlg.get(nome_direita) if nome_direita is not None else None
        if valor is None or positions(direita["left"]):   # b has no exact state (f().x, a[i])
            while direita["type"] == "AssignmentExpression":
                direita = direita["right"]
            valor = eval_expr(direita, policy, mlg, vulns, pc)
    else:
        valor = eval_expr(direita, policy, mlg, vulns, pc)
    if expr["operator"] != "=":                   # +=, -=, ...: the old value stays   
        antigo = eval_expr(alvo, policy, mlg, vulns, pc)
        valor = valor.combine(antigo)
    valor = valor.combine(pc)                     # implicit flow

    nome = _nome_do_alvo(alvo)
    if nome is None:                              # target out of subset: not tracked
        return mlg.copy()
    # a[i] = e: whoever controls i chooses what changes in a
    valor = valor.combine(eval_positions(alvo, policy, mlg, vulns, pc))
    linha = alvo["loc"]["start"]["line"]
    _verifica_sink(nome, linha, valor, policy, vulns)
    if is_nameless(nome):                         # f().x = e: we don't know which object
        eval_expr(alvo["object"], policy, mlg, vulns, pc)   # there may be a sink inside
        return mlg.copy()

    estado = mlg.copy()
    if positions(alvo):                           # a[i] = e: the other elements stay
        _junta(nome, valor, estado)
    else:
        estado.set(nome, valor)                   # x = "": the old label is lost (x is clean)
    return estado


def _junta(nome, valor, estado):
    """Joins `valor` to what `nome` already had, instead of replacing it.
    If `nome` may be uninstantiated, it stays that way: a[0] = 1 does not assign
    the other elements of a."""
    prefixo = estado.assigned_prefix(nome)
    talvez = prefixo is None or estado.may_be_uninstantiated(prefixo)
    if prefixo is not None:
        valor = valor.combine(estado.get(prefixo))
    estado.map[nome] = valor                      # not set(): the fields of a stay too
    if talvez:
        estado.maybe.add(nome)


def _nome_do_alvo(alvo):
    """The target's full name: "x" or "div.innerHTML"."""
    if alvo["type"] == "Identifier":
        return alvo["name"]
    if alvo["type"] == "MemberExpression":
        return full_name(alvo)
    return None                                   # target out of subset (e.g. [a, b] = e)


def _verifica_sink(nome, linha, valor, policy, vulns):
    """If `nome` is a sink of some pattern, records in vulns each flow of the
    value in that pattern. For variables and fields the sink's args don't count."""
    for padrao, sinks in policy.sinks_matching(nome).items():
        label = valor.labels.get(padrao)
        if label is None:                         # nothing tainted in this pattern
            continue
        for sink_nome, _args in sinks:
            for fonte, fluxos in label.sources.items():
                for fluxo in fluxos:
                    vulns.add(padrao, fonte, (sink_nome, linha), fluxo)


def _while(node, policy, mlg, vulns, pc):
    """while (node["test"]) node["body"].
    Repeats the body analysis until the state stops changing (fixed point).
    The final state includes the case where the body never runs."""
    estado = mlg.copy()
    # always ends: labels only grow, and sources and sanitizers are finite
    while True:
        # the test is evaluated again: the body may have changed its variables
        teste = eval_expr(node["test"], policy, estado, vulns, pc)
        pc_dentro = pc.combine(_pc_implicito(teste, policy))

        estado_corpo = exec_stmt(node["body"], policy, estado, vulns, pc_dentro)
        proximo = estado.combine(estado_corpo)     # join: 0 iterations or more

        if _estados_iguais(estado, proximo):        # no longer changes: fixed point
            return proximo
        estado = proximo


def _estados_iguais(a, b):
    """True if the two MultiLabelling have the same variables with the same
    labels. Used to know when the while has stabilized."""
    if set(a.map) != set(b.map):
        return False
    for nome in a.map:
        labels_a = a.get(nome).labels
        labels_b = b.get(nome).labels
        if set(labels_a) != set(labels_b):        # the same patterns?
            return False
        for padrao in labels_a:
            if labels_a[padrao].sources != labels_b[padrao].sources:
                return False
    return True


def _do_while(node, policy, mlg, vulns, pc):
    """do { body } while (test): the body runs once, then it is a while."""
    estado = exec_stmt(node["body"], policy, mlg, vulns, pc)
    return _while(node, policy, estado, vulns, pc)


def _instrucao(expr):
    """Wraps an expression inside an ExpressionStatement."""
    return {"type": "ExpressionStatement", "expression": expr, "loc": expr["loc"]}


def _for(node, policy, mlg, vulns, pc):
    """for (init; test; update) body: the same as init; while (test) { body; update }."""
    estado = mlg.copy()
    if node.get("init") is not None:
        estado = exec_stmt(_instrucao(node["init"]), policy, estado, vulns, pc)

    corpo = [node["body"]]
    if node.get("update") is not None:
        corpo.append(_instrucao(node["update"]))   # i = i + 1 runs after the body
    bloco = {"type": "BlockStatement", "body": corpo}

    # for (;;) has no test: use the literal true, which has no source
    teste = node.get("test") or {"type": "Literal", "value": True, "loc": node["loc"]}
    while_equivalente = {"type": "WhileStatement", "test": teste, "body": bloco}
    return _while(while_equivalente, policy, estado, vulns, pc)