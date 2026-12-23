"""eval_expr: walks an AST expression and returns the MultiLabel of its value.

    eval_expr(node, policy, mlg, vulns, pc) -> MultiLabel

  node    the expression (an esprima AST dict, with "type" and "loc")
  policy  the Policy: says which names are sources/sanitizers/sinks
  mlg     the MultiLabelling: the current state (variable -> MultiLabel)
  vulns   the Vulnerabilities where illegal flows are stored (for the sinks)
  pc      the MultiLabel of the surrounding conditions (for sinks and implicit flows)

Important rule: whatever comes from mlg.get() is only read; to change it, copy it first.
The state (mlg) only changes, in place, if there is an assignment inside: f(x = e).
"""

from multilabel import MultiLabel
from multilabelling import MultiLabelling


def eval_expr(node, policy, mlg, vulns, pc):
    # one "if" per esprima node type; a new expression goes here + a _name function
    kind = node["type"]
    if kind == "Literal":
        return _literal(node)                     # 42, "abc"
    if kind == "Identifier":
        return _identifier(node, policy, mlg)     # x
    if kind == "UnaryExpression":
        return _unary(node, policy, mlg, vulns, pc)  # -x, !x
    if kind == "BinaryExpression":
        return _binary(node, policy, mlg, vulns, pc)  # x + y, x == y
    if kind == "LogicalExpression":
        return _logical(node, policy, mlg, vulns, pc)  # x && y, x || y
    if kind == "ConditionalExpression":
        return _conditional(node, policy, mlg, vulns, pc)  # c ? a : b
    if kind == "CallExpression":
        return _call(node, policy, mlg, vulns, pc)  # f(x), a.m(x)
    if kind == "MemberExpression":
        return _member(node, policy, mlg, vulns, pc)  # a.b, a[i]
    if kind == "ArrayExpression":
        return _array(node, policy, mlg, vulns, pc)  # [x, y]
    if kind == "AssignmentExpression":            # f(x = y), if (x = y)
        from eval_stmt import assign
        return assign(node, policy, mlg, vulns, pc)
    # not handled: x++ (UpdateExpression), {k: v} (ObjectExpression), `${x}` (TemplateLiteral)
    return MultiLabel()


def _literal(node):
    """A literal in the code (42, "abc") comes from no source."""
    return MultiLabel()


def _identifier(node, policy, mlg):
    """A variable.
    - Already assigned: returns a copy of its label (even if empty), plus the
      source of each pattern whose name matches a source (line = the read line).
      Reading a name that is a source always counts as reading a source.
    - Never assigned: it is a default source, in all patterns. For each pattern,
      if the name matches sources of that pattern, each is reported by the
      pattern name; otherwise, by the variable's full name.
    In both cases it carries the labels of its fields: o.f = c(); e(o) -> c.
    The source has the line where the variable is read: node["loc"]["start"]["line"].
    """
    name = node["name"]
    line = node["loc"]["start"]["line"]
    atual = mlg.get(name)                        # None if the variable was never assigned
    matches = policy.sources_matching(name)      # {pattern: [pattern names that matched]}
    if atual is not None:
        ml = atual.copy()
        for p, nomes in matches.items():               # 1st: sources that match
            for n in nomes:
                ml.add_source([p], n, line)
        if mlg.may_be_uninstantiated(name):           # 2nd: maybe uninitialized
            for p in policy.pattern_names():
                nomes = matches.get(p) or [name]
                for n in nomes:
                    ml.add_source([p], n, line)
        return ml.combine(_campos(name, mlg))   # the label the variable already has
    # To stop treating never-assigned variables as sources: matches.get(p, []) here and above
    ml = MultiLabel()
    for p in policy.pattern_names():             # in all patterns
        nomes = matches.get(p) or [name]
        for n in nomes:
            ml.add_source([p], n, line)
    return ml.combine(_campos(name, mlg))


def _campos(name, mlg):
    """Joins the labels of the assigned fields of `name`."""
    r = MultiLabel()
    for campo in mlg.fields(name):
        r = r.combine(mlg.get(campo))
    return r


def _member(node, policy, mlg, vulns, pc):
    """a.b.c read as a value (e.g. x = document.URL).
    Treated as a variable with the full name "a.b.c":
    - if a.b.c was assigned, or nothing was: same as reading the variable "a.b.c"
      (so a never-assigned document.URL is a default source, by its full name or
      by the pattern name it matches);
    - if only a prefix was assigned (e.g. x = c(); y = x.length): the value comes
      from that prefix, plus the pattern sources that match the full name;
    - if the object has no name (e.g. f(x).value): the value comes from the
      object, plus the pattern sources that match the known segments;
    - in a[i], reads the whole array "a", plus the label of i, because i chooses
      which value is read."""
    from member import full_name, is_nameless
    nome = full_name(node)
    posicoes = eval_positions(node, policy, mlg, vulns, pc)
    linha = node["loc"]["start"]["line"]
    if is_nameless(nome):                         # f(x).value
        ml = eval_expr(node["object"], policy, mlg, vulns, pc)
    else:
        prefixo = mlg.assigned_prefix(nome)
        if prefixo is None or prefixo == nome:    # nothing assigned, or a.b.c itself
            ml = _identifier({"name": nome, "loc": node["loc"]}, policy, mlg)
            return ml.combine(posicoes)
        # only a prefix assigned: x = c(); y = x.length
        ml = mlg.get(prefixo).combine(_campos(nome, mlg))
        if mlg.may_be_uninstantiated(prefixo):    # if (c) { x = e; } then x.f: maybe a default source
            ml = ml.combine(_identifier({"name": nome, "loc": node["loc"]}, policy, MultiLabelling()))
    for p, nomes in policy.sources_matching(nome).items():
        for n in nomes:
            ml.add_source([p], n, linha)
    return ml.combine(posicoes)


def eval_positions(node, policy, mlg, vulns, pc):
    """The label of the expressions between [] in a member: the i of a[i]."""
    from member import positions
    r = MultiLabel()
    for posicao in positions(node):
        r = r.combine(eval_expr(posicao, policy, mlg, vulns, pc))
    return r


def _array(node, policy, mlg, vulns, pc):
    """[x, y]: joins the labels of all the elements (node["elements"])."""
    r = MultiLabel()
    for elemento in node["elements"]:
        if elemento is not None:                  # [x, , y] has an empty position
            r = r.combine(eval_expr(elemento, policy, mlg, vulns, pc))
    return r


def _unary(node, policy, mlg, vulns, pc):
    """-x, !x: the result has the operand's label (node["argument"])."""
    return eval_expr(node["argument"], policy, mlg, vulns, pc)


def _binary(node, policy, mlg, vulns, pc):
    """x + y: joins the labels of both sides (node["left"], node["right"])."""
    left = eval_expr(node["left"], policy, mlg, vulns, pc)
    right = eval_expr(node["right"], policy, mlg, vulns, pc)
    return MultiLabel.combine(left, right)


def _logical(node, policy, mlg, vulns, pc):
    """x && y, x || y: same as _binary, but the right side may not run, so what
    it assigns is joined with the state without it."""
    left = eval_expr(node["left"], policy, mlg, vulns, pc)
    estado = mlg.copy()
    right = eval_expr(node["right"], policy, estado, vulns, pc)
    mlg.update(mlg.combine(estado))
    return left.combine(right)


def _conditional(node, policy, mlg, vulns, pc):
    """c ? a : b: joins the labels of the two possible values (node["consequent"] and node["alternate"]).
    The condition goes to the implicit part."""
    from eval_stmt import _pc_implicito
    test = eval_expr(node["test"], policy, mlg, vulns, pc)
    estado_a, estado_b = mlg.copy(), mlg.copy()   # only one of them runs
    left = eval_expr(node["consequent"], policy, estado_a, vulns, pc)
    right = eval_expr(node["alternate"], policy, estado_b, vulns, pc)
    mlg.update(estado_a.combine(estado_b))
    implicito = _pc_implicito(test, policy)       # c only chooses the value: implicit
    valores = MultiLabel.combine(left, right)
    return MultiLabel.combine(implicito, valores)


def _call(node, policy, mlg, vulns, pc):
    """f(a, b) or obj.m(a, b) (node["callee"] and node["arguments"]).
    - the result joins the labels of the arguments and, if a method, of the object
    - if the function is a source (e.g. fs.readFile), the result comes from it
    - if the function is a sink, it checks the sensitive arguments (+ pc)
    - if the function is a sanitizer, it marks the result as sanitized"""
    callee = node["callee"]
    nome = _nome_callee(callee)
    linha = callee["loc"]["start"]["line"]

    # 1. label of the object (if a method) and of each argument
    resultado = MultiLabel()
    if callee["type"] == "MemberExpression":
        resultado = _objeto(callee["object"], policy, mlg, vulns, pc)
    args = [eval_expr(a, policy, mlg, vulns, pc) for a in node["arguments"]]

    # 2. result: join the object and all arguments
    # To change what a function returns (now, everything it receives): here
    for etiqueta in args:
        resultado = resultado.combine(etiqueta)

    if nome is None:                              # callee with no name (arr[0]()): matches nothing
        return resultado

    # 3. if the function itself is a source (e.g. fs.readFile), the result comes from it
    for padrao, nomes in policy.sources_matching(nome).items():
        for n in nomes:
            resultado.add_source([padrao], n, linha)

    # 4. if a sink, record the flows reaching the sensitive arguments (+ pc)
    _verifica_sink(nome, linha, args, pc, policy, vulns)

    # 5. if a sanitizer, mark the result (the pc also passes through the sanitizer)
    # To make a sanitizer clean the value: remove the label of these patterns, instead of add_sanitizer
    sanitizadores = policy.sanitizers_matching(nome)
    if sanitizadores:
        resultado = resultado.combine(pc)
    for padrao, nomes in sanitizadores.items():
        for n in nomes:
            resultado = resultado.add_sanitizer([padrao], n, linha)

    return resultado


def _objeto(obj, policy, mlg, vulns, pc):
    """The label of a method's object (the `x` in x.trim()).
    The method name (e.g. lib.sanitize) is a function name, not a variable read,
    so a never-assigned object (lib) is not a default source (official slice 12).
    If the object, or a prefix of it, was assigned, the result carries its label
    (x = c(); y = x.trim() -> y comes from c). The pattern sources matching the
    method name come from step 3 of _call."""
    if obj["type"] in ("Identifier", "MemberExpression"):
        from member import full_name, is_nameless
        nome = full_name(obj)
        if is_nameless(nome):                     # f().a
            return eval_expr(obj, policy, mlg, vulns, pc)
        # the method may use any field of the object: x.f = c(); y = x.m() -> y comes from c
        ml = eval_positions(obj, policy, mlg, vulns, pc).combine(_campos(nome, mlg))
        prefixo = mlg.assigned_prefix(nome)
        if prefixo is None:                       # lib.sanitize(a): lib is not a source
            return ml
        return mlg.get(prefixo).combine(ml)
    return eval_expr(obj, policy, mlg, vulns, pc)  # e.g. f(x).trim()


def _nome_callee(callee):
    """The full name of the called function: "alert" or "document.write"."""
    if callee["type"] == "Identifier":
        return callee["name"]
    if callee["type"] == "MemberExpression":
        from member import field_name, full_name
        if field_name(callee) is not None:        # a.m() or a["m"]()
            return full_name(callee)
    return None                                   # callee out of subset (e.g. arr[0]())


def _verifica_sink(nome, linha, args, pc, policy, vulns):
    """If `nome` is a sink of some pattern, joins the sensitive arguments'
    labels with the pc and records the illegal flows."""
    # To change when a call is a vulnerability: here (for x = e and a.b = e, see eval_stmt.py)
    for padrao, sinks in policy.sinks_matching(nome).items():
        for sink_nome, posicoes in sinks:
            if posicoes is None:                  # all arguments are sensitive
                sensiveis = args
            else:
                # the call may have fewer arguments than the pattern says
                sensiveis = [args[i] for i in posicoes if i < len(args)]
            valor = MultiLabel()
            for etiqueta in sensiveis:
                valor = valor.combine(etiqueta)
            valor = valor.combine(pc)             # sink inside a tainted if/while = implicit
            label = valor.labels.get(padrao)
            if label is None:                     # nothing tainted in this pattern
                continue
            # one record per source and per different flow
            for fonte, fluxos in label.sources.items():
                for fluxo in fluxos:
                    vulns.add(padrao, fonte, (sink_nome, linha), fluxo)