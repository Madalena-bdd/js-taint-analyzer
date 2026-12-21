"""eval_expr: percorre uma EXPRESSÃO da AST e devolve o MultiLabel do seu valor.

    eval_expr(node, policy, mlg, vulns, pc) -> MultiLabel

  node    a expressão (um dicionário da AST do esprima, com "type" e "loc")
  policy  a Policy : diz que nomes são fontes/sanitizadores/sinks
  mlg     o MultiLabelling: o estado atual (variável -> MultiLabel)
  vulns   as Vulnerabilities onde se guardam os fluxos ilegais (para os sinks)
  pc      o MultiLabel das condições à volta (para os sinks e fluxos implícitos)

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
    if kind == "CallExpression":
        return _call(node, policy, mlg, vulns, pc)
    if kind == "MemberExpression":
        return _member(node, policy, mlg)
    return MultiLabel()


def _literal(node):
    """Um valor escrito no código (42, "abc") não vem de nenhuma fonte."""
    return MultiLabel()


def _identifier(node, policy, mlg):
    """Uma variável.
    - Já foi atribuída: devolve uma CÓPIA da etiqueta que tem (mesmo que vazia),
      mais a fonte de cada padrão em que o NOME casa com um source (a linha é a
      da leitura). Ler um nome que é fonte conta sempre como ler uma fonte.
    - Nunca foi atribuída: é uma fonte por defeito, em TODOS os padrões.
      Para cada padrão, se o nome casa com fontes desse padrão, regista-se
      cada uma pelo nome do padrão; senão, pelo nome completo da variável.
    A fonte tem a linha onde a variável é LIDA: node["loc"]["start"]["line"].
    """
    name = node["name"]
    line = node["loc"]["start"]["line"]
    atual = mlg.get(name)                        # None se a variável nunca foi atribuída
    matches = policy.sources_matching(name)      # {padrão: [nomes do padrão que casaram]}
    if atual is not None:
        ml = atual.copy()
        for p, nomes in matches.items():               # 1.º: fontes que casam
            for n in nomes:
                ml.add_source([p], n, line)
        if mlg.may_be_uninstantiated(name):           # 2.º: talvez não instanciada
            for p in policy.pattern_names():
                nomes = matches.get(p) or [name]
                for n in nomes:
                    ml.add_source([p], n, line)
        return ml                      # a etiqueta que a variável já tem
    ml = MultiLabel()
    for p in policy.pattern_names():             # em TODOS os padrões
        nomes = matches.get(p) or [name]
        for n in nomes:
            ml.add_source([p], n, line)
    return ml


def _member(node, policy, mlg):
    """a.b.c lido como valor (ex.: x = document.URL).
    É tratado como uma variável com o nome completo "a.b.c":
    - se a.b.c já foi atribuído, ou nada foi: é igual a ler a variável "a.b.c"
      (assim, document.URL nunca atribuído é fonte por defeito, pelo nome completo
      ou pelo nome do padrão com que casa);
    - se só um prefixo foi atribuído (ex.: x = c(); y = x.length): o valor vem
      desse prefixo, mais as fontes do padrão que casam com o nome completo."""
    from member import full_name
    try:
        nome = full_name(node)
    except NotImplementedError:                   # a[i]: fora do subconjunto, não seguimos
        return MultiLabel()
    linha = node["loc"]["start"]["line"]
    prefixo = _prefixo_atribuido(nome, mlg)
    if prefixo is None or prefixo == nome:
        return _identifier({"name": nome, "loc": node["loc"]}, policy, mlg)
    ml = mlg.get(prefixo).copy()
    for p, nomes in policy.sources_matching(nome).items():
        for n in nomes:
            ml.add_source([p], n, linha)
    return ml


def _prefixo_atribuido(nome, mlg):
    """O maior prefixo de `nome` que já foi atribuído, ou None.
    "a.b.c" com a.b atribuído -> "a.b"."""
    partes = nome.split(".")
    for i in range(len(partes), 0, -1):           # do maior para o menor
        prefixo = ".".join(partes[:i])
        if mlg.get(prefixo) is not None:
            return prefixo
    return None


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


def _call(node, policy, mlg, vulns, pc):
    """f(a, b) ou obj.m(a, b) (node["callee"] e node["arguments"]).
    - o resultado junta as etiquetas dos argumentos e, se for método, do objeto
    - se a função é fonte (ex.: fs.readFile), o resultado vem dela
    - se a função é sink, verifica os argumentos sensíveis (+ pc)
    - se a função é sanitizador, marca o resultado como sanitizado"""
    callee = node["callee"]
    nome = _nome_callee(callee)
    linha = callee["loc"]["start"]["line"]

    # 1. etiqueta de cada argumento
    args = [eval_expr(a, policy, mlg, vulns, pc) for a in node["arguments"]]

    # 2. resultado: junta todos os argumentos e o objeto (se for método)
    resultado = MultiLabel()
    for etiqueta in args:
        resultado = resultado.combine(etiqueta)
    if callee["type"] == "MemberExpression":
        resultado = resultado.combine(_objeto(callee["object"], policy, mlg, vulns, pc))

    if nome is None:                              # callee sem nome (arr[0]()): não casa com nada
        return resultado

    # 3. se a própria função é uma fonte (ex.: fs.readFile), o resultado vem dela
    for padrao, nomes in policy.sources_matching(nome).items():
        for n in nomes:
            resultado.add_source([padrao], n, linha)

    # 4. se for sink, regista os fluxos que chegam aos argumentos sensíveis (+ pc)
    _verifica_sink(nome, linha, args, pc, policy, vulns)

    # 5. se for sanitizador, marca o resultado (o pc também passa pelo sanitizador)
    sanitizadores = policy.sanitizers_matching(nome)
    if sanitizadores:
        resultado = resultado.combine(pc)
    for padrao, nomes in sanitizadores.items():
        for n in nomes:
            resultado = resultado.add_sanitizer([padrao], n, linha)

    return resultado


def _objeto(obj, policy, mlg, vulns, pc):
    """A etiqueta do objeto de um método (o `x` de x.trim()).
    O nome do método (ex.: lib.sanitize) é o nome de uma FUNÇÃO, não uma leitura
    de variável: por isso um objeto nunca atribuído (lib) não é fonte por defeito
    (slice oficial 12). Se o objeto, ou um prefixo dele, já foi atribuído, o
    resultado leva a sua etiqueta (x = c(); y = x.trim() -> y vem de c).
    As fontes do padrão que casam com o nome do método vêm do passo 3 do _call."""
    if obj["type"] in ("Identifier", "MemberExpression") and not obj.get("computed"):
        from member import full_name
        try:
            nome = full_name(obj)
        except NotImplementedError:               # objeto com [] lá dentro (a[i].b)
            return eval_expr(obj, policy, mlg, vulns, pc)
        prefixo = _prefixo_atribuido(nome, mlg)
        if prefixo is None:
            return MultiLabel()
        return mlg.get(prefixo).copy()
    return eval_expr(obj, policy, mlg, vulns, pc)  # ex.: f(x).trim()


def _nome_callee(callee):
    """O nome completo da função chamada: "alert" ou "document.write"."""
    if callee["type"] == "Identifier":
        return callee["name"]
    if callee["type"] == "MemberExpression" and not callee["computed"]:
        from member import full_name              
        try:
            return full_name(callee)
        except NotImplementedError:
            return None
    return None                                   # callee fora do subconjunto (ex.: arr[0]())


def _verifica_sink(nome, linha, args, pc, policy, vulns):
    """Se `nome` é sink de algum padrão, junta as etiquetas dos argumentos
    sensíveis com o pc e regista os fluxos ilegais."""
    for padrao, sinks in policy.sinks_matching(nome).items():
        for sink_nome, posicoes in sinks:
            if posicoes is None:                  # todos os argumentos são sensíveis
                sensiveis = args
            else:
                sensiveis = [args[i] for i in posicoes if i < len(args)]
            valor = MultiLabel()
            for etiqueta in sensiveis:
                valor = valor.combine(etiqueta)
            valor = valor.combine(pc)             # sink dentro de if/while sujo = implícito
            label = valor.labels.get(padrao)
            if label is None:
                continue
            for fonte, fluxos in label.sources.items():
                for fluxo in fluxos:
                    vulns.add(padrao, fonte, (sink_nome, linha), fluxo)