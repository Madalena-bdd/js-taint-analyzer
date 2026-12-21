"""exec_stmt: percorre uma INSTRUÇÃO da AST e devolve o estado depois dela.

    exec_stmt(node, policy, mlg, vulns, pc) -> MultiLabelling

  node    a instrução (um dicionário da AST do esprima, com "type" e "loc")
  policy  a Policy: diz que nomes são fontes/sanitizadores/sinks
  mlg     o MultiLabelling ANTES da instrução (variável -> MultiLabel)
  vulns   as Vulnerabilities onde se guardam os fluxos ilegais
  pc      o MultiLabel das condições dos if/while à volta (para os implícitos)

Devolve o MultiLabelling DEPOIS da instrução. Não altera o mlg recebido.
"""

from eval_expr import eval_expr
from multilabel import MultiLabel


def exec_stmt(node, policy, mlg, vulns, pc):
    kind = node["type"]
    if kind in ("Program", "BlockStatement"):
        return _block(node, policy, mlg, vulns, pc)
    if kind == "ExpressionStatement":
        return _expression(node, policy, mlg, vulns, pc)
    if kind == "IfStatement":
        return _if(node, policy, mlg, vulns, pc)
    if kind == "WhileStatement":
        return _while(node, policy, mlg, vulns, pc)
    if kind == "DoWhileStatement":
        return _do_while(node, policy, mlg, vulns, pc)
    if kind == "ForStatement":
        return _for(node, policy, mlg, vulns, pc)
    return mlg.copy()


def _block(node, policy, mlg, vulns, pc):
    """O programa ou um bloco { }: as instruções de node["body"], por ordem.
    Cada uma recebe o estado que a anterior deixou."""
    estado = mlg.copy()
    for instrucao in node["body"]:
        estado = exec_stmt(instrucao, policy, estado, vulns, pc)
    return estado


def _expression(node, policy, mlg, vulns, pc):
    """f(x); ou x = y; (a expressão está em node["expression"]).
    - Atribuição: muda o estado.
    - Outra coisa: o estado fica igual, mas avalia-se na mesma, porque
      pode haver um sink lá dentro."""
    expr = node["expression"]
    if expr["type"] == "AssignmentExpression":
        return _assignment(expr, policy, mlg, vulns, pc)
    eval_expr(expr, policy, mlg, vulns, pc)
    return mlg.copy()


def _if(node, policy, mlg, vulns, pc):
    """if (node["test"]) node["consequent"] else node["alternate"].
    Cada ramo corre a partir do mesmo estado e no fim juntam-se os dois."""
    teste = eval_expr(node["test"], policy, mlg, vulns, pc)
    pc_dentro = pc.combine(_pc_implicito(teste, policy))

    estado_if = exec_stmt(node["consequent"], policy, mlg, vulns, pc_dentro)
    alternate = node.get("alternate")             # sem else, o esprima não põe a chave
    if alternate is not None:
        estado_else = exec_stmt(alternate, policy, mlg, vulns, pc_dentro)
    else:                                         # if sem else: o estado fica igual
        estado_else = mlg.copy()
    return estado_if.combine(estado_else)


def _pc_implicito(teste, policy):
    """A parte da etiqueta da condição que entra no pc: só os padrões com
    implicit = yes, com os fluxos marcados como implícitos."""
    r = MultiLabel()
    for padrao, label in teste.labels.items():
        if policy.is_implicit(padrao):           
            r.labels[padrao] = label.mark_implicit()
    return r


def _assignment(expr, policy, mlg, vulns, pc):
    """x = e, x += e, obj.campo = e (expr["left"] = expr["right"]).
    O alvo fica com a etiqueta do valor, mais a do pc."""
    alvo = expr["left"]
    valor = eval_expr(expr["right"], policy, mlg, vulns, pc)
    if expr["operator"] != "=":                   # +=, -=, ...: o valor antigo continua lá
        antigo = eval_expr(alvo, policy, mlg, vulns, pc)
        valor = valor.combine(antigo)
    valor = valor.combine(pc)                     # fluxo implícito

    nome = _nome_do_alvo(alvo)
    if nome is None:                              # alvo fora do subconjunto (a[i]): não seguimos
        return mlg.copy()
    linha = alvo["loc"]["start"]["line"]
    _verifica_sink(nome, linha, valor, policy, vulns)

    estado = mlg.copy()
    estado.set(nome, valor)
    return estado


def _nome_do_alvo(alvo):
    """O nome completo do alvo: "x" ou "div.innerHTML"."""
    if alvo["type"] == "Identifier":
        return alvo["name"]
    if alvo["type"] == "MemberExpression" and not alvo["computed"]:
        from member import full_name              
        try:
            return full_name(alvo)
        except NotImplementedError:
            return None
    return None                                   # alvo fora do subconjunto (ex.: a[i])


def _verifica_sink(nome, linha, valor, policy, vulns):
    """Se `nome` é sink de algum padrão, regista em vulns cada fluxo do valor
    nesse padrão. Em variáveis e campos os args do sink não contam."""
    for padrao, sinks in policy.sinks_matching(nome).items():  
        label = valor.labels.get(padrao)
        if label is None:                         # nada contaminado neste padrão
            continue
        for sink_nome, _args in sinks:
            for fonte, fluxos in label.sources.items():
                for fluxo in fluxos:
                    vulns.add(padrao, fonte, (sink_nome, linha), fluxo)


def _while(node, policy, mlg, vulns, pc):
    """while (node["test"]) node["body"].
    Repete a análise do corpo até o estado deixar de mudar (ponto fixo).
    O estado final inclui o caso de o corpo não correr nenhuma vez."""
    estado = mlg.copy()
    while True:
        teste = eval_expr(node["test"], policy, estado, vulns, pc)
        pc_dentro = pc.combine(_pc_implicito(teste, policy))

        estado_corpo = exec_stmt(node["body"], policy, estado, vulns, pc_dentro)
        proximo = estado.combine(estado_corpo)     # junta: 0 voltas ou mais

        if _estados_iguais(estado, proximo):        # já não muda: ponto fixo
            return proximo
        estado = proximo


def _estados_iguais(a, b):
    """True se os dois MultiLabelling têm as mesmas variáveis com as mesmas
    etiquetas. Usado para saber quando o while estabilizou."""
    if set(a.map) != set(b.map):
        return False
    for nome in a.map:
        labels_a = a.get(nome).labels
        labels_b = b.get(nome).labels
        if set(labels_a) != set(labels_b):        # os mesmos padrões?
            return False
        for padrao in labels_a:
            if labels_a[padrao].sources != labels_b[padrao].sources:
                return False
    return True


def _do_while(node, policy, mlg, vulns, pc):
    """do { body } while (test): o corpo corre uma vez, depois é um while."""
    estado = exec_stmt(node["body"], policy, mlg, vulns, pc)
    return _while(node, policy, estado, vulns, pc)


def _instrucao(expr):
    """Mete uma expressão dentro de um ExpressionStatement."""
    return {"type": "ExpressionStatement", "expression": expr, "loc": expr["loc"]}


def _for(node, policy, mlg, vulns, pc):
    """for (init; test; update) corpo: o mesmo que init; while (test) { corpo; update }."""
    estado = mlg.copy()
    if node.get("init") is not None:
        estado = exec_stmt(_instrucao(node["init"]), policy, estado, vulns, pc)

    corpo = [node["body"]]
    if node.get("update") is not None:
        corpo.append(_instrucao(node["update"]))
    bloco = {"type": "BlockStatement", "body": corpo}

    teste = node.get("test") or {"type": "Literal", "value": True, "loc": node["loc"]}
    while_equivalente = {"type": "WhileStatement", "test": teste, "body": bloco}
    return _while(while_equivalente, policy, estado, vulns, pc)