# Análise Estática de Fluxos de Informação em Slices de JavaScript

Ferramenta em Python que analisa uma *slice* de JavaScript e, dado um conjunto de padrões de vulnerabilidade (fontes, sanitizadores e sinks), reporta os fluxos de informação ilegais que encontra. Projeto de Segurança de Software (grupo 33).

## Requisitos

- Python entre 3.11 e 3.13
- `esprima` 4.0.1 (mais nenhum módulo além da biblioteca padrão)

```
pip install esprima==4.0.1
```

## Como correr

```
python3 ./js_analyser.py <slice>.js <padrões>.json
```

O resultado é escrito em `./output/<slice>.output.json`.

Exemplo:

```
python3 ./js_analyser.py slices/T33-12/binario.js slices/T33-12/binario.patterns.json
```

## Testes

```
python3 -m unittest
```

Para comparar o output com o esperado:

```
python3 slices/validate.py -o output/<slice>.output.json -t <pasta>/<slice>.output.json
```

## Como funciona

1. `js_analyser.py` lê a slice, faz o parse com o `esprima` e lê os padrões (`Policy`).
2. `eval_stmt.exec_stmt` percorre as instruções e atualiza o estado da análise.
3. `eval_expr.eval_expr` calcula a etiqueta de cada expressão e, ao chegar a um sink, regista o fluxo.
4. `Vulnerabilities` agrupa os fluxos e gera o output, que é escrito em JSON.

### Estruturas de dados

- `Label`: para um padrão, que fontes `(nome, linha)` chegam a um valor e com que fluxos (explícito ou implícito, e que sanitizadores passaram).
- `MultiLabel`: um `Label` por padrão, para uma expressão ou variável.
- `MultiLabelling`: o estado da análise, para cada variável o seu `MultiLabel`.
- `pc`: o `MultiLabel` das condições dos `if`/`while` à volta, usado nos fluxos implícitos (só nos padrões com `"implicit": "yes"`).

As operações devolvem objetos novos, não alteram os recebidos.

## Estrutura do projeto

| Ficheiro | Para que serve |
|---|---|
| `js_analyser.py` | Ponto de entrada (`main`) |
| `policy.py` | Diz se um nome é fonte, sanitizador ou sink de que padrões |
| `eval_stmt.py` | Instruções: blocos, atribuições, `if`, `while`, `do-while`, `for` |
| `eval_expr.py` | Expressões: literais, identificadores, unários, binários, lógicos, `?:`, chamadas, membros |
| `member.py` | Nome completo de um acesso a campo (`a.b.c`) |
| `label.py`, `multilabel.py`, `multilabelling.py` | Estruturas de dados |
| `vulnerabilities.py` | Junta os fluxos e gera o output |
| `test_*.py` | Testes unitários |
| `slices/` | Testes da comunidade (`T33-NN`) e `validate.py` |
| `slices-bonus/` | Testes das construções extra |

### Onde mexer para...

| Quero... | Onde |
|---|---|
| Mudar o que é fonte, sanitizador ou sink | `policy.py` |
| Tratar uma expressão nova | `eval_expr.py` (dispatcher + uma função `_nome`) |
| Tratar uma instrução nova | `eval_stmt.py` (dispatcher + uma função `_nome`) |
| Mudar como dois valores se juntam (`+`, `?:`) | `_binary` / `_conditional` em `eval_expr.py` |
| Mudar o formato do JSON de saída | `to_output` em `vulnerabilities.py` |
| Mudar como os ciclos convergem | `_while` em `eval_stmt.py` |

## Construções suportadas

- Obrigatórias: `Literal`, `Identifier`, `UnaryExpression`, `BinaryExpression`, `CallExpression`, `MemberExpression` (com ponto), `AssignmentExpression`, `BlockStatement`, `ExpressionStatement`, `IfStatement`, `WhileStatement`.
- Extra (bónus): `LogicalExpression`, `ConditionalExpression` (com fluxo implícito), `DoWhileStatement`, `ForStatement`.

## Limitações conhecidas

- Construções desconhecidas são ignoradas (expressão: etiqueta vazia; instrução: estado igual). Pode causar falsos negativos.
- Acessos com [] (a[i]) não são analisados com precisão (tratados como construção desconhecida, ver acima).
- `x++` como instrução não altera o estado.
- Uma variável que pode não ter sido atribuída é tratada como fonte por defeito (possíveis falsos positivos).
- A ferramenta não avalia se um sanitizador é adequado: o fluxo continua reportado, com a lista dos sanitizadores.