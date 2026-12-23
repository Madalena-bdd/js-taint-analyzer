# Static Analysis of Information Flows in JavaScript Slices

Python tool that analyses a JavaScript *slice* and, given a set of vulnerability patterns (sources, sanitizers and sinks), reports the illegal information flows it finds. Software Security project (group 33).

## Requirements

- Python between 3.11 and 3.13
- `esprima` 4.0.1 (no other module beyond the standard library)

```
pip install esprima==4.0.1
```

## How to run

```
python3 ./js_analyser.py <slice>.js <patterns>.json
```

The result is written to `./output/<slice>.output.json`.

Example:

```
python3 ./js_analyser.py slices/T33-12/binario.js slices/T33-12/binario.patterns.json
```

## Tests

```
python3 -m unittest
```

This also runs the tool on every slice of `slices-official/`, `slices/` and `slices-bonus/` (`test_slices.py`). To run only those:

```
python3 -m unittest test_slices
```

To compare the output of one slice with the expected one:

```
python3 slices/validate.py -o output/<slice>.output.json -t <folder>/<slice>.output.json
```

## How it works

1. `js_analyser.py` reads the slice, parses it with `esprima` and reads the patterns (`Policy`).
2. `eval_stmt.exec_stmt` walks the statements and updates the analysis state.
3. `eval_expr.eval_expr` computes the label of each expression and, when it reaches a sink, records the flow.
4. `Vulnerabilities` groups the flows and generates the output, which is written as JSON.

### Data structures

- `Label`: for one pattern, which sources `(name, line)` reach a value and with which flows (explicit or implicit, and which sanitizers they passed through).
- `MultiLabel`: one `Label` per pattern, for an expression or variable.
- `MultiLabelling`: the analysis state, for each variable its `MultiLabel`.
- `pc`: the `MultiLabel` of the surrounding `if`/`while` conditions, used in implicit flows (only in patterns with `"implicit": "yes"`).

The operations return new objects; they do not change the ones they receive.

## Project structure

| File | Purpose |
|---|---|
| `js_analyser.py` | Entry point (`main`) |
| `policy.py` | Says whether a name is a source, sanitizer or sink of which patterns |
| `eval_stmt.py` | Statements: blocks, assignments, `if`, `while`, `do-while`, `for` |
| `eval_expr.py` | Expressions: literals, identifiers, unary, binary, logical, `?:`, calls, members |
| `member.py` | Full name of a field access (`a.b.c`) |
| `label.py`, `multilabel.py`, `multilabelling.py` | Data structures |
| `vulnerabilities.py` | Joins the flows and generates the output |
| `test_*.py` | Unit tests |
| `test_slices.py` | End-to-end tests: runs the tool on all the slices |
| `slices-official/` | Slices given with the project specification |
| `slices/` | Community tests (`T33-NN`) and `validate.py` |
| `slices-bonus/` | Tests for the extra constructs |

### Where to change things for...

| I want to... | Where |
|---|---|
| Change what is a source, sanitizer or sink | `policy.py` |
| Handle a new expression | `eval_expr.py` (dispatcher + a `_name` function) |
| Handle a new statement | `eval_stmt.py` (dispatcher + a `_name` function) |
| Change how two values are joined (`+`, `?:`) | `_binary` / `_conditional` in `eval_expr.py` |
| Change the output JSON format | `to_output` in `vulnerabilities.py` |
| Change how loops converge | `_while` in `eval_stmt.py` |

## Supported constructs

- Mandatory: `Literal`, `Identifier`, `UnaryExpression`, `BinaryExpression`, `CallExpression`, `MemberExpression` (dot), `AssignmentExpression`, `BlockStatement`, `ExpressionStatement`, `IfStatement`, `WhileStatement`.
- Extra (bonus): `LogicalExpression`, `ConditionalExpression` (with implicit flow), `DoWhileStatement`, `ForStatement`, `ArrayExpression`, `MemberExpression` with brackets (`a[i]`, `a["b"]`).

## Known limitations

- Unknown constructs are ignored (expression: empty label; statement: unchanged state). May cause false negatives.
- An array is treated as one variable: `a[0]` and `a[1]` share the same label (possible false positives). `a["b"]` is the same as `a.b`. Reading `a[k]` includes the fields of `a`, but writing `a[k]` does not change `a.b` (possible false negatives).
- An object carries the labels of its fields when it is read (`f(o)`), but not when one of its methods is called (`o.m()`), to avoid false positives with objects such as `document`.
- A field of an object with no name (`f().x`) is checked as source and sink, but a value written to it is not remembered.
- `x++` as a statement does not change the state.
- A variable that may not have been assigned is treated as a default source (possible false positives).
- The tool does not evaluate whether a sanitizer is adequate: the flow is still reported, with the list of sanitizers.
- Assignments nested inside other expressions (e.g. `if ((x = src()))`, `f(x = src())`) are not followed: the assigned variable is treated as never assigned. Chained assignments (`a = b = src()`) are supported.