# Static Analysis of Information Flows in JavaScript Slices

Python tool that analyses a JavaScript *slice* and, given a set of vulnerability patterns (sources, sanitizers and sinks), reports the illegal information flows it finds. Software Security project (group 33).

## Requirements

- Python between 3.11 and 3.13
- `esprima` 4.0.1 (no other module beyond the standard library)

```
python3 -m venv .venv
source .venv/bin/activate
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

To run only one test file, class or test:

```
python3 -m unittest test_policy
python3 -m unittest test_policy.TestCasa
python3 -m unittest -k while
```

To compare the output of one slice with the expected one (look for `MISSING FLOWS` and `WRONG FLOWS`):

```
python3 js_analyser.py slices/T33-12/binario.js slices/T33-12/binario.patterns.json
python3 slices/validate.py -o output/binario.output.json -t slices/T33-12/binario.output.json
```

## Adding a new construct

1. Add a slice in `slices-bonus/<name>/` (`<name>.js`, `<name>.patterns.json`, `<name>.output.json`). `test_slices.py` finds it without any change, and it should fail.
2. See the AST, to know the type of the node and the names of its parts:

   ```
   python3 -c 'import esprima; print(esprima.parseScript(open("slices-bonus/for/for.js").read()))'
   ```

3. If it has a value it is an expression (`eval_expr.py`); otherwise, it is a statement (`eval_stmt.py`). Add an `if kind == ...` to the dispatcher and a `_name` function, starting from the most similar one.
4. Run `python3 -m unittest` again.

To find the places in the code that are more likely to change:

```
grep -n "# To \|goes here\|not handled" *.py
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

The operations of `Label` and `MultiLabel` return new objects. `exec_stmt` returns a new state; inside a statement, `assign` changes that copy in place, so that `f(x = e)` also updates `x`.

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
- An assignment inside `&&`, `||` or `?:` changes the state (`c && (x = src())`), but without the implicit flow of `c` (possible false negatives).

## Organisation

The work was divided into issues on a shared board, each one with one person responsible. Each issue has its own branch, `i<number>-<name>` (e.g. `i10-while`), merged into `main` with a merge request. Fixes found later went in new branches, and may touch files of other issues.

| Issue | What | Responsible |
|---|---|---|
| #01 | `Label`, `MultiLabel`, `MultiLabelling` | Mariana Antunes |
| #02 | Expressions: literal, identifier, unary, binary | Mariana Antunes |
| #03, #04 | `Policy`: name matching, sinks with `args`, `implicit` | Madalena Bordadágua |
| #05 | `Vulnerabilities`: flows and output | Madalena Bordadágua |
| #06 | `MemberExpression` | Madalena Bordadágua |
| #07 | `CallExpression` | Madalena Martins |
| #08 | `AssignmentExpression` | Madalena Martins |
| #09, #10 | Statements: block, `if`, `while` (fixed point) | Madalena Martins |
| #11 | Implicit flows (`pc`) | Madalena Martins |
| #12 | `js_analyser.py` (command line) | Mariana Antunes |
| #13 | End-to-end tests (`test_slices.py`) | Madalena Bordadágua |
| #14 | Slices for expressions (T33-12..14) and bonus | Mariana Antunes |
| #15, #20 | Bonus: `&&`, `\|\|` and `?:` | Mariana Antunes |
| #18 | Slices for names, fields and sanitizers (T33-16..19) | Madalena Bordadágua |
| #19 | Slices for `if`, `while`, implicit flows, sanitizers and assignments (T33-01..11, T33-15) | Madalena Martins |
| #21 | Bonus: `a[i]` and arrays | Madalena Bordadágua |
| #22 | Bonus: `for` and `do-while` | Madalena Martins |

To see the history of the project:

```
git log --oneline --graph      # commits and branches
git log --oneline -- policy.py # commits that changed one file
```
