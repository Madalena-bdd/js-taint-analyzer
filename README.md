# JS Taint Analyzer

Static taint analysis tool for JavaScript that detects injection vulnerabilities by tracking **explicit and implicit information flows** from untrusted sources to sensitive sinks.

Given a JavaScript program slice and a set of vulnerability patterns, the tool parses the code into an AST, propagates taint labels through every statement and expression, and reports each illegal flow it finds, together with the sanitizers applied along the way.

> Developed as the group project for the Software Security course (MSc in Telecommunications and Informatics Engineering, Instituto Superior Técnico, 2026/27).

## Example

**Input:** a slice (`example.js`)

```javascript
q = getParam("name");
safe = escapeHTML(q);
document.write(q);
document.write(safe);
if (q) { msg = "hi"; } else { msg = ""; }
element.innerHTML = msg;
```

**Input:** a vulnerability pattern (`example.patterns.json`)

```json
[
  {
    "vulnerability": "XSS",
    "sources": ["getParam"],
    "sanitizers": ["escapeHTML"],
    "sinks": ["document.write", "innerHTML"],
    "implicit": "yes"
  }
]
```

**Output:** the flows detected

| # | Source (line) | Sink (line) | Flow | Sanitized by |
|---|---|---|---|---|
| XSS_1 | `getParam` (1) | `document.write` (3) | explicit | none: **vulnerable** |
| XSS_2 | `getParam` (1) | `document.write` (4) | explicit | `escapeHTML` (line 2) |
| XSS_3 | `getParam` (1) | `innerHTML` (6) | implicit | none: the value of `msg` depends on a tainted condition |

The third flow is the interesting one: no tainted data is ever assigned to `msg`, but an attacker who controls `q` controls which branch runs, and therefore what reaches the sink.

## Features

- **Explicit flows:** assignments, function calls, binary, unary, logical and conditional expressions, member access (`a.b.c`), arrays and computed indexes.
- **Implicit flows:** taint carried by the control flow of `if/else`, `while`, `do-while` and `for` conditions.
- **Loops:** analysed until the abstract state reaches a fixed point, so flows that only appear after several iterations are detected.
- **Sanitizers:** each flow records the sanitizers it went through, so partially sanitized paths are distinguished from fully vulnerable ones.
- **Uninitialized variables:** treated as potential sources, as their value may come from outside the slice.
- **Multiple patterns:** analysed at once, each with its own sources, sanitizers and sinks (XSS, SQL injection, command injection, etc.).

## How it works

```
slice.js ──► esprima (AST) ──► statement/expression evaluator ──► vulnerabilities ──► output.json
                                        ▲
patterns.json ──► Policy ───────────────┘
```

1. `js_analyser.py` parses the slice with `esprima` and loads the patterns into a `Policy`.
2. `eval_stmt.py` walks the statements, keeping a *program counter* label for implicit flows and merging states across branches and loop iterations.
3. `eval_expr.py` computes the taint label of each expression and, when it reaches a sink, records the flow.
4. `label.py`, `multilabel.py` and `multilabelling.py` hold the taint state: which sources and sanitizers affect each variable, per vulnerability pattern.
5. `vulnerabilities.py` groups the detected flows and produces the JSON report.

## Getting started

Requirements: Python 3.11 to 3.13 and `esprima` 4.0.1.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install esprima==4.0.1

python3 ./js_analyser.py <slice>.js <patterns>.json
```

The report is written to `./output/<slice>.output.json`.

## Testing

The project has **243 unit and integration tests**, covering the taint lattice, the policy, every supported construct and the full tool on dozens of example slices.

```bash
python3 -m unittest            # all tests
python3 -m unittest test_slices  # end-to-end tests on the slices only
```

## Tech stack

Python · esprima · unittest

## Authors

Group 33: Madalena Bordadágua, Madalena Martins and Mariana Antunes