# Semantic (taint-flow) analysis

## Why patterns are not enough

A pattern detector answers "does this line contain a dangerous call?". That is cheap, but it
cannot tell these apart:

```python
subprocess.run("rm -rf /tmp/build", shell=True)          # fixed command
subprocess.run("rm -rf " + request.args["dir"], shell=True)  # attacker-controlled
```

The first is a deliberate shell invocation. The second is command injection. Both match the
same regular expression, so a pattern detector must either miss the second or accuse the
first. The same problem applies to prompts, SQL, `eval`, deserialization and vector-store
writes.

Anchor 6.1.4 adds a second layer that tracks **where a value came from**. A finding requires
untrusted data to reach a sink, and a sanitiser on the path clears it.

## What runs

`anchor/scanner/semantic.py`, invoked by `anchor check` on every readable `*.py` file.

| Detector | Rule | Fires when | Severity |
|---|---|---|---|
| `SEM-SEC-001-TAINT` | `SEC-001` | Request, stdin, tool or handler data reaches an LLM prompt argument | blocker |
| `SEM-SEC-002-TAINT` | `SEC-002` | An untrusted document is written to a retrieval index | blocker |
| `SEM-SEC-004-TAINT` | `SEC-004` | Content read from a credential file reaches a network or prompt sink | blocker |
| `SEM-SEC-006-TAINT` | `SEC-006` | Request data becomes a URL, host or socket target | error |
| `SEM-SEC-007-TAINT` | `SEC-007` | A command built from untrusted data runs through a shell | blocker |
| `SEM-SEC-008-TAINT` | `SEC-008` | pickle/marshal/dill/torch, or `yaml.load` without a safe loader, receives untrusted bytes | error |
| `SEM-SEC-009-TAINT` | `SEC-009` | A tainted value is interpolated into SQL text instead of passed as a parameter | blocker |
| `SEM-SEC-010-TAINT` | `SEC-010` | `eval`/`exec`/`compile`/`__import__` receives a tainted expression | blocker |

All eight map to declared rules, so they are counted as verified coverage.

## Sources

A value is untrusted when it comes from:

- `input()`, `sys.stdin.read/readline`;
- Flask/FastAPI/Starlette request accessors (`request.json`, `.form`, `.args`, `.values`,
  `.data`, `.get_json`, `.body`, `.query_params`, `.files`, ...);
- tool results (`tool.invoke`, `tool.run`, `tool.execute`);
- parameters of a route/tool handler (FastAPI `@app.get`, Flask `@app.route`,
  `@tool`, or any decorator containing `tool`/`route`);
- parameters named like external input (`user_input`, `prompt`, `payload`, `query`,
  `document`, `data`, ...);
- the module-level request object (`from flask import request`).

## Propagation and sanitisers

Taint follows assignment, f-strings, `+`/`%` formatting, `.format()`, subscripts, attributes,
list/dict/tuple literals, `await`, `with ... as`, loop targets and returns inside a function.
A call on a tainted receiver stays tainted (`payload.get("q").strip()`).

These names clear taint: `sanitize`, `sanitize_prompt`, `sanitise`, `escape`, `html.escape`,
`markupsafe.escape`, `bleach.clean`, `shlex.quote`, `quote`, `validate`, `validate_input`,
`safe`, `to_safe`, `purify`, `clean`. Anything else does not clear taint, so an unrecognised
"sanitiser" cannot silently downgrade a finding.

## Precision examples

Flagged:

```python
q = request.get_json()["q"]
prompt = f"Summarize: {q}"
client.chat.completions.create(messages=[{"role": "user", "content": prompt}])
```

Not flagged:

```python
prompt = "Summarize this document"                       # constant
cursor.execute("SELECT * FROM t WHERE id=?", (user_id,)) # parameterised
subprocess.run(["ls", "-l"])                              # no shell, constant
yaml.load(data, Loader=yaml.SafeLoader)                   # safe loader
clean = sanitize_prompt(request.args["q"])                # sanitiser
db.add(Record(name=request.form["name"]))                 # not a vector store
```

## Limitations, stated in the report

- **One function per analysis.** A value returned by a helper and passed to a sink elsewhere
  is not followed. The pattern detectors still run, so this is a precision gap, not a blind
  spot that is hidden.
- **No branch or alias sensitivity.** Assignments are unioned in program order; two variables
  that alias the same object are tracked separately.
- **Python only.** TypeScript/JavaScript still receive pattern and supplemental checks.
- **Not a proof of safety.** A no-findings result means no tainted flow matched a known sink
  shape.

These limits are emitted in `scan_coverage.checks_not_run_by_this_command` and
`scan_coverage.detectors_executed.python_semantic`, so a report never implies whole-program
dataflow analysis.

## Report identity

A semantic finding carries the same three identities as any other:

```json
{
  "file": "app.py",
  "line": 5,
  "name": "Prompt Injection (untrusted data reaches a prompt sink)",
  "aggregated_rule_ids": "SEC-001",
  "detector_ids": "SEM-SEC-001-TAINT",
  "canonical_rule_ids": "SEC-001",
  "statutory_references": "OWASP-LLM01",
  "severity": "blocker",
  "semantic_detail": "untrusted data reaches an LLM prompt argument"
}
```

Pragmas work on all three identities:

```python
client.chat.completions.create(...)  # anchor: ignore SEM-SEC-001-TAINT -- reviewed
client.chat.completions.create(...)  # anchor: ignore SEC-001 -- reviewed
```

When several mechanisms match the same defect at the same line, the more precise finding
wins: a native detector keeps its identity (`CODE-SEC-002-POISONING`), and a taint finding
supersedes the weaker generic pattern (`TEXT-SEC-023` for deserialization). This avoids
double-reporting one flow twice.

## Adding a detector

1. Add a `SemanticRule` to `RULES` with a unique `SEM-*` detector ID and a **declared**
   canonical `rule_id`.
2. Map the sink in `_sink_rule`: evaluate the argument with `scope.evaluate`, and require
   taint (and, for shell/SQL, the risky construction).
3. Add a positive test, a negative test that proves the safe form is not flagged, and keep
   the identity test green (`test_every_semantic_detector_maps_to_a_declared_rule`).
4. Run `python scripts/rule_coverage.py --write`.

A detector with no declared canonical rule must not be added; that is the difference between
an implementation check and a governance obligation.
