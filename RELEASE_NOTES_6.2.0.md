# Anchor 6.2.0 Release Notes

**Released:** 2026-12-14  
**Git tag:** `v6.2.0`

---

## Summary

Anchor 6.2.0 delivers the **hardening patch** — a comprehensive set of fixes and improvements that close critical gaps in static analysis, runtime guarding, secret handling, ledger integrity, and tool authorization. This release transforms Anchor from a pattern-matching scanner into a **defense-in-depth governance engine** with alias-aware AST analysis, centralized secret redaction, deny-by-default tool authorization, and cryptographically verifiable ledger checkpoints.

---

## Major Features

### 1. Alias-Aware Structural Detection (`anchor/scanner/python_calls.py`)
- **What:** A new AST visitor that resolves names the way Python does — following imports, aliases, `getattr`, `__builtins__`, `importlib`, and variable reassignment.
- **Detectors added:** `AST-SEC-007-SHELL` (shell invocation) and `AST-SEC-010-PYEXEC` (dynamic code execution).
- **Why:** Pattern detectors cannot distinguish `subprocess.run("ls", shell=True)` from `subprocess.run(user_input, shell=True)`. The structural detector tracks names through imports, aliases, and reassignments to flag only dangerous non-constant arguments.

### 2. Centralized Secret Redaction (`anchor/core/redact.py`)
- **What:** A single choke point that redacts API keys (AWS, GitHub, OpenAI, Anthropic), private keys, bearer tokens, and assigned secrets from **all** outputs — console, JSON reports, Markdown reports, and disk artifacts — before they leave the process.
- **Coverage:** AWS keys (`AKIA...`), GitHub tokens (`ghp_...`), OpenAI/Anthropic keys (`sk-...`), private key blocks, bearer tokens, and any `api_key = "..."` assignment.
- **Defense in depth:** Report directories (`.anchor/reports/`, `.anchor/violations/`) get a local `.gitignore *` so generated artifacts never accidentally enter Git.

### 3. Healer Safety (`anchor/core/healer.py`)
- **AST-checked edits:** Every suggested fix is parsed with `ast.parse()` before writing; edits that break syntax are rejected.
- **Atomic writes:** Uses `tempfile.mkstemp` + `os.replace` so partial writes never corrupt source files.
- **Auto-imports:** Missing `import os` auto-added when a fix uses `os.environ`.
- **No automatic `shell=False`:** a `shell=True` call is never rewritten. Review it, use an argument list without `shell=True`, or suppress it explicitly (see 6.2.1).

### 4. Tool Policy — Deny-by-Default Authorization (`anchor/toolpolicy.py`)
- **What:** A decorator that enforces argument constraints at call time. Every parameter **must** have a validator; missing rules fail at import time.
- **Validators:** `OneOf`, `IntRange`, `NumberRange`, `Matches` (regex), `PathWithin` (path traversal protection), `HttpsHost` (exact host allowlist, no subdomain tricks, no redirects).
- **Philosophy:** Pattern matching blocks known-bad; tool policy allows known-good. For any tool that writes, spends, deletes, or reaches the network, declare what is allowed.

### 5. External Ledger Checkpoints (`ANCHOR_DAC_CHECKPOINT`)
- **What:** Append-only/writable-once storage for signed chain heads. Verification compares the ledger tail against the external checkpoint — detects truncation and deletion.
- **Local `.head` file:** Written for convenience but **not** a security checkpoint (can be rewritten with the ledger).
- **Use case:** Write checkpoints to an immutable log, S3 with Object Lock, or a transparency service.

### 6. Runtime Guard Hardening (`anchor/guard.py`)
- **Payload normalization:** NFKC Unicode normalization, base64 token decoding, SQL comment stripping (`/**/` and `--`), whitespace collapsing, fullwidth character mapping.
- **Expanded payload rules:** SQL comments, `WHERE 1=1`, base64-decoded payloads, spaced credit cards, fullwidth characters, hidden `__str__`, `getattr` strings.
- **Signature binding:** `authorize_amount` uses `inspect.signature.bind()` so positional arguments and defaults work correctly; `ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1` restores old behavior with a warning.

---

## Semantic + Structural Fusion

`anchor/scanner/semantic.py` now runs the structural detector alongside the taint analyzer. Structural hits deduplicate against taint hits (same line + same rule = one finding). This gives you:
- **Taint precision** for data-flow cases (request → prompt → LLM)
- **Structural coverage** for alias/resolution cases that taint cannot see (import aliases, `getattr`, reassignment)

---

## Click Argument Parsing Fix

`anchor check` now uses `context_settings={"allow_interspersed_args": True}` on the `check` command group, so options like `--format json` can appear **after** the path:

```bash
anchor check ./src --format json   # works
anchor check --format json ./src   # also works
```

---

## Verified Test Coverage

| Test Suite | Tests | Status |
|------------|-------|--------|
| Full suite | 515 | ✅ Pass |
| Hardening tests (`test_hardening.py`) | 37 | ✅ Pass |
| Regression gaps | 27 | ✅ Pass |
| Threat model | 10 | ✅ Pass |
| Decision policies | 5 | ✅ Pass |
| Ledger/DAC | 4 | ✅ Pass |
| Tool policy | 5 | ✅ Pass |
| Healer | 4 | ✅ Pass |

---

## Migration Notes

- **No governance ID renumbering** — public IDs (`SEC-007`, `SEC-010`, etc.) unchanged.
- **Legacy IDs** (`AGT-001`, `SEC-002`) remain valid for reports and pragmas.
- **Attestation creation** now rejects past expiries at **creation time** (not verification).
- **`authorize_amount`** binds signature; positional args work. Set `ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1` for legacy behavior (warning logged).
- **Redaction** applies to all output formats; existing reports regenerated on next scan.

---

## Installation

```bash
pip install --upgrade anchor-audit==6.2.0
# or from source
pip install -e .
python -m maturin build --release
pip install --force-reinstall target/wheels/anchor_audit-6.2.0-cp310-abi3-*.whl
```

---

## Links

- **GitHub Release:** https://github.com/AnimusLab/Anchor/releases/tag/v6.2.0
- **Changelog:** `CHANGELOG.md` (see `## [6.2.0]`)
- **Docs:** `docs/SEMANTIC_ANALYSIS.md`, `docs/RUNTIME_DECISION_GOVERNANCE.md`, `docs/tool-policy.md`