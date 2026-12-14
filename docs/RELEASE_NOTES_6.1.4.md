# Anchor 6.1.4 — Release Notes

| | |
|---|---|
| **Version** | 6.1.4 |
| **Tag** | *(not created yet)* |
| **Release date** | 13 December 2026 |
| **Previous release** | 6.1.3 (9 December 2026) |
| **PyPI package** | `anchor-audit==6.1.4` |
| **Status** | Prepared, not published. Publish only after CI passes on the release commit. |

## Summary

Anchor 6.1.4 separates **governance rule identity** from **implementation detector identity**
and adds **semantic taint analysis** for Python. It also includes the post-6.1.3 hardening
work: trusted authorization limits, scanning of streamed `httpx` responses, `--strict-scan`,
real runtime deactivation, and CI coverage for the interactive `anchor init` consent tests.

No public governance ID was renumbered, and no signed governance file, `GOVERNANCE.lock`,
signature, or key material was modified.

## Semantic detection

Pattern rules cannot distinguish a fixed shell command from an attacker-controlled one. The
new taint layer asks whether untrusted data can actually reach the sink:

```python
subprocess.run("ls -l", shell=True)                          # not reported
subprocess.run("ls " + request.args["dir"], shell=True)      # SEM-SEC-007-TAINT
```

Eight detectors cover prompt construction, vector-store ingestion, shell execution, SQL text,
`eval`/`exec`, deserialization, credential egress and request-controlled network targets. They
map to declared rules `SEC-001`, `SEC-002`, `SEC-004`, `SEC-006`, `SEC-007`, `SEC-008`,
`SEC-009` and `SEC-010`; declared rules with a verified mapping rise from 8 to 11. Sanitisers
clear taint; unknown calls do not. Limitations (per-function taint, Python only) are stated in
the report's `scan_coverage`, not hidden. Details: `docs/SEMANTIC_ANALYSIS.md`.

## Why detector identity is separate

`src/lib.rs` previously used one `rule_id` field for two jobs. Two different checks shared an
identifier, and the signed rule did not always mean what the detector did:

| Legacy ID | Detector 1 | Detector 2 | Signed rule meaning |
|---|---|---|---|
| `AGT-001` | Transparency disclosure | Human oversight | *Agent Action Authorization Bypass* — neither |
| `SEC-002` | Hardcoded secret leakage | Data poisoning | *Data Poisoning* — only the second |

A report containing `AGT-001` was therefore ambiguous. 6.1.4 gives every implementation check a
unique `detector_id`, keeps `rule_id` only for verified canonical mappings, and retains the old
value as `legacy_rule_id`.

## Detector table

| Before | Detector ID | Verified canonical rule | Legacy ID |
|---|---|---|---|
| `AGT-001` (transparency) | `CODE-AGT-001-TRANSPARENCY` | — | `AGT-001` |
| `AGT-001` (oversight) | `CODE-AGT-001-OVERSIGHT` | `ETH-003` | `AGT-001` |
| `RBI-007` | `CODE-RBI-007-LOGGING` | `EU-ART12` | `RBI-007` |
| `SEC-001` | `CODE-SEC-001-INJECTION` | `SEC-001` | `SEC-001` |
| `SEC-002` (secret) | `CODE-SEC-002-SECRET` | — | `SEC-002` |
| `SEC-002` (poisoning) | `CODE-SEC-002-POISONING` | `SEC-002` | `SEC-002` |
| `SEC-004` | `CODE-SEC-004-CREDENTIALS` | `SEC-004` | `SEC-004` |
| `SEC-007` | `CODE-SEC-007-SHELL` | `SEC-007` | `SEC-007` |
| `SEC-010` | `CODE-SEC-010-PYEXEC` | `SEC-010` | `SEC-010` |
| `ETH-001` | `CODE-ETH-001-PROXY` | `ETH-001` | `ETH-001` |
| `OPS-001` | `CODE-OPS-001-LEGACY` | — | `OPS-001` |

The three unmapped detectors stay unmapped on purpose. A matching prefix is not evidence that a
detector implements a signed rule.

## Semantic detector table

| Rule | Detector | Fires only when |
|---|---|---|
| `SEC-001` | `SEM-SEC-001-TAINT` | untrusted data reaches an LLM prompt argument |
| `SEC-002` | `SEM-SEC-002-TAINT` | an untrusted document is written to a retrieval index |
| `SEC-004` | `SEM-SEC-004-TAINT` | credential-file content reaches a network or prompt sink |
| `SEC-006` | `SEM-SEC-006-TAINT` | request data becomes a URL, host or socket target |
| `SEC-007` | `SEM-SEC-007-TAINT` | a tainted command runs through a shell |
| `SEC-008` | `SEM-SEC-008-TAINT` | untrusted bytes reach an unsafe deserializer |
| `SEC-009` | `SEM-SEC-009-TAINT` | a tainted value is interpolated into SQL text |
| `SEC-010` | `SEM-SEC-010-TAINT` | `eval`/`exec`/`compile` receives tainted data |

## Report compatibility

Legacy fields keep their names and values:

```json
{
  "file": "agent.py",
  "line": 2,
  "name": "Autonomous Action Human Oversight Gate",
  "aggregated_rule_ids": "AGT-001",
  "detector_ids": "CODE-AGT-001-OVERSIGHT",
  "canonical_rule_ids": "ETH-003",
  "statutory_references": "EU-ART14",
  "severity": "blocker"
}
```

- `aggregated_rule_ids` is unchanged for dashboards, scripts, and existing severity logic.
- `canonical_rule_ids` is an empty string when no mapping is verified.
- `scan_coverage.legacy_identifiers.deprecated` marks `AGT-001` and `SEC-002` as deprecated
  finding labels (they are still valid suppression identifiers).
- Runtime audits expose `matched_rule_ids`, `matched_detector_ids`, and
  `matched_canonical_rule_ids`.
- Ignore pragmas may name a legacy ID, a detector ID, or a canonical rule. A legacy
  `# anchor: ignore AGT-001` still suppresses both historical detectors; a detector-specific
  pragma suppresses only that detector.

Terminal output now identifies the detector separately:

```text
  ❌ [AGT-001] Autonomous Action Human Oversight Gate
     Severity:   BLOCKER
     Detector:   CODE-AGT-001-OVERSIGHT
     Canonical:  ETH-003
     Trace URI:  file:///.../agent.py#L2
     Statutes:   EU-ART14
     Code:       bypass_human_auth = True
```

## Validation

- `validate_code_rules()` runs at engine startup and rejects duplicate `detector_id` values and
  duplicate canonical mappings that are not explicitly allowed.
- Rust tests: 6 passed, including uniqueness of every shipped detector, duplicate rejection,
  and allowed legacy sharing.
- Python tests: 411 passed, 3 skipped (two POSIX-only PTY tests on Windows and one test that
  needs the `openai` SDK).
- `python -m anchor check .` → no findings; `--strict-scan` → exit 0.
- CI runs the same suite on Ubuntu, Windows, and macOS; the interactive PTY tests execute on
  Linux and macOS.

## Still intentionally unchanged

- Signed governance files and `GOVERNANCE.lock` are untouched; governance-integrity
  verification is unchanged.
- Public rule IDs are not renumbered.
- The three unmapped detectors remain unmapped until a properly signed governance rule exists.
- PyPI 6.1.2 remains unattested; trusted publishing applies to later releases.
