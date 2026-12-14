# Governance rule IDs vs. detector IDs

Anchor reports findings from two different kinds of identity:

- A **governance rule** (`rule_id`) is policy. It is declared in the signed files under
  `anchor/governance` and says *what must be governed*.
- A **detector** (`detector_id`) is implementation. It says *how this engine recognises a
  possible violation*.

They are not interchangeable. This document records the 6.1.4 split, the verified mappings,
the identifiers that remain unmapped, and how older reports and pragmas keep working.

## Root cause

`src/lib.rs` used one field, `rule_id`, for both jobs. Two different checks therefore shared
an identifier, and the shared value did not always mean what the signed rule means:

| Legacy ID | Detector 1 | Detector 2 | What the signed rule actually says |
|---|---|---|---|
| `AGT-001` | Transparency disclosure (`EU-ART52`) | Human oversight (`EU-ART14`) | *Agent Action Authorization Bypass* — neither check |
| `SEC-002` | Hardcoded secret leakage (`OWASP-LLM06`) | Data poisoning (`OWASP-LLM03`) | *Data Poisoning* — only the second check |

A report that said `AGT-001` did not identify what fired. Renumbering the governance IDs was
not an option: it would change public identities and require re-signing `GOVERNANCE.lock`
with a key that is deliberately held outside the repository. The implementation layer can be
corrected without touching signed policy.

## Identity model

Every `CodeRule` now carries:

| Field | Meaning |
|---|---|
| `detector_id` | Unique, stable implementation identity. Never changes when a mapping is refined. |
| `rule_id` | Verified canonical governance mapping, or `None`. A matching prefix is **not** evidence of equivalence. |
| `legacy_rule_id` | Identifier older reports, scripts, dashboards, and ignore pragmas use. Still emitted unchanged. |

Structural sharing is fine: two detectors may share a `legacy_rule_id` during migration.
Sharing a canonical `rule_id` is rejected unless the ID is listed in
`ALLOWED_SHARED_CANONICAL_RULE_IDS` after review. The list is empty today.

## Before / after

| Before | After: detector | After: canonical rule | Legacy ID |
|---|---|---|---|
| `AGT-001` (transparency) | `CODE-AGT-001-TRANSPARENCY` | *none verified* | `AGT-001` |
| `AGT-001` (oversight) | `CODE-AGT-001-OVERSIGHT` | `ETH-003` (via `EU-ART14.maps_to`) | `AGT-001` |
| `RBI-007` (logging) | `CODE-RBI-007-LOGGING` | `EU-ART12` | `RBI-007` |
| `SEC-001` | `CODE-SEC-001-INJECTION` | `SEC-001` | `SEC-001` |
| `SEC-002` (secret) | `CODE-SEC-002-SECRET` | *none verified* | `SEC-002` |
| `SEC-002` (poisoning) | `CODE-SEC-002-POISONING` | `SEC-002` | `SEC-002` |
| `SEC-004` | `CODE-SEC-004-CREDENTIALS` | `SEC-004` | `SEC-004` |
| `SEC-007` | `CODE-SEC-007-SHELL` | `SEC-007` | `SEC-007` |
| `SEC-010` | `CODE-SEC-010-PYEXEC` | `SEC-010` | `SEC-010` |
| `ETH-001` | `CODE-ETH-001-PROXY` | `ETH-001` | `ETH-001` |
| `OPS-001` (legacy path) | `CODE-OPS-001-LEGACY` | *none verified* | `OPS-001` |

Supplemental text detectors are implementation identities too; they use `TEXT-<rule_id>`
(for example `TEXT-SEC-024`) and currently have no verified canonical mapping.

## Verified canonical mappings

These mappings were checked against the signed rule text, not inferred from the prefix:

- `EU-ART12` ← `CODE-RBI-007-LOGGING` — record-keeping / tamper-evident logs.
- `ETH-003` ← `CODE-AGT-001-OVERSIGHT` — `EU-ART14` explicitly declares `maps_to: "ETH-003"`.
- `SEC-001` ← `CODE-SEC-001-INJECTION` — prompt injection.
- `SEC-002` ← `CODE-SEC-002-POISONING` — data poisoning.
- `SEC-004` ← `CODE-SEC-004-CREDENTIALS` — credential harvesting.
- `SEC-007` ← `CODE-SEC-007-SHELL` — shell injection.
- `SEC-010` ← `CODE-SEC-010-PYEXEC` — insecure Python execution.
- `ETH-001` ← `CODE-ETH-001-PROXY` — bias/discrimination through a prohibited proxy feature.

The semantic taint analyser adds eight more MAPPED detectors, so the same governance rule can
have a precise implementation: `SEM-SEC-001-TAINT`, `SEM-SEC-002-TAINT`, `SEM-SEC-004-TAINT`,
`SEM-SEC-006-TAINT`, `SEM-SEC-007-TAINT`, `SEM-SEC-008-TAINT`, `SEM-SEC-009-TAINT` and
`SEM-SEC-010-TAINT`. They are implementation identities in their own right; the canonical rule
is what they implement. See `docs/SEMANTIC_ANALYSIS.md`.

## Unmapped detectors

These detectors have no verified canonical rule. They emit a legacy identifier for
compatibility, but a report must not read that legacy value as the signed rule:

- `CODE-AGT-001-TRANSPARENCY` — signed `AGT-001` is *Agent Action Authorization Bypass*;
  the detector only checks disclosure (`EU-ART52`). No canonical rule matches yet.
- `CODE-SEC-002-SECRET` — signed `SEC-002` is *Data Poisoning*; the detector finds secrets
  (`OWASP-LLM06`). No canonical rule matches yet.
- `CODE-OPS-001-LEGACY` — signed `OPS-001` is *Availability and Denial*; the detector finds a
  re-enabled deprecated execution path. No canonical rule matches yet.

Adding a real mapping requires a new or amended signed governance rule, with the usual
signing-key custody. Until then, these stay unmapped.

## Compatibility and migration

Reports carry all identities at once. Legacy fields keep their names and values:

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

- `aggregated_rule_ids` is unchanged. Existing dashboards, scripts, and severity logic keep
  working.
- `detector_ids` and `canonical_rule_ids` are new. `canonical_rule_ids` is an empty string
  when no mapping is verified.
- `scan_coverage.legacy_identifiers.deprecated` lists legacy IDs shared by more than one
  detector (`AGT-001`, `SEC-002`). `code_rules()` exposes the same marker as
  `legacy_id_deprecated` per detector.
- Runtime payload audits expose the same split as `matched_rule_ids` (legacy),
  `matched_detector_ids`, and `matched_canonical_rule_ids`.
- `GET /v1/audit` responses include `matched_rule_ids`, `matched_detector_ids`, and
  `matched_canonical_rule_ids`.

Ignore pragmas match any of the three identities:

```python
os.system(cmd)  # anchor: ignore SEC-007
os.system(cmd)  # anchor: ignore CODE-SEC-007-SHELL
```

Legacy pragmas suppress exactly what they suppressed before the split. A pragma naming
`AGT-001` still suppresses both historical detectors; naming a detector ID or a verified
canonical ID suppresses only findings that carry it. New suppression rules should use the
unambiguous detector or canonical identifier.

The legacy `AGT-001` / `SEC-002` values are deprecated as *finding descriptions*. They remain
valid suppression identifiers for the migration period and will not be silently reinterpreted
as a different rule.

## Validation

- `validate_code_rules()` runs at engine startup and rejects duplicate `detector_id` values
  and duplicate canonical mappings that are not explicitly allowed.
- Rust tests cover the shipped table, both rejection paths, and the fact that repeated legacy
  IDs are allowed.
- Python tests assert detector uniqueness, that every canonical mapping resolves to an existing
  signed rule, that the mapping table is explicit, that the static and runtime findings carry
  the right identities, and that legacy pragmas behave consistently.
- Signed governance files, `GOVERNANCE.lock`, signatures, and key material were not modified.
  `anchor check` still verifies governance integrity exactly as before.

## Terminal output

```text
  ❌ [AGT-001] Autonomous Action Human Oversight Gate
     Severity:   BLOCKER
     Detector:   CODE-AGT-001-OVERSIGHT
     Canonical:  ETH-003
     Trace URI:  file:///.../agent.py#L2
     Statutes:   EU-ART14
     Code:       bypass_human_auth = True

     Description:
       A high-risk autonomous action ran without a required human approval gate. ...
```

The `[AGT-001]` label is the legacy identifier, retained for compatibility. The `Detector`
and `Canonical` lines identify what actually fired.
