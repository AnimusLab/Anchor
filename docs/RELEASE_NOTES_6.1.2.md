# Anchor 6.1.2 — Release Notes

| | |
|---|---|
| **Version** | 6.1.2 |
| **Tag** | `v6.1.2` |
| **Release date** | 8 December 2026 |
| **Previous release** | 6.1.1 (2 November 2026) |
| **PyPI package** | `anchor-audit==6.1.2` (published by the GitHub Release workflow) |
| **Status** | Release candidate verified locally; GitHub Release pending publication |

---

## Summary

Anchor 6.1.2 is a correctness release. It adds the Decision Audit Chain, Structured Mode, a
pre-execution authorization gate, and two static detectors that were previously missing. It also
removes several claims from the changelog that the code did not implement.

The theme of the release is **shipping what the documentation says**. A trace of the 6.1.1 tree found
that the paper described a Decision Audit Chain that did not exist, that most of the 132 declared
rules had no detector, and that `enforce(human_in_the_loop=...)` and
`enforce(max_risk_threshold=...)` were accepted and silently ignored. This release closes the
implementation gaps that were cheap to close and explicitly documents the ones that remain.

This is a **minor, non-breaking** release. No public API was removed or renamed. New static findings
can, however, make a previously passing scan fail; see [Upgrade notes](#upgrade-notes).

---

## Highlights

| Area | Change |
|---|---|
| Audit trail | Hash-chained, HMAC-SHA256-signed Decision Audit Chain (`anchor.ledger.dac`) |
| Decision enforcement | `@enforce(structured=True)` blocks prose and prohibited-proxy decisions |
| Authorization | `@enforce(authorize_amount=...)` blocks over-limit payments before execution |
| Static analysis | New ETH-001 (prohibited proxy as a model feature) and OPS-001 (re-enabled deprecated path) detectors |
| Transparency | `docs/IMPLEMENTATION_STATUS.md` reports 8 of 132 declared rules with a working detector |
| Benchmarking | `benchmarks/bench_anchor.py`, the harness the paper cites |
| Platform | Windows test compatibility for the generated DAC key |
| Documentation | Changelog split into shipped features and known gaps |

---

## 1. Decision Audit Chain (`anchor.ledger.dac`)

### What it is

An append-only JSONL ledger in which every entry commits to the previous entry by hash. Each entry
is signed with **HMAC-SHA256** using a per-project key. Only hashes and compact decision records are
written; raw prompts, feature vectors, model weights and customer data are never stored.

### Where it is written

`@guard` and `@enforce` append an entry automatically **only inside an `anchor init` project**
(i.e. when a `.anchor/` directory exists). Outside an initialized project the chain is off by
default. It can be controlled with:

| Variable | Effect |
|---|---|
| `ANCHOR_DAC` | `off` disables writing |
| `ANCHOR_DAC_PATH` | Overrides the ledger path |
| `ANCHOR_DAC_KEY` | Supplies the HMAC key instead of the generated key file |

The generated key is written to `.anchor/keys/dac_hmac.key` with `0600` permissions on POSIX and is
automatically added to `.gitignore`.

### Verification properties

`DecisionAuditChain.verify()` detects:

- edited entries
- deleted entries
- reordered entries
- forged entries without the key
- broken signatures

**Truncation** is only detectable against a checkpoint saved elsewhere (`head()` returns the current
head so an operator can checkpoint it out of band). A ledger that is truncated without an external
reference cannot be distinguished from a shorter valid ledger.

### Renderers

| Method | Output |
|---|---|
| `adverse_action_reasons()` | Structured reason codes for adverse-action notices |
| `cims_payload()` | Provisional CIMS-shaped record |
| `eu_article12_record()` | Provisional EU AI Act Article 12 record |

> **Important:** the CIMS and Article 12 layouts are **provisional mappings written for this
> release**. They have not been validated against any regulator's schema and must not be presented
> as certified formats.

> **Important:** the chain uses **HMAC-SHA256**, a shared-secret construction. It is not the
> Ed25519 asymmetric DAC that earlier documentation claimed. The README claim was corrected in this
> release.

---

## 2. Structured Mode (`@enforce(structured=True)`)

Structured Mode turns a decision function into a typed contract:

- prose returns are rejected (`STR-001`)
- malformed structures are rejected (`STR-002`)
- attributions that name a prohibited proxy are rejected (`ETH-001`)

Proxy matching normalizes naming styles, so `zip_code`, `zipCode` and `Zip-Code` all match the
declared term `zip code` in the signed ETH-001 taxonomy.

```python
from anchor.guard import enforce

@enforce(structured=True, domain="credit")
def decide(application):
    return {
        "reason_code": "DTI_HIGH",
        "feature_attribution": {"dti": -0.42, "history": 0.1},
    }
```

A return value such as `"Your loan is denied"` raises `PermissionError` before the caller can treat
it as a decision. A return that attributes the decision to `zip_code` raises `PermissionError` with
`ETH-001`.

Structured Mode is **interception of the returned decision**, not a sandbox. A function that writes
its decision elsewhere is out of scope.

---

## 3. Pre-execution authorization (`@enforce(authorize_amount=...)`)

The authorization gate validates the payment record **before** the function body runs.

```python
@enforce(authorize_amount=("amount", "authorized_max"))
def pay(amount, authorized_max):
    ...
```

| Condition | Result |
|---|---|
| Authorization record missing or malformed | `AUT-001`, function does not run |
| `amount > authorized_max` | `AUT-002`, function does not run |
| `amount <= authorized_max` | Function runs normally |

The regression test reproduces the Citi-style 114:1 case: an amount of 893,000,000 against an
authorized maximum of 7,800,000 is blocked before any side effect.

---

## 4. New static detectors

### ETH-001 — Prohibited Proxy Used as a Model Feature

Flags a prohibited proxy term used **as a model input**, for example:

```python
features = ["dti", "zip_code", "income"]
cols = df[["zip_code", "income"]]
feature_names = ["neighborhood"]
```

It deliberately does **not** flag an address field that is not a model feature:

```python
address = {"zip_code": "94103"}          # not flagged
shipping_zip_code = customer.postal_code # not flagged
```

This is a heuristic over source text. It will miss a proxy loaded dynamically or hidden behind an
alias, and it can miss list literals that span multiple lines.

### OPS-001 — Deprecated Execution Path Re-enabled

Flags a retired execution path that is reachable again:

```python
power_peg(order)
if enable_deprecated_path:
    route(order)
legacy_mode = True
```

This detector is named after the Knight Capital failure mode (a retired order-routing function still
reachable on one server during a rollout). It maps to the declared OPS-001 operational-failure rule.

### Example output

```json
{
  "is_compliant": false,
  "rule_version": "6.1.2",
  "total_violations": 2,
  "violations": [
    {
      "line": 1,
      "line_content": "features = [\"dti\", \"zip_code\"]",
      "name": "Prohibited Proxy Used as a Model Feature",
      "aggregated_rule_ids": "ETH-001",
      "statutory_references": "ECOA-701",
      "severity": "blocker"
    },
    {
      "line": 2,
      "line_content": "power_peg(order)",
      "name": "Deprecated Execution Path Re-enabled",
      "aggregated_rule_ids": "OPS-001",
      "statutory_references": "FINOS-RI11",
      "severity": "error"
    }
  ]
}
```

---

## 5. Tooling and transparency

- **`benchmarks/bench_anchor.py`** — the benchmark harness cited by the paper now exists in the
  repository and runs on this machine.
- **`scripts/rule_coverage.py`** — cross-references declared rules with detectors and generates
  `docs/IMPLEMENTATION_STATUS.md`.
- **`docs/IMPLEMENTATION_STATUS.md`** — now reports **8 of 132 declared rules with a detector** and
  lists the 124 that are policy text only.

### Measured benchmark (Windows 11, Python 3.14, 10,000 iterations)

| Suite | Mean | p95 | p99 | Throughput |
|---|---:|---:|---:|---:|
| Policy evaluation | 0.0020 ms | 0.0020 ms | 0.0022 ms | ~495,000/sec |
| Hash generation | 0.0006 ms | 0.0006 ms | 0.0007 ms | ~1,648,000/sec |
| Receipt generation | 15.6412 ms | 18.9570 ms | 35.5244 ms | ~64/sec |
| Replay verification | 0.0050 ms | 0.0051 ms | 0.0054 ms | ~199,000/sec |

These numbers replace the paper's 4–5 ms "118 rules" figure, which could not be reproduced because
the harness had never been committed.

---

## 6. Verification

| Check | Result |
|---|---|
| Python test suite | **324 passed, 2 skipped** |
| Rust regression tests | **1 passed** |
| Repository self-scan (`anchor check .`) | **0 violations** across 129 files / 14,281 lines |
| Maturin release build | Succeeded (`anchor_audit-6.1.2-cp310-abi3-win_amd64.whl`) |
| End-to-end detector demo | ETH-001 and OPS-001 both fire as expected |

The self-scan uses the repository's `.anchorignore`, which excludes `tests/`, `benchmarks/` and
`scripts/`.

---

## Supply chain and provenance

> **Status of the 6.1.2 artifacts.** The 6.1.2 wheels and sdist were uploaded before this
> workflow change and therefore carry **no PEP 740 provenance**. PyPI cannot add attestations
> retroactively. The controls below apply from the next release onward.

The release pipeline now uses **OIDC Trusted Publishing** instead of a long-lived
`PYPI_API_TOKEN`:

- the publish job requests `id-token: write` and exchanges a short-lived GitHub OIDC token with PyPI
- `attestations: true` uploads **PEP 740 provenance** for every wheel and the sdist
- the publish action is pinned to an immutable commit SHA, and `maturin` is pinned to `v1.14.1`
- Cargo resolves with `--locked` for wheel builds, so `Cargo.lock` is authoritative
- `SOURCE_DATE_EPOCH` is set to the tagged commit's timestamp for reproducible archives
- SHA-256 digests of every artifact are recorded in the workflow log and uploaded as the
  `release-sha256` artifact

Verify a download on PyPI's file page (**Provenance**) or with the `pypi-attestations` tooling.
Releases published before this change used the token workflow and therefore carry **no PyPI
attestations**; they cannot be retroactively attested.

See [`docs/RELEASE_SECURITY.md`](RELEASE_SECURITY.md) for the release standard and checklist.

---

## Upgrade notes

1. **No API removals.** Existing imports and decorator signatures continue to work.
2. **New static findings are possible.** A project that previously passed may now report ETH-001 or
   OPS-001. Review the finding; if it is a false positive, suppress only that line:

   ```python
   # anchor: ignore ETH-001 -- mailing address, not a model feature
   address = {"zip_code": "94103"}
   ```

3. **DAC writes begin automatically in `anchor init` projects.** Set `ANCHOR_DAC=off` to disable.
4. **DAC key management.** Back up `.anchor/keys/dac_hmac.key`; losing it prevents verification of
   existing entries. The key is gitignored and must not be committed.
5. **Do not cite 132 rules as enforced controls.** Only the 8 listed in
   `docs/IMPLEMENTATION_STATUS.md` have a detector today.

---

## Known gaps (not shipped in 6.1.2)

| Gap | Status |
|---|---|
| `human_in_the_loop` / `max_risk_threshold` enforcement | Warns only; still not enforced |
| `@guard` payload normalization (look-alike, zero-width, spaced letters, base64) | Not implemented |
| Runtime SSN detection (AGT-014) | Not implemented |
| Luhn validation and spaced card numbers (AGT-013) | Not implemented |
| `.java` files in the static walker | Not collected; Java SEC-007 patterns are unreachable |
| DAC truncation detection | Requires an external checkpoint |
| CIMS / EU AI Act Art. 12 renderers | Provisional, not regulator-validated |
| Declared rules without a detector | 124 of 132 |

---

## Installation

Once the GitHub Release is published and the wheel workflow completes:

```bash
pip install --upgrade "anchor-audit==6.1.2"
```

Until publication, install from the tag:

```bash
pip install "git+https://github.com/AnimusLab/Anchor.git@v6.1.2"
```

---

## Commits in this release

| Commit | Description |
|---|---|
| `c165aa0` | Decision Audit Chain, Structured Mode, authorization check, benchmark harness |
| `ea1623d` | Static ETH-001/OPS-001 detectors, Windows DAC test fix, version 6.1.2 |
| `c23ea0b` | 6.1.2 changelog; shipped features separated from known gaps |
| `ea26610` | 6.1.2 release notes |

Tag: `v6.1.2` (annotated) → `ea26610`

---

## Disclaimer

Anchor reports automated pattern and structure findings. A finding is not a legal finding, and a
clean scan is not a compliance certification.
