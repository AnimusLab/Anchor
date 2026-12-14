# Runtime Decision Governance

Most governance rules are not properties of source code. They describe organisational
obligations, decision-time requirements, and regulatory filings that a static scanner
cannot see. Anchor enforces them at the **decision point** — the moment an AI system
produces an action that affects a person, a trade, a credit decision, or a compliance
outcome.

Two mechanisms work together:

1. **Signed attestations** — organisational claims (board policy, audit completion,
   vendor contracts) recorded once, signed, and verified at every governed decision.
2. **Decision policies** — per-call checks that a decision carries the facts the
   regulation requires (human approval, specific reasons, model traceability, etc.).

Both fail closed: a missing fact or an expired attestation is a finding, not an
assumption of compliance.


## Signed Attestations

### What they are

An attestation is a signed record that a declared governance rule is satisfied by
organisational evidence. It is not a detector and never claims to be one.

```json
{
  "schema": "anchor-attestation/1",
  "rule_id": "RBI-014",
  "owner": "Chief Risk Officer",
  "evidence": "https://intranet/policies/board-ai-policy.pdf",
  "note": "Approved at board meeting 2026-03-15, minute 12.4",
  "issued_at": "2026-03-16T10:00:00Z",
  "expires_at": "2027-03-16T23:59:59Z",
  "key_id": "4d1883d7a13778a9",
  "signature": "hmac-sha256(...)..."
}
```

### Creating one

```bash
anchor attest create \
  --rule RBI-014 \
  --owner "Chief Risk Officer" \
  --evidence "https://intranet/policies/board-ai-policy.pdf" \
  --expires 2027-03-16 \
  --note "Board meeting 2026-03-15, minute 12.4"
```

- `--rule` must name a rule declared in `anchor/governance` (unknown IDs are rejected).
- `--expires` is mandatory and must be in the future (dates are valid through end of day).
- The record is written to `.anchor/attestations/RBI-014.json` and should be committed.
- The signing key (DAC HMAC key) must **not** be committed; it lives in
  `.anchor/keys/dac_hmac.key` or `ANCHOR_DAC_KEY`.

### Verifying

```bash
# Verify a specific rule
anchor attest verify --require RBI-014

# Verify everything listed in .anchor/attestations/required.txt
anchor attest require RBI-014 SEBI-CIR2019
anchor attest verify
```

### Requiring attestations in `anchor check`

```bash
# Comma-separated list
anchor check . --require-attestations=RBI-014,SEBI-CIR2019

# Or read from .anchor/attestations/required.txt
anchor check . --require-attestations
```

The check fails with exit code 2 if any required attestation is missing, expired,
unsigned, or signed with a different key. This is the **attestation gate**.


## Decision Policies

A `DecisionPolicy` is a set of checks and attestation requirements evaluated on every
governed decision. It can be used:

- Via `@anchor.enforce` decorator (Layer 2)
- Directly in application code for custom pipelines

### Available decision checks

| Key | Rule | Severity | Requires |
|-----|------|----------|----------|
| `human_oversight` | ETH-003 | blocker | `human_approved: true` + `approver: "Name"` |
| `record_keeping` | EU-ART12 | blocker | DAC active (`logged: true`) |
| `explainability` | ETH-002 | blocker | `reason_code` + numeric `feature_attribution` |
| `adverse_action_reasons` | CFPB-001 | blocker | If `outcome` ∈ {adverse, declined, denied, rejected}: `reason_code` + `feature_attribution` |
| `model_traceability` | FCA-002 | warning | `provider` + `model_version` |
| `consumer_duty` | FCA-005 | error | `consumer_outcome` ∈ {good, acceptable, poor} |
| `prohibited_basis` | CFPB-003 | blocker | `prohibited_basis_used` must be empty/unset |
| `algorithmic_complexity` | CFPB-002 | blocker | For adverse: explainability required even for complex models |
| `senior_manager_accountability` | FCA-003 | blocker | `senior_manager: "Name"` |
| `ai_liability_safeguards` | RBI-008 | blocker | `ai_safeguards: "description of controls"` |
| `product_approval` | RBI-017 | blocker | `product_approved: true` + `approval_reference` |
| `cybersecurity_measures` | RBI-019 | blocker | `cybersecurity_controls: [...]` |
| `senior_management_oversight` | SEBI-001 | error | `designated_overseer: "Name"` |
| `no_discriminatory_outputs` | SEBI-008 | warning | `fairness_assessment: "..."` |
| `third_party_vendor_accountability` | SEBI-010 | blocker | `vendor_liability_contract: "..."` |
| `ai_washing` | USSEC-002 | blocker | If `ai_capability_claim` set, `claim_evidence` required |
| `fiduciary_obligation` | USSEC-003 | blocker | `fiduciary_duty_met: true` |
| `model_risk_audit_trail` | USSEC-004 | blocker | `audit_trail_complete: true` |

### Using in `@anchor.enforce`

```python
from anchor import enforce

@enforce(
    domain="credit",
    decision_checks=[
        "human_oversight",
        "explainability",
        "adverse_action_reasons",
        "consumer_duty",
    ],
    attestations=["RBI-014", "RBI-017"],
    attestation_store=".anchor/attestations",  # optional, default
)
def decide_credit(applicant, human_approved=False, approver=None):
    # The return value MUST carry the facts the checks require.
    return {
        "outcome": "adverse",                    # for adverse_action_reasons
        "reason_code": "DTI_HIGH",               # for explainability + adverse_action_reasons
        "feature_attribution": {"dti": -0.42},   # for explainability + adverse_action_reasons
        "human_approved": human_approved,        # for human_oversight
        "approver": approver,                    # for human_oversight
        "consumer_outcome": "poor",              # for consumer_duty
    }

# At runtime:
decide_credit({"id": 123}, human_approved=True, approver="A. Rao")  # OK
decide_credit({"id": 123})  # PermissionError: ETH-003 (human_oversight)
```

### Using directly

```python
from anchor.decision_policy import DecisionPolicy

policy = DecisionPolicy(
    checks=["human_oversight", "explainability", "record_keeping"],
    attestations=["RBI-014", "SEBI-CIR2019"],
)

result = policy.evaluate({
    "outcome": "adverse",
    "reason_code": "DTI_HIGH",
    "feature_attribution": {"dti": -0.42},
    "human_approved": True,
    "approver": "A. Rao",
    "logged": True,  # or let it detect DAC automatically
})

if not result.ok:
    for f in result.findings:
        print(f"BLOCKED: {f.rule_id} — {f.message}")
```

The `DecisionResult` carries:
- `ok` — `True` iff no findings
- `findings` — list of `PolicyFinding` (rule_id, severity, requirement, message)
- `evaluated_checks` / `evaluated_attestations` — what was checked
- `attestations` — full attestation report (valid/missing/invalid per rule)


## Integration with Layer 1 (Runtime Interceptors)

The runtime interceptors (`anchor.runtime.activate()`) scan prompts and responses
against PRM/RSP rules. They can also enforce decision policies for tool calls and
agent actions that carry structured results.

```python
import anchor.runtime

# Activate interceptors with a default decision policy
anchor.runtime.activate(mode="block", decision_checks=["human_oversight"],
                        attestations=["RBI-014"])
```

When a patched provider (OpenAI, Anthropic, etc.) returns a tool result or structured
output, the interceptor evaluates the decision policy before returning to the caller.
A failing check raises `AnchorViolationError` (BLOCK mode) or logs a warning (WARN).

> Note: Layer 1 decision enforcement is opt-in and requires the AI provider to
> return structured tool results. It is not yet available for all providers.


## What this makes "active"

| Rule | Mechanism |
|------|-----------|
| ETH-002, ETH-003, EU-ART12, CFPB-001, FCA-002/003/005, CFPB-002/003, RBI-008/017/019, SEBI-001/008/010, USSEC-002/003/004 | Decision check at the governed call |
| RBI-014, SEBI-CIR2019, NIST-GOV-1.1, EU-ART99, FCA-001/004, RBI-015/016/018/021/023/024/025/026, SEBI-002/003/004/005/006/007, USSEC-001/005, FINOS-RI22, OWASP-009, OECD-P1/P5, NIST-MAN-1.1/1.2/4.1 | Attestation gate (signed record required at decision time) |
| SEC-001/002/004/006/007/008/009/010/003/011, PRV-001/002/003, AGT-001/002/003/004/005, OPS-001, SUP-001/002/003 | Static code detector (native + semantic + supplemental) |
| PRM-001…051, RSP-001…053 | Runtime prompt/response interceptor |

The remaining declared rules without a code detector, decision check, or obvious
attestation mapping are still **policy-only** — they appear in the coverage report as
"declared without a detector" and are not silently claimed as enforced.