# Anchor Usage Guide (v6.1.1)

```bash
python -m pip install anchor-audit        # Python 3.10+
anchor --help
```

Commands: `init`, `check`, `heal`, `sync`, `verify-sync`. (`drift` exists but is not implemented in this release.)

## 1. Static layer

```bash
anchor init --all --no-prompt     # keys, signed GOVERNANCE.lock, constitution in ./.anchor
anchor check .                    # exit code 1 when a violation is found
anchor check . --format json --severity blocker
```

Initialization currently copies all bundled governance packs into `.anchor/`; `anchor init --all`
is an explicit request for that all-packs behavior, but it does not change the result from the
current default. The `--domains`, `--frameworks`, and `--regulators` selectors are not implemented
and produce a warning; they do not narrow the copied pack set.

`anchor init --hook` installs the optional Git pre-commit hook. Re-running it is safe; an existing
custom hook is saved once as `.git/hooks/pre-commit.bak`. If that backup already exists, Anchor
refuses to overwrite it. `anchor hook uninstall` removes Anchor's hook and restores the saved
custom hook, or removes the Anchor hook when there is no backup.

Audit reports separate native code scanning from supplemental text-pattern checks. The native
scanner currently accepts source/config extensions reported in `scan_coverage`; Markdown and
other text formats may receive only the listed supplemental regex checks. A no-findings result
means no executed detector matched at the selected severity, not that the repository is secure or
compliant.

The static scanner has a small set of real detectors (see `docs/IMPLEMENTATION_STATUS.md`). Most rules in
`.anchor/` are policy text and do not fire yet.

Each finding separates two identities: the implementation `detector_id` (what actually matched)
and the verified canonical `canonical_rule_ids` (the signed governance rule, when one has been
established). The legacy `aggregated_rule_ids` field is unchanged for existing scripts and
pragmas. `# anchor: ignore` may name a legacy ID, a detector ID, or a canonical rule. See
`docs/DETECTOR_IDENTITY.md` for the mappings, the deliberately unmapped detectors, and the
migration policy.

## 2. Runtime layer

```python
from anchor.guard import guard, enforce

@guard(domain="agentic", raise_on_violation=True)   # domain labels events; it does not select rules
def run_tool(prompt: str): ...

# Structured Mode: the return value must carry a reason code and numeric attribution.
@enforce(structured=True, domain="credit")
def decide(applicant: dict) -> dict:
    return {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42}}

# Authorization: the amount comes from the call, the limit is a trusted constant
# (or a name registered with anchor.structured.register_authorization_limit /
# ANCHOR_AUTHORIZATION_LIMITS). A caller cannot raise its own limit.
@enforce(authorize_amount=("amount", 7_800_000))
def pay(amount: float): ...
```

Blocked calls raise `PermissionError` (`enforce`) or return a `BLOCKED_BY_ANCHOR` payload (`guard` without
`raise_on_violation`). Prompt/response scanning without decorators: `anchor.runtime.AnchorGuard`.

## 3. Decision Audit Chain

In a project where `anchor init` was run, every guarded call is appended to `.anchor/ledger/dac.jsonl`.

```python
from anchor.ledger.dac import DecisionAuditChain
chain = DecisionAuditChain(".anchor/ledger/dac.jsonl")
print(chain.verify())               # VerifyResult(ok=..., entries=..., head=..., index=..., error=...)
entry = chain.entries()[-1]
entry.adverse_action_reasons()      # needs a structured decision
entry.cims_payload(); entry.eu_article12_record()   # provisional layouts, not validated by any regulator
```

Environment: `ANCHOR_DAC=off`, `ANCHOR_DAC_PATH`, `ANCHOR_DAC_KEY`, `ANCHOR_DAC_STRICT=1` (raise if a write fails).
Store only hashes; keep the key off the audited host; save `chain.head()` externally to detect truncation.

## 4. Benchmarks

```bash
python benchmarks/bench_anchor.py --iterations 10000 --json
```

Run it several times on the hardware you deploy on and report the range.
