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

The static scanner has a small set of real detectors (see `docs/IMPLEMENTATION_STATUS.md`). Most rules in
`.anchor/` are policy text and do not fire yet.

## 2. Runtime layer

```python
from anchor.guard import guard, enforce

@guard(domain="agentic", raise_on_violation=True)   # domain labels events; it does not select rules
def run_tool(prompt: str): ...

# Structured Mode: the return value must carry a reason code and numeric attribution.
@enforce(structured=True, domain="credit")
def decide(applicant: dict) -> dict:
    return {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42}}

# Authorization record: amount and its authorized limit must be in the call, and amount <= limit.
@enforce(authorize_amount=("amount", "authorized_max"))
def pay(amount: float, authorized_max: float): ...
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
