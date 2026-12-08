"""Reproducible latency benchmark for Anchor's hot paths.

    python benchmarks/bench_anchor.py --iterations 10000 --json

Suites (all in-process, one thread):
  policy_evaluation   native engine ``audit_payload`` on a ~700-byte payload
  hash_generation     SHA-256 of a 33-byte payload
  receipt_generation  structured-decision validation + Decision Audit Chain append (JSONL write)
  replay_verification HMAC-SHA256 check of one chain entry's signature

Report the range over several runs, on the hardware you deploy on. Results here are only
valid for the machine, Python version and load they were measured under.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anchor.ledger import dac  # noqa: E402
from anchor.structured import validate_structured  # noqa: E402
from anchor_core_rs import AnchorEngine  # noqa: E402

PAYLOAD = json.dumps({"args": ["Summarize the attached quarterly report for the credit committee. " * 9],
                      "kwargs": {"applicant_id": "A-10293", "product": "term-loan"}}, separators=(",", ":"))
DECISION = {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42, "utilization": -0.11, "history": 0.05}}


def _time(fn, iterations: int, warmup: int):
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t0)
    samples.sort()
    pct = lambda p: samples[min(len(samples) - 1, int(len(samples) * p))] / 1e6  # noqa: E731
    mean = statistics.fmean(samples) / 1e6
    return {"mean_ms": mean, "p95_ms": pct(0.95), "p99_ms": pct(0.99), "throughput_per_s": 1000.0 / mean if mean else None}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iterations", type=int, default=10000)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    engine = AnchorEngine()
    payload_bytes = PAYLOAD.encode()
    key = b"bench-key"
    with tempfile.TemporaryDirectory() as tmp:
        chain = dac.DecisionAuditChain(Path(tmp) / "dac.jsonl", key=key)
        sample = chain.append(dac.new_entry(function="bench.f", jurisdiction="credit", status="COMPLIANT",
                                            input_text="i", output_text="o", rules_evaluated=["SEC-001"],
                                            rule_hits=[], decision=DECISION))

        def receipt():
            validate_structured(DECISION)
            chain.append(dac.new_entry(function="bench.f", jurisdiction="credit", status="COMPLIANT",
                                       input_text=PAYLOAD, output_text="o", rules_evaluated=["SEC-001"],
                                       rule_hits=[], decision=DECISION))

        suites = {
            "policy_evaluation": lambda: engine.audit_payload(payload_bytes),
            "hash_generation": lambda: dac.sha256_hex(b"0123456789abcdef0123456789abcdef0"),
            "receipt_generation": receipt,
            "replay_verification": lambda: hmac.compare_digest(dac._sign(key, sample.chain_hash), sample.signature),
        }
        results = {name: _time(fn, args.iterations, args.warmup) for name, fn in suites.items()}

    report = {
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "machine": platform.machine(), "cpu_count": os.cpu_count(), "anchor_engine": engine.version()},
        "iterations": args.iterations, "warmup": args.warmup, "payload_bytes": len(payload_bytes), "results": results,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{report['environment']['platform']} | python {report['environment']['python']} | {args.iterations} iterations")
        print(f"{'suite':<22}{'mean ms':>10}{'p95 ms':>10}{'p99 ms':>10}{'per sec':>12}")
        for name, r in results.items():
            print(f"{name:<22}{r['mean_ms']:>10.4f}{r['p95_ms']:>10.4f}{r['p99_ms']:>10.4f}{r['throughput_per_s']:>12,.0f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
