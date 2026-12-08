import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_bench_harness_runs_and_reports_all_suites():
    out = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "bench_anchor.py"), "--iterations", "20", "--warmup", "2", "--json"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    results = json.loads(out.stdout)["results"]
    assert set(results) == {"policy_evaluation", "hash_generation", "receipt_generation", "replay_verification"}
    assert all(r["mean_ms"] > 0 for r in results.values())
