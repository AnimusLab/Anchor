import json
import os
import threading

import pytest

from anchor.guard import enforce, guard
from anchor.ledger import dac
from anchor.ledger.dac import AuditEntry, DecisionAuditChain

KEY = b"unit-test-key"


def _entry(i=0, status="COMPLIANT", decision=None):
    return dac.new_entry(function=f"m.f{i}", jurisdiction="credit", status=status, input_text=f"in{i}",
                         output_text=f"out{i}", rules_evaluated=["SEC-001"], rule_hits=[], decision=decision)


@pytest.fixture
def chain(tmp_path):
    return DecisionAuditChain(tmp_path / "ledger" / "dac.jsonl", key=KEY)


def test_chain_links_and_verifies(chain):
    for i in range(5):
        chain.append(_entry(i))
    result = chain.verify()
    assert result.ok and result.entries == 5 and result.head == chain.head()
    entries = chain.entries()
    assert entries[0].prev_hash == dac.GENESIS_HASH
    assert all(entries[i].prev_hash == entries[i - 1].chain_hash for i in range(1, 5))


def test_editing_an_entry_is_detected(chain):
    for i in range(4):
        chain.append(_entry(i))
    lines = chain.path.read_text().splitlines()
    doc = json.loads(lines[1])
    doc["status"] = "NON_COMPLIANT"
    lines[1] = json.dumps(doc)
    chain.path.write_text("\n".join(lines) + "\n")
    result = chain.verify()
    assert not result.ok and result.index == 1 and "chain_hash" in result.error


def test_deleting_a_middle_entry_is_detected(chain):
    for i in range(4):
        chain.append(_entry(i))
    lines = chain.path.read_text().splitlines()
    del lines[1]
    chain.path.write_text("\n".join(lines) + "\n")
    result = chain.verify()
    assert not result.ok and result.index == 1 and "broken link" in result.error


def test_rehashed_forgery_without_key_fails_signature(chain):
    chain.append(_entry(0))
    doc = json.loads(chain.path.read_text())
    doc["status"] = "NON_COMPLIANT"
    forged = AuditEntry.from_dict(doc)
    doc["chain_hash"] = forged.compute_hash()  # attacker fixes the hash but cannot sign
    chain.path.write_text(json.dumps(doc) + "\n")
    result = chain.verify()
    assert not result.ok and result.error == "invalid signature"


def test_wrong_key_fails(chain):
    chain.append(_entry(0))
    assert not DecisionAuditChain(chain.path, key=b"other").verify().ok


def test_truncation_needs_an_external_checkpoint(chain):
    for i in range(3):
        chain.append(_entry(i))
    checkpoint = chain.head()
    lines = chain.path.read_text().splitlines()
    chain.path.write_text("\n".join(lines[:-1]) + "\n")
    assert chain.verify().ok  # the file alone cannot show the tail was cut
    assert not chain.verify(expected_head=checkpoint).ok


def test_concurrent_appends_stay_consistent(chain):
    def worker():
        for i in range(25):
            chain.append(_entry(i))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert chain.verify().ok and chain.verify().entries == 200


def test_renderers(chain):
    decision = {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42, "utilization": -0.1, "history": 0.05}}
    entry = chain.append(_entry(0, decision=decision))
    reasons = entry.adverse_action_reasons()
    assert [r["factor"] for r in reasons] == ["dti", "utilization", "history"]
    assert reasons[0]["reason_code"] == "DTI_HIGH"
    assert entry.cims_payload()["integrity"]["chain_hash"] == entry.chain_hash
    art12 = entry.eu_article12_record()
    assert art12["article"] == 12 and art12["integrity"]["algorithm"] == "HMAC-SHA256"
    assert "provisional" in art12["schema"] and "provisional" in entry.cims_payload()["schema"]


def test_prose_decision_cannot_render_adverse_action(chain):
    entry = chain.append(_entry(0))
    with pytest.raises(ValueError):
        entry.adverse_action_reasons()


def test_default_chain_is_off_without_initialised_project(tmp_path, monkeypatch):
    monkeypatch.delenv("ANCHOR_DAC", raising=False)
    monkeypatch.chdir(tmp_path)
    assert dac.default_chain() is None
    (tmp_path / ".anchor").mkdir()
    assert dac.default_chain() is not None
    monkeypatch.setenv("ANCHOR_DAC", "off")
    assert dac.default_chain() is None


def test_generated_key_is_private_and_gitignored(tmp_path, monkeypatch):
    monkeypatch.delenv("ANCHOR_DAC_KEY", raising=False)
    path = tmp_path / ".anchor" / "ledger" / "dac.jsonl"
    c = DecisionAuditChain(path)
    c.append(_entry(0))
    key_file = tmp_path / ".anchor" / "keys" / "dac_hmac.key"
    assert key_file.exists()
    if os.name != "nt":
        # Windows does not expose POSIX group/other bits; security there comes
        # from the parent directory ACL, so the mode check only applies on POSIX.
        assert (key_file.stat().st_mode & 0o077) == 0
    assert ".anchor/keys/dac_hmac.key" in (tmp_path / ".gitignore").read_text().splitlines()
    assert DecisionAuditChain(path).verify().ok  # key reloaded from disk


@pytest.fixture
def dac_env(tmp_path, monkeypatch):
    monkeypatch.delenv("ANCHOR_DAC", raising=False)
    monkeypatch.setenv("ANCHOR_DAC_PATH", str(tmp_path / "dac.jsonl"))
    monkeypatch.setenv("ANCHOR_DAC_KEY", "env-key")
    monkeypatch.delenv("ANCHOR_TELEMETRY", raising=False)
    return DecisionAuditChain(tmp_path / "dac.jsonl", key=b"env-key")


def test_guard_records_allowed_and_blocked_calls_without_raw_data(dac_env):
    secret = "AKIAJ4Q7ZXKM2PLRW5TN"

    @guard(domain="finance")
    def tool(x):
        return "ran"

    assert tool("hello") == "ran"
    assert tool(secret)["status"] == "BLOCKED_BY_ANCHOR"
    entries = dac_env.entries()
    assert [e.status for e in entries] == ["COMPLIANT", "NON_COMPLIANT"]
    assert entries[1].rule_hits == ["AGT-012"] and "AGT-012" in entries[0].rules_evaluated
    assert entries[0].jurisdiction == "finance"
    assert secret not in dac_env.path.read_text()
    assert dac_env.verify().ok


def test_enforce_structured_records_the_decision(dac_env):
    @enforce(structured=True, domain="credit")
    def decide(applicant):
        return {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.4}}

    decide({"id": 1})
    (entry,) = dac_env.entries()
    assert entry.decision == {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.4}}
    assert entry.adverse_action_reasons()[0]["factor"] == "dti"


def test_ingest_payload_lets_a_hub_verify_the_hash_without_reserializing(chain):
    entry = chain.append(_entry(0, decision={"reason_code": "X", "feature_attribution": {"dti": 1.0, "u": -0.5}}))
    payload = entry.ingest_payload("proj")
    assert dac.sha256_hex(payload["canonical_body"]) == payload["chain_hash"] == entry.chain_hash
    assert json.loads(payload["canonical_body"])["prev_hash"] == dac.GENESIS_HASH
    assert '"dti":1.0' in payload["canonical_body"]
    with pytest.raises(ValueError):
        _entry(1).ingest_payload("proj")


# --- audit modes -----------------------------------------------------------------

def test_audit_mode_precedence(monkeypatch):
    for name in (
        "ANCHOR_DAC_MODE",
        "ANCHOR_DAC_REQUIRED",
        "ANCHOR_DAC_STRICT",
        "ANCHOR_DAC_DURABLE",
    ):
        monkeypatch.delenv(name, raising=False)

    assert dac.audit_mode() == "optional"
    monkeypatch.setenv("ANCHOR_DAC_DURABLE", "1")
    assert dac.audit_mode() == "durable"
    monkeypatch.setenv("ANCHOR_DAC_REQUIRED", "true")
    assert dac.audit_mode() == "required"
    monkeypatch.setenv("ANCHOR_DAC_MODE", "optional")
    assert dac.audit_mode() == "optional"


def test_durable_append_calls_fsync(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(os, "fsync", lambda fd: calls.append(fd))

    chain = DecisionAuditChain(tmp_path / "dac.jsonl", key=KEY, durable=True)
    chain.append(_entry(0))

    assert len(calls) == 1
    assert chain.verify().ok


def test_non_durable_append_does_not_fsync(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(os, "fsync", lambda fd: calls.append(fd))

    chain = DecisionAuditChain(tmp_path / "dac.jsonl", key=KEY, durable=False)
    chain.append(_entry(0))

    assert calls == []
    assert chain.verify().ok


def test_required_mode_refuses_to_continue_unaudited(monkeypatch):
    import importlib

    guard_module = importlib.import_module("anchor.guard")

    class BrokenChain:
        def append(self, entry):
            raise OSError("disk full")

    monkeypatch.setattr(dac, "default_chain", lambda: BrokenChain())
    monkeypatch.setenv("ANCHOR_DAC_MODE", "required")

    with pytest.raises(RuntimeError, match="refusing to continue unaudited"):
        guard_module._record(lambda: None, "credit", "{}", "ok", "COMPLIANT", [])


def test_optional_mode_logs_and_continues_when_append_fails(monkeypatch, caplog):
    import importlib

    guard_module = importlib.import_module("anchor.guard")

    class BrokenChain:
        def append(self, entry):
            raise OSError("disk full")

    monkeypatch.delenv("ANCHOR_DAC_MODE", raising=False)
    monkeypatch.delenv("ANCHOR_DAC_STRICT", raising=False)
    monkeypatch.delenv("ANCHOR_DAC_REQUIRED", raising=False)
    monkeypatch.setattr(dac, "default_chain", lambda: BrokenChain())

    with caplog.at_level("WARNING"):
        guard_module._record(lambda: None, "credit", "{}", "ok", "COMPLIANT", [])

    assert "Decision Audit Chain write failed" in caplog.text


def test_concurrent_process_appends_stay_consistent(tmp_path):
    import subprocess
    import sys
    import textwrap

    path = tmp_path / "dac.jsonl"
    script = textwrap.dedent(
        """
        import sys
        from anchor.ledger.dac import DecisionAuditChain, new_entry

        chain = DecisionAuditChain(sys.argv[1], key=b"unit-test-key")
        for i in range(10):
            chain.append(new_entry(
                function=f"p{sys.argv[2]}.f{i}", jurisdiction="credit",
                status="COMPLIANT", input_text="in", output_text="out",
                rules_evaluated=["SEC-001"], rule_hits=[],
            ))
        """
    )
    repo_root = str(__import__("pathlib").Path(__file__).resolve().parents[2])
    env = dict(os.environ, PYTHONPATH=repo_root + os.pathsep + os.environ.get("PYTHONPATH", ""))

    procs = [
        subprocess.Popen([sys.executable, "-c", script, str(path), str(n)], env=env)
        for n in range(4)
    ]
    assert [proc.wait(timeout=120) for proc in procs] == [0, 0, 0, 0]

    chain = DecisionAuditChain(path, key=KEY)
    result = chain.verify()
    assert result.ok and result.entries == 40
