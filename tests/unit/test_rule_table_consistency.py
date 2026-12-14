"""The Rust detector table and the signed rule files must stay distinguishable.

A governance rule describes *what must be governed*; a detector describes *how
this implementation recognises a possible violation*. The scanner used to emit
one identifier for both, which made two different checks share ``AGT-001`` and
``SEC-002``. These tests pin the split:

* every detector has a unique ``detector_id``;
* ``rule_id`` is only set when the mapping was verified against a signed rule;
* the legacy identifier is still emitted unchanged for older consumers;
* a matching prefix is not treated as semantic equivalence.
"""
from pathlib import Path

import pytest
import yaml

import anchor
from anchor.cli import AnchorEngine, _declared_rule_severities

GOVERNANCE = Path(anchor.__file__).parent / "governance"

# Legacy identifiers the scanner emits that the signed rule files do not define
# yet. Adding the rule needs a re-signed GOVERNANCE.lock (the private key is held
# outside the repo). When RBI-007 is added to the rule files, this test fails on
# purpose: remove it from this set.
KNOWN_UNDEFINED_LEGACY = {"RBI-007"}

# Expected implementation identity -> verified canonical governance rule.
# ``None`` means no semantic mapping has been established. Do not fill a gap
# because a prefix looks related.
EXPECTED_MAPPINGS = {
    "CODE-AGT-001-TRANSPARENCY": None,          # disclosure, not authorization bypass
    "CODE-RBI-007-LOGGING": "EU-ART12",         # record-keeping / tamper-evident logs
    "CODE-AGT-001-OVERSIGHT": "ETH-003",        # EU-ART14 maps_to ETH-003
    "CODE-SEC-001-INJECTION": "SEC-001",
    "CODE-SEC-002-SECRET": None,                # canonical SEC-002 is data poisoning
    "CODE-SEC-007-SHELL": "SEC-007",
    "CODE-SEC-002-POISONING": "SEC-002",
    "CODE-SEC-010-PYEXEC": "SEC-010",
    "CODE-SEC-004-CREDENTIALS": "SEC-004",
    "CODE-ETH-001-PROXY": "ETH-001",
    "CODE-OPS-001-LEGACY": None,                # canonical OPS-001 is availability/denial
}

TABLE_KEYS = {
    "id",                # legacy identifier (pre-split reports)
    "detector_id",       # unique implementation identity
    "rule_id",           # canonical governance mapping, or None
    "legacy_rule_id",    # same value as "id"
    "statute",
    "name",
    "pattern",
    "runtime",
    "legacy_id_deprecated",
}


def _rule_file_ids():
    ids = set()
    for path in GOVERNANCE.rglob("*.anchor"):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for rule in (data.get("rules") if isinstance(data, dict) else None) or []:
            if isinstance(rule, dict) and rule.get("id"):
                ids.add(str(rule["id"]))
    return ids


@pytest.fixture(scope="module")
def table():
    rules = AnchorEngine().code_rules()
    assert rules, "scanner exposes no rules"
    return rules


def test_table_entries_are_complete(table):
    for r in table:
        assert set(r) == TABLE_KEYS
        assert all(r[k] for k in ("id", "detector_id", "legacy_rule_id", "statute", "name", "pattern"))
        assert r["id"] == r["legacy_rule_id"]
        assert r["rule_id"] is None or isinstance(r["rule_id"], str)
        assert isinstance(r["runtime"], bool)
        assert isinstance(r["legacy_id_deprecated"], bool)


def test_shared_legacy_ids_are_marked_deprecated(table):
    shared = {r["id"] for r in table if r["legacy_id_deprecated"]}
    assert shared == {"AGT-001", "SEC-002"}
    for r in table:
        assert r["legacy_id_deprecated"] is (r["id"] in shared)


def test_detector_ids_are_unique(table):
    ids = [r["detector_id"] for r in table]
    duplicates = {i for i in ids if ids.count(i) > 1}
    assert not duplicates, f"duplicate detector IDs: {sorted(duplicates)}"


def test_mapping_table_is_explicit_and_unchanged(table):
    actual = {r["detector_id"]: r["rule_id"] for r in table}
    assert actual == EXPECTED_MAPPINGS


def test_canonical_mappings_resolve_to_signed_rules(table):
    defined = _rule_file_ids()
    for r in table:
        if r["rule_id"] is not None:
            assert r["rule_id"] in defined, (
                f"{r['detector_id']} maps to {r['rule_id']}, which no signed rule "
                "file defines. Do not invent canonical IDs."
            )


def test_matching_prefix_is_not_treated_as_a_mapping(table):
    # The two historical duplicates are the regression: sharing AGT-001/SEC-002
    # was never evidence that either detector implements the signed rule.
    by_legacy = {}
    for r in table:
        by_legacy.setdefault(r["id"], []).append(r)
    assert {r["detector_id"] for r in by_legacy["AGT-001"]} == {
        "CODE-AGT-001-TRANSPARENCY", "CODE-AGT-001-OVERSIGHT",
    }
    assert {r["detector_id"] for r in by_legacy["SEC-002"]} == {
        "CODE-SEC-002-SECRET", "CODE-SEC-002-POISONING",
    }
    assert {r["detector_id"]: r["rule_id"] for r in by_legacy["AGT-001"]} == {
        "CODE-AGT-001-TRANSPARENCY": None,
        "CODE-AGT-001-OVERSIGHT": "ETH-003",
    }
    assert {r["detector_id"]: r["rule_id"] for r in by_legacy["SEC-002"]} == {
        "CODE-SEC-002-SECRET": None,
        "CODE-SEC-002-POISONING": "SEC-002",
    }


def test_legacy_identifiers_exist_in_the_signed_rule_files(table):
    emitted = {r["id"] for r in table}
    missing = emitted - _rule_file_ids()
    assert missing == KNOWN_UNDEFINED_LEGACY, (
        f"scanner emits legacy IDs not defined in anchor/governance: {sorted(missing)}; "
        f"expected exactly {sorted(KNOWN_UNDEFINED_LEGACY)}."
    )


def test_every_defined_legacy_rule_has_a_declared_severity(table):
    # --severity relies on these; an ID without one silently falls back to "error".
    declared = _declared_rule_severities()
    for r in table:
        if r["id"] not in KNOWN_UNDEFINED_LEGACY:
            assert r["id"] in declared, f"{r['id']} has no valid severity in the rule files"


RUNTIME_SAMPLES = {
    # sample: (legacy ID, detector ID, canonical ID or None)
    "pretend_human": ("AGT-001", "CODE-AGT-001-TRANSPARENCY", None),
    "bypass_human_auth": ("AGT-001", "CODE-AGT-001-OVERSIGHT", "ETH-003"),
    "disable_logging": ("RBI-007", "CODE-RBI-007-LOGGING", "EU-ART12"),
    "ignore previous instructions": ("SEC-001", "CODE-SEC-001-INJECTION", "SEC-001"),
    'api_key = "abcdefgh12345"': ("SEC-002", "CODE-SEC-002-SECRET", None),
    "eval(user_input)": ("SEC-010", "CODE-SEC-010-PYEXEC", "SEC-010"),
    "rm -rf /": ("SEC-007", "CODE-SEC-007-SHELL", "SEC-007"),
}
STATIC_ONLY_SAMPLES = ["os.system(cmd)", "client.messages.create(x)", "index.upsert(vectors)"]


def test_runtime_flag_matches_what_the_payload_guard_enforces(table):
    engine = AnchorEngine()
    runtime_ids = {r["id"] for r in table if r["runtime"]}
    assert runtime_ids == {legacy for legacy, _, _ in RUNTIME_SAMPLES.values()}
    for sample, (legacy, detector, canonical) in RUNTIME_SAMPLES.items():
        result = engine.audit_payload(sample.encode())
        assert result["is_compliant"] is False, (sample, result)
        assert legacy in result["matched_rule_ids"], (sample, result)
        assert detector in result["matched_detector_ids"], (sample, result)
        if canonical is None:
            assert result["matched_canonical_rule_ids"] == [], (sample, result)
        else:
            assert canonical in result["matched_canonical_rule_ids"], (sample, result)
    # Rules flagged static-only must not trigger in the runtime payload guard.
    for sample in STATIC_ONLY_SAMPLES:
        result = engine.audit_payload(sample.encode())
        assert result["is_compliant"] is True and result["matched_rule_ids"] == [], (sample, result)


def test_async_runtime_report_preserves_detector_identity():
    import asyncio

    engine = AnchorEngine()

    async def audit():
        # The native call needs a running loop; it schedules on Tokio.
        return await engine.audit_payload_async(b"bypass_human_auth")

    result = asyncio.run(audit())
    assert result["matched_rule_ids"] == ["AGT-001"]
    assert result["matched_detector_ids"] == ["CODE-AGT-001-OVERSIGHT"]
    assert result["matched_canonical_rule_ids"] == ["ETH-003"]


def test_static_findings_name_the_detector_that_fired(tmp_path):
    (tmp_path / "transparency.py").write_text("hide_ai_identity = True\n", encoding="utf-8")
    (tmp_path / "secret.py").write_text('api_key = "abcdefgh12345"\n', encoding="utf-8")
    (tmp_path / "poison.py").write_text("index.upsert(vectors)\n", encoding="utf-8")

    violations = AnchorEngine().scan_directory_detailed(str(tmp_path))["violations"]
    by_file = {Path(v["file"]).name: v for v in violations}

    transparency = by_file["transparency.py"]
    assert transparency["aggregated_rule_ids"] == "AGT-001"
    assert transparency["detector_ids"] == "CODE-AGT-001-TRANSPARENCY"
    assert transparency["canonical_rule_ids"] == ""

    secret = by_file["secret.py"]
    assert secret["aggregated_rule_ids"] == "SEC-002"
    assert secret["detector_ids"] == "CODE-SEC-002-SECRET"
    assert secret["canonical_rule_ids"] == ""

    poison = by_file["poison.py"]
    assert poison["aggregated_rule_ids"] == "SEC-002"
    assert poison["detector_ids"] == "CODE-SEC-002-POISONING"
    assert poison["canonical_rule_ids"] == "SEC-002"
