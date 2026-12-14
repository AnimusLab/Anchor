"""Runtime decision governance and signed attestations.

A governance obligation that is not a property of source code still has to be
enforced somewhere. These tests pin the two mechanisms added for that: a signed
attestation for organisational claims, and a per-decision policy that fails
closed when a required fact or attestation is missing.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner

from anchor.attestations import (
    AttestationError,
    attestation_report,
    create_record,
    load_records,
    required_rules,
    verify_record,
    write_record,
)
from anchor.cli import cli
from anchor.decision_policy import DECISION_CHECKS, DecisionPolicy

KEY = b"test-attestation-key"


# --- attestations -------------------------------------------------------------


def test_attestation_requires_a_declared_rule(tmp_path):
    with pytest.raises(AttestationError, match="not a rule declared"):
        create_record(
            rule_id="FAKE-001", owner="CRO", evidence="policy.pdf", expires="2030-01-01",
            key=KEY, store=tmp_path,
        )


@pytest.mark.parametrize("owner,evidence,message", [
    ("", "policy.pdf", "owner is required"),
    ("CRO", "", "evidence is required"),
])
def test_attestation_requires_owner_and_evidence(tmp_path, owner, evidence, message):
    with pytest.raises(AttestationError, match=message):
        create_record(
            rule_id="RBI-014", owner=owner, evidence=evidence, expires="2030-01-01",
            key=KEY, store=tmp_path,
        )


def test_attestation_expiry_must_be_in_the_future(tmp_path):
    with pytest.raises(AttestationError, match="not in the future"):
        create_record(
            rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2020-01-01",
            key=KEY, store=tmp_path,
        )


def test_signed_record_verifies_and_round_trips(tmp_path):
    record = create_record(
        rule_id="RBI-014", owner="Chief Risk Officer", evidence="board-policy.pdf",
        expires="2030-06-30", key=KEY, store=tmp_path,
    )
    path = write_record(record, tmp_path)
    assert path.name == "RBI-014.json"
    loaded = load_records(tmp_path)
    assert loaded == [record]
    assert verify_record(loaded[0], key=KEY) == []
    assert loaded[0]["expires_at"] == "2030-06-30T23:59:59Z"


def test_tampering_breaks_the_signature(tmp_path):
    record = create_record(
        rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2030-01-01",
        key=KEY, store=tmp_path,
    )
    record["owner"] = "Someone Else"
    assert any("signature" in p for p in verify_record(record, key=KEY))


def test_expired_record_is_invalid(tmp_path):
    record = create_record(
        rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2027-01-01",
        key=KEY, store=tmp_path,
    )
    later = datetime(2027, 6, 1, tzinfo=timezone.utc)
    assert any("expired" in p for p in verify_record(record, key=KEY, now=later))


def test_wrong_key_is_invalid(tmp_path):
    record = create_record(
        rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2030-01-01",
        key=KEY, store=tmp_path,
    )
    assert any("signature" in p for p in verify_record(record, key=b"another-key"))


def test_absent_key_means_unverified_never_valid(tmp_path, monkeypatch):
    monkeypatch.delenv("ANCHOR_DAC_KEY", raising=False)
    record = create_record(
        rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2030-01-01",
        key=KEY, store=tmp_path,
    )
    problems = verify_record(record, key_path=tmp_path / "absent.key")
    assert any("no verification key" in p for p in problems)


def test_attestation_report_distinguishes_missing_invalid_and_valid(tmp_path):
    valid = create_record(
        rule_id="RBI-014", owner="CRO", evidence="policy.pdf", expires="2030-01-01",
        key=KEY, store=tmp_path,
    )
    write_record(valid, tmp_path)
    report = attestation_report(["RBI-014", "RBI-024", "NOT-A-RULE"], tmp_path, key=KEY)
    status = {row["rule_id"]: row["status"] for row in report["rules"]}
    assert status == {"RBI-014": "valid", "RBI-024": "missing", "NOT-A-RULE": "unknown_rule"}
    assert report["ok"] is False
    assert report["valid_count"] == 1


def test_required_rules_reads_comments_and_deduplicates(tmp_path):
    (tmp_path / "required.txt").write_text(
        "# organisational obligations\nRBI-014\n\nRBI-014  # duplicate\nSEBI-CIR2019\n",
        encoding="utf-8",
    )
    assert required_rules(tmp_path) == ["RBI-014", "SEBI-CIR2019"]


# --- decision policy ----------------------------------------------------------


def test_unknown_decision_check_is_rejected():
    with pytest.raises(ValueError, match="unknown decision check"):
        DecisionPolicy(checks=["not_a_check"])


def test_undeclared_attestation_requirement_is_rejected():
    with pytest.raises(ValueError, match="not declared"):
        DecisionPolicy(attestations=["INVENTED-001"])


def test_human_oversight_requires_approval_and_a_named_approver():
    policy = DecisionPolicy(checks=["human_oversight"])
    missing = policy.evaluate({"human_approved": False})
    assert [(f.rule_id, f.requirement) for f in missing.findings] == [
        ("ETH-003", "human_oversight")
    ]
    anonymous = policy.evaluate({"human_approved": True})
    assert "approver" in anonymous.findings[0].message
    assert policy.evaluate({"human_approved": True, "approver": "A. Rao"}).ok


def test_record_keeping_requires_an_active_audit_chain():
    policy = DecisionPolicy(checks=["record_keeping"])
    failed = policy.evaluate({"logged": False})
    assert failed.findings[0].rule_id == "EU-ART12"
    assert policy.evaluate({"logged": True}).ok


def test_explainability_requires_reason_code_and_numeric_attribution():
    policy = DecisionPolicy(checks=["explainability"])
    prose = policy.evaluate({"reason_code": "because", "feature_attribution": "narrative"})
    assert prose.findings[0].rule_id == "ETH-002"
    structured = policy.evaluate(
        {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42}}
    )
    assert structured.ok


def test_adverse_action_needs_specific_reasons_but_approval_does_not():
    policy = DecisionPolicy(checks=["adverse_action_reasons"])
    assert policy.evaluate({"outcome": "approved"}).ok
    failed = policy.evaluate({"outcome": "adverse"})
    assert failed.findings[0].rule_id == "CFPB-001"
    assert policy.evaluate({"outcome": "adverse", "reason_code": "DTI_HIGH",
                            "feature_attribution": {"dti": -0.42}}).ok
    # Without an outcome the check cannot decide, so it fails closed.
    assert not policy.evaluate({}).ok


def test_model_traceability_is_a_warning_level_finding():
    policy = DecisionPolicy(checks=["model_traceability"])
    result = policy.evaluate({"provider": "internal"})
    assert result.findings[0].rule_id == "FCA-002"
    assert result.findings[0].severity == "warning"


# --- new decision checks -----------------------------------------------------


def test_consumer_duty_requires_outcome():
    policy = DecisionPolicy(checks=["consumer_duty"])
    assert policy.evaluate({"consumer_outcome": "good"}).ok
    assert policy.evaluate({"consumer_outcome": "poor"}).ok
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "FCA-005"


def test_prohibited_basis_flags_explicit_attribute():
    policy = DecisionPolicy(checks=["prohibited_basis"])
    assert policy.evaluate({}).ok
    failed = policy.evaluate({"prohibited_basis_used": ["race", "gender"]})
    assert failed.findings[0].rule_id == "CFPB-003"
    assert "race" in failed.findings[0].message


def test_algorithmic_complexity_mirrors_explainability_for_adverse():
    policy = DecisionPolicy(checks=["algorithmic_complexity"])
    # Not adverse -> passes
    assert policy.evaluate({"outcome": "approved"}).ok
    # Adverse without explanation -> fails
    failed = policy.evaluate({"outcome": "adverse"})
    assert failed.findings[0].rule_id == "CFPB-002"
    # Adverse with explanation -> passes
    assert policy.evaluate({"outcome": "adverse", "reason_code": "DTI_HIGH",
                            "feature_attribution": {"dti": -0.42}}).ok


def test_senior_manager_accountability():
    policy = DecisionPolicy(checks=["senior_manager_accountability"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "FCA-003"
    assert policy.evaluate({"senior_manager": "J. Patel"}).ok


def test_ai_liability_safeguards():
    policy = DecisionPolicy(checks=["ai_liability_safeguards"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "RBI-008"
    assert policy.evaluate({"ai_safeguards": "encryption, monitoring"}).ok


def test_product_approval():
    policy = DecisionPolicy(checks=["product_approval"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "RBI-017"
    partial = policy.evaluate({"product_approved": True})
    assert "approval_reference" in partial.findings[0].message
    assert policy.evaluate({"product_approved": True, "approval_reference": "PA-2024-042"}).ok


def test_cybersecurity_measures():
    policy = DecisionPolicy(checks=["cybersecurity_measures"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "RBI-019"
    assert policy.evaluate({"cybersecurity_controls": ["model signing", "input validation"]}).ok


def test_senior_management_oversight():
    policy = DecisionPolicy(checks=["senior_management_oversight"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "SEBI-001"
    assert policy.evaluate({"designated_overseer": "CRO"}).ok


def test_no_discriminatory_outputs():
    policy = DecisionPolicy(checks=["no_discriminatory_outputs"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "SEBI-008"
    assert policy.evaluate({"fairness_assessment": "demographic parity passed"}).ok


def test_third_party_vendor_accountability():
    policy = DecisionPolicy(checks=["third_party_vendor_accountability"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "SEBI-010"
    assert policy.evaluate({"vendor_liability_contract": "vendor retains liability"}).ok


def test_ai_washing():
    policy = DecisionPolicy(checks=["ai_washing"])
    assert policy.evaluate({}).ok
    assert policy.evaluate({"ai_capability_claim": "we use AI", "claim_evidence": "paper"}).ok
    failed = policy.evaluate({"ai_capability_claim": "we use AI"})
    assert failed.findings[0].rule_id == "USSEC-002"


def test_fiduciary_obligation():
    policy = DecisionPolicy(checks=["fiduciary_obligation"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "USSEC-003"
    assert policy.evaluate({"fiduciary_duty_met": True}).ok


def test_model_risk_audit_trail():
    policy = DecisionPolicy(checks=["model_risk_audit_trail"])
    failed = policy.evaluate({})
    assert failed.findings[0].rule_id == "USSEC-004"
    assert policy.evaluate({"audit_trail_complete": True}).ok


def test_policy_describe_lists_rules_without_claiming_detectors():
    described = DecisionPolicy(checks=["human_oversight"], attestations=["RBI-014"]).describe()
    assert described["checks"][0]["rule_id"] == "ETH-003"
    assert described["attestations"] == ["RBI-014"]
    assert {c["rule_id"] for c in described["checks"]} <= set(DECISION_CHECKS[k].rule_id
                                                             for k in DECISION_CHECKS)


# --- decorator integration ----------------------------------------------------


def test_enforce_blocks_a_decision_without_human_approval(monkeypatch):
    from anchor.guard import enforce

    monkeypatch.setenv("ANCHOR_DAC", "off")

    @enforce(decision_checks=["human_oversight"])
    def decide(applicant, human_approved=False, approver=None):
        return {"outcome": "approved", "human_approved": human_approved, "approver": approver}

    with pytest.raises(PermissionError, match="ETH-003"):
        decide({"id": 1})
    assert decide({"id": 1}, human_approved=True, approver="A. Rao")["outcome"] == "approved"


def test_enforce_blocks_a_decision_without_a_required_attestation(monkeypatch, tmp_path):
    from anchor.guard import enforce

    monkeypatch.setenv("ANCHOR_DAC", "off")

    @enforce(decision_checks=["explainability"], attestations=["RBI-014"],
             attestation_store=str(tmp_path))
    def decide():
        return {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42}}

    with pytest.raises(PermissionError, match="RBI-014"):
        decide()


# --- CLI ----------------------------------------------------------------------


@pytest.fixture
def attest_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANCHOR_DAC_KEY", KEY.decode())
    (tmp_path / "app.py").write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
    return tmp_path


def test_check_fails_closed_when_an_attestation_is_missing(attest_env):
    result = CliRunner().invoke(
        cli, ["check", ".", "--format", "json", "--require-attestations", "RBI-014"]
    )
    assert result.exit_code == 2
    data = json.loads(result.output[result.output.index("{"):])
    assert data["attestations"]["ok"] is False
    assert data["attestations"]["rules"][0]["status"] == "missing"


def test_attest_create_then_check_passes(attest_env):
    runner = CliRunner()
    created = runner.invoke(cli, [
        "attest", "create", "--rule", "RBI-014", "--owner", "Board",
        "--evidence", "board-policy.pdf", "--expires", "2030-01-01",
    ])
    assert created.exit_code == 0, created.output
    assert (attest_env / ".anchor" / "attestations" / "RBI-014.json").exists()

    passed = runner.invoke(
        cli, ["check", ".", "--format", "json", "--require-attestations", "RBI-014"]
    )
    assert passed.exit_code == 0, passed.output
    data = json.loads(passed.output[passed.output.index("{"):])
    assert data["attestations"]["valid_count"] == 1


def test_attest_require_rejects_an_undeclared_rule(attest_env):
    result = CliRunner().invoke(cli, ["attest", "require", "NOT-A-RULE"])
    assert result.exit_code == 2
    assert "Not declared" in result.output


def test_attest_verify_uses_required_file(attest_env):
    runner = CliRunner()
    assert runner.invoke(cli, ["attest", "require", "RBI-014"]).exit_code == 0
    assert runner.invoke(cli, ["attest", "verify"]).exit_code == 2
    runner.invoke(cli, [
        "attest", "create", "--rule", "RBI-014", "--owner", "Board",
        "--evidence", "board-policy.pdf", "--expires", "2030-01-01",
    ])
    assert runner.invoke(cli, ["attest", "verify"]).exit_code == 0


def test_check_refuses_an_empty_attestation_requirement(attest_env):
    result = CliRunner().invoke(cli, ["check", ".", "--require-attestations"])
    assert result.exit_code == 2
    assert "empty requirement list" in result.output
