"""Detector identity vs. governance identity in pragmas and reports.

Suppression used to match only the single identifier the scanner emitted. A
finding now carries three: the legacy ID older pragmas use, the unique detector
ID, and the verified canonical rule. Legacy behaviour must not change; the two
new identities must be usable without reintroducing ambiguity.
"""
import json

from click.testing import CliRunner

from anchor.cli import cli
from anchor.scanner.pragmas import _rules_of, parse_pragma


def test_pragma_parses_multi_segment_detector_ids():
    parsed = parse_pragma("# anchor: ignore CODE-AGT-001-TRANSPARENCY -- reviewed\n")
    assert parsed == (frozenset({"CODE-AGT-001-TRANSPARENCY"}), True)
    # Legacy IDs keep parsing exactly as before.
    assert parse_pragma("# anchor: ignore SEC-007 RI-08\n") == (frozenset({"SEC-007", "RI-08"}), True)


def test_rules_of_includes_legacy_detector_and_canonical_identity():
    violation = {
        "aggregated_rule_ids": "AGT-001",
        "detector_ids": "CODE-AGT-001-OVERSIGHT",
        "canonical_rule_ids": "ETH-003",
    }
    assert _rules_of(violation) == {"AGT-001", "CODE-AGT-001-OVERSIGHT", "ETH-003"}


def _check(tmp_path, body):
    path = tmp_path / "a.py"
    path.write_text(body, encoding="utf-8")
    result = CliRunner().invoke(cli, ["check", str(path), "--format", "json"])
    data = json.loads(result.output[result.output.index("{"):])
    return result, data


BOTH_AGT = (
    'oversight = "bypass_human_auth"\n'
    'transparency = "hide_ai_identity"\n'
)


def test_findings_carry_all_three_identities(tmp_path):
    _result, data = _check(tmp_path, BOTH_AGT)
    findings = sorted(data["violations"], key=lambda v: v["line"])
    assert [v["aggregated_rule_ids"] for v in findings] == ["AGT-001", "AGT-001"]
    assert [v["detector_ids"] for v in findings] == [
        "CODE-AGT-001-OVERSIGHT", "CODE-AGT-001-TRANSPARENCY",
    ]
    assert [v["canonical_rule_ids"] for v in findings] == ["ETH-003", ""]


def test_report_marks_shared_legacy_ids_deprecated(tmp_path):
    _result, data = _check(tmp_path, BOTH_AGT)
    assert data["scan_coverage"]["legacy_identifiers"]["deprecated"] == ["AGT-001", "SEC-002"]


def test_legacy_id_still_suppresses_both_historical_meanings(tmp_path):
    result, data = _check(
        tmp_path,
        'oversight = "bypass_human_auth"  # anchor: ignore AGT-001 -- reviewed\n'
        'transparency = "hide_ai_identity"  # anchor: ignore AGT-001 -- reviewed\n',
    )
    assert result.exit_code == 0, result.output
    assert data["total_violations"] == 0


def test_detector_id_suppresses_only_that_detector(tmp_path):
    _result, data = _check(
        tmp_path,
        'oversight = "bypass_human_auth"  # anchor: ignore CODE-AGT-001-OVERSIGHT -- reviewed\n'
        'transparency = "hide_ai_identity"\n',
    )
    assert [v["detector_ids"] for v in data["violations"]] == ["CODE-AGT-001-TRANSPARENCY"]


def test_canonical_id_suppresses_the_mapped_detector(tmp_path):
    _result, data = _check(
        tmp_path,
        'oversight = "bypass_human_auth"  # anchor: ignore ETH-003 -- reviewed\n'
        'transparency = "hide_ai_identity"\n',
    )
    assert [v["detector_ids"] for v in data["violations"]] == ["CODE-AGT-001-TRANSPARENCY"]


def test_legacy_sec002_pragma_keeps_suppressing_the_secret_detector(tmp_path):
    # The legacy ID historically meant the secret check. It must not silently
    # start meaning only the canonical (data-poisoning) detector.
    _result, data = _check(
        tmp_path,
        "# anchor: ignore SEC-002 -- reviewed\n"
        "secret = \"api_key = 'abcdefgh12345'\"\n",
    )
    assert data["violations"] == []


def test_unrelated_detector_pragma_does_not_hide_the_secret_violation(tmp_path):
    _result, data = _check(
        tmp_path,
        "# anchor: ignore CODE-SEC-002-POISONING -- reviewed\n"
        "secret = \"api_key = 'abcdefgh12345'\"\n",
    )
    assert [v["detector_ids"] for v in data["violations"]] == ["CODE-SEC-002-SECRET"]


def test_canonical_severity_applies_when_the_legacy_id_is_undeclared():
    from anchor.cli import _effective_severity

    # RBI-007 is not a declared rule; EU-ART12 is, and it is a blocker.
    violation = {
        "aggregated_rule_ids": "RBI-007",
        "canonical_rule_ids": "EU-ART12",
        "severity": "error",
    }
    assert _effective_severity(violation) == "blocker"


def test_human_report_names_the_detector(tmp_path):
    path = tmp_path / "a.py"
    path.write_text('oversight = "bypass_human_auth"\n', encoding="utf-8")
    out = CliRunner().invoke(cli, ["check", str(path)]).output
    assert "Detector:   CODE-AGT-001-OVERSIGHT" in out
    assert "Canonical:  ETH-003" in out
