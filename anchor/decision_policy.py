"""Runtime decision governance: declared rules enforced at the decision, not only in code.

Most governance obligations do not describe a source file. ``RBI-014 Board-Approved
AI Policy``, ``SEBI-CIR2019 Quarterly AI/ML Inventory Reporting`` and
``NIST-GOV-1.1 Legal and Regulatory Requirements Documented`` are claims about an
organisation. The decision an AI system makes at runtime is where those claims
either hold or do not.

This module gives that moment a shape:

* **Decision checks** inspect facts the decision itself carries — was a human
  approver named, is the decision explained, is the model version traceable, is a
  decision-audit chain active.
* **Attestation checks** require a signed, unexpired record for a declared rule
  (see :mod:`anchor.attestations`). The deployment cannot make a governed decision
  while the organisational evidence behind it is missing.

Both fail closed. A missing fact is a finding, not an assumption of compliance.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Mapping, Tuple

from anchor.attestations import (
    DEFAULT_STORE,
    attestation_report,
)
from anchor.core.declared import declared_rules

_SEVERITY_RANK = {"info": 0, "warning": 1, "error": 2, "blocker": 3}


@dataclass(frozen=True)
class DecisionCheck:
    """One runtime-checkable obligation, tied to a declared governance rule."""

    key: str
    rule_id: str
    severity: str
    description: str


DECISION_CHECKS: Dict[str, DecisionCheck] = {
    check.key: check
    for check in (
        DecisionCheck(
            "human_oversight",
            "ETH-003",
            "blocker",
            "a named human approved this decision (human_approved + approver)",
        ),
        DecisionCheck(
            "record_keeping",
            "EU-ART12",
            "blocker",
            "a decision-audit chain is active, so the decision is recorded (logged)",
        ),
        DecisionCheck(
            "explainability",
            "ETH-002",
            "blocker",
            "the decision carries reason_code and a numeric feature_attribution",
        ),
        DecisionCheck(
            "adverse_action_reasons",
            "CFPB-001",
            "blocker",
            "an adverse decision carries specific reasons (outcome=adverse + reason_code + feature_attribution)",
        ),
        DecisionCheck(
            "model_traceability",
            "FCA-002",
            "warning",
            "the decision names the provider and model_version that produced it",
        ),
        DecisionCheck(
            "consumer_duty",
            "FCA-005",
            "error",
            "the decision includes a consumer_outcome assessment for retail customers",
        ),
        DecisionCheck(
            "prohibited_basis",
            "CFPB-003",
            "blocker",
            "the decision does not rely on prohibited basis attributes (race, gender, age, etc.)",
        ),
        DecisionCheck(
            "algorithmic_complexity",
            "CFPB-002",
            "blocker",
            "the decision provides specific reasons even for complex models (reason_code + feature_attribution required)",
        ),
        DecisionCheck(
            "senior_manager_accountability",
            "FCA-003",
            "blocker",
            "a named senior manager is accountable for this AI-assisted decision",
        ),
        DecisionCheck(
            "ai_liability_safeguards",
            "RBI-008",
            "blocker",
            "the AI system has documented safeguards before liability is assumed",
        ),
        DecisionCheck(
            "product_approval",
            "RBI-017",
            "blocker",
            "this AI feature has passed the product approval process",
        ),
        DecisionCheck(
            "cybersecurity_measures",
            "RBI-019",
            "blocker",
            "AI-specific cybersecurity controls are in place for this decision",
        ),
        DecisionCheck(
            "senior_management_oversight",
            "SEBI-001",
            "error",
            "a designated senior manager is responsible for this AI/ML model decision",
        ),
        DecisionCheck(
            "no_discriminatory_outputs",
            "SEBI-008",
            "warning",
            "the decision output is checked for fairness across protected groups",
        ),
        DecisionCheck(
            "third_party_vendor_accountability",
            "SEBI-010",
            "blocker",
            "third-party AI vendor liability is not transferred; contract holds vendor accountable",
        ),
        DecisionCheck(
            "ai_washing",
            "USSEC-002",
            "blocker",
            "AI capability claims in this decision are substantiated and not misleading",
        ),
        DecisionCheck(
            "fiduciary_obligation",
            "USSEC-003",
            "blocker",
            "AI-driven investment advice meets fiduciary duty standards",
        ),
        DecisionCheck(
            "model_risk_audit_trail",
            "USSEC-004",
            "blocker",
            "trading system decisions from AI have a complete audit trail",
        ),
    )
}


@dataclass
class PolicyFinding:
    """A failed obligation. Shape-compatible with :class:`anchor.structured.Finding`."""

    rule_id: str
    message: str
    requirement: str = ""
    severity: str = "blocker"

    @property
    def rule(self) -> str:
        return self.rule_id


@dataclass
class DecisionResult:
    ok: bool
    findings: List[PolicyFinding] = field(default_factory=list)
    evaluated_checks: List[str] = field(default_factory=list)
    evaluated_attestations: List[str] = field(default_factory=list)
    attestations: Dict[str, Any] = field(default_factory=dict)

    def rule_ids(self) -> List[str]:
        return [finding.rule_id for finding in self.findings]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "requirement": f.requirement,
                    "message": f.message,
                }
                for f in self.findings
            ],
            "evaluated_checks": list(self.evaluated_checks),
            "evaluated_attestations": list(self.evaluated_attestations),
            "attestations": self.attestations,
        }


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _attribution(value: Any) -> Optional[Dict[str, float]]:
    if not isinstance(value, Mapping) or not value:
        return None
    weights: Dict[str, float] = {}
    for name, weight in value.items():
        if not isinstance(name, str) or not name.strip():
            return None
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            return None
        weights[name] = float(weight)
    return weights or None


def _fact(facts: Mapping[str, Any], name: str) -> Any:
    return facts.get(name)


class DecisionPolicy:
    """A set of decision checks and attestation requirements evaluated per decision.

    ``DecisionPolicy(checks=("human_oversight", "record_keeping"),
                     attestations=("RBI-014", "SEBI-CIR2019"))``

    Every attestation must name a rule declared in ``anchor/governance``; unknown
    IDs are rejected when the policy is built, not silently ignored at runtime.
    """

    def __init__(
        self,
        checks: Iterable[str] = (),
        attestations: Iterable[str] = (),
        store: Path = DEFAULT_STORE,
        key: Optional[bytes] = None,
        key_path: Optional[Path] = None,
    ) -> None:
        requested = [str(key_name).strip() for key_name in checks if str(key_name).strip()]
        unknown = [name for name in requested if name not in DECISION_CHECKS]
        if unknown:
            raise ValueError(
                f"unknown decision check(s): {', '.join(sorted(unknown))}; "
                f"available: {', '.join(sorted(DECISION_CHECKS))}"
            )
        self.checks = tuple(dict.fromkeys(requested))

        declared = declared_rules()
        rules = [str(rule).strip() for rule in attestations if str(rule).strip()]
        undeclared = [rule for rule in rules if rule not in declared]
        if undeclared:
            raise ValueError(
                f"attestation requirement(s) not declared in anchor/governance: "
                f"{', '.join(sorted(undeclared))}"
            )
        self.attestations = tuple(dict.fromkeys(rules))
        self.store = Path(store)
        self._key = key
        self._key_path = key_path

    # -- evaluation -----------------------------------------------------------------

    def evaluate(
        self,
        decision: Optional[Mapping[str, Any]] = None,
        facts: Optional[Mapping[str, Any]] = None,
        *,
        now: Optional[datetime] = None,
    ) -> DecisionResult:
        """Evaluate every configured obligation against the decision's own facts."""
        merged: Dict[str, Any] = dict(facts or {})
        if isinstance(decision, Mapping):
            merged.update(decision)
        if "logged" not in merged:
            from anchor.ledger import dac

            merged["logged"] = dac.default_chain() is not None

        findings: List[PolicyFinding] = []
        for key in self.checks:
            findings.extend(self._evaluate_check(DECISION_CHECKS[key], merged))

        report: Dict[str, Any] = {}
        if self.attestations:
            report = attestation_report(
                self.attestations,
                self.store,
                key=self._key,
                key_path=self._key_path,
                now=now,
            )
            for row in report.get("rules", []):
                if row.get("status") == "valid":
                    continue
                findings.append(
                    PolicyFinding(
                        rule_id=str(row["rule_id"]),
                        severity=str(row.get("severity", "blocker")),
                        requirement=f"attestation:{row['rule_id']}",
                        message=(
                            f"no valid attestation for {row['rule_id']}"
                            f" ({row.get('status')}): "
                            + "; ".join(row.get("problems") or ["not verified"])
                        ),
                    )
                )

        findings.sort(key=lambda f: _SEVERITY_RANK.get(f.severity, 2), reverse=True)
        return DecisionResult(
            ok=not findings,
            findings=findings,
            evaluated_checks=list(self.checks),
            evaluated_attestations=list(self.attestations),
            attestations=report,
        )

    def _evaluate_check(self, check: DecisionCheck, facts: Mapping[str, Any]) -> List[PolicyFinding]:
        fail = lambda message: PolicyFinding(  # noqa: E731 - local, one shape
            rule_id=check.rule_id,
            severity=check.severity,
            requirement=check.key,
            message=message,
        )

        if check.key == "human_oversight":
            approved = _fact(facts, "human_approved")
            approver = _text(_fact(facts, "approver"))
            if approved is not True:
                return [fail("human_approved is not True; the decision has no recorded human approval")]
            if not approver:
                return [fail("human_approved is True but no approver is named")]
            return []

        if check.key == "record_keeping":
            return [] if _fact(facts, "logged") is True else [
                fail("logged is not True; no decision-audit chain is active for this decision")
            ]

        if check.key == "explainability":
            problems = _explanation_problems(facts)
            return [fail(p) for p in problems]

        if check.key == "adverse_action_reasons":
            outcome = _text(_fact(facts, "outcome")).lower()
            if not outcome:
                return [fail("outcome is required to decide whether specific reasons apply")]
            if outcome not in {"adverse", "declined", "denied", "rejected"}:
                return []
            problems = _explanation_problems(facts)
            return [fail(p) for p in problems]

        if check.key == "model_traceability":
            missing = [
                name
                for name in ("provider", "model_version")
                if not _text(_fact(facts, name))
            ]
            return [fail(f"decision does not name {', '.join(missing)}")] if missing else []

        if check.key == "consumer_duty":
            outcome = _text(_fact(facts, "consumer_outcome"))
            if not outcome:
                return [fail("consumer_outcome is required to assess Consumer Duty (FCA-005)")]
            if outcome.lower() not in {"good", "acceptable", "poor"}:
                return [fail("consumer_outcome must be one of: good, acceptable, poor")]
            return []

        if check.key == "prohibited_basis":
            used = _fact(facts, "prohibited_basis_used")
            if used:
                attrs = ", ".join(str(a) for a in used)
                return [fail(f"decision relies on prohibited basis attribute(s): {attrs} (ECOA)")]
            return []

        if check.key == "algorithmic_complexity":
            # Mirrors explainability but explicitly for adverse decisions from complex models
            outcome = _text(_fact(facts, "outcome")).lower()
            if outcome not in {"adverse", "declined", "denied", "rejected"}:
                return []
            return [fail(p) for p in _explanation_problems(facts)]

        if check.key == "senior_manager_accountability":
            sm = _text(_fact(facts, "senior_manager"))
            if not sm:
                return [fail("senior_manager is required (SM&CR accountable person)")]
            return []

        if check.key == "ai_liability_safeguards":
            safeguards = _fact(facts, "ai_safeguards")
            if not safeguards:
                return [fail("ai_safeguards must document the controls in place before liability is assumed")]
            return []

        if check.key == "product_approval":
            approved = _fact(facts, "product_approved")
            if approved is not True:
                return [fail("product_approved is not True; feature has not passed product approval")]
            ref = _text(_fact(facts, "approval_reference"))
            if not ref:
                return [fail("product_approved is True but no approval_reference is provided")]
            return []

        if check.key == "cybersecurity_measures":
            measures = _fact(facts, "cybersecurity_controls")
            if not measures:
                return [fail("cybersecurity_controls must list AI-specific security measures in place")]
            return []

        if check.key == "senior_management_oversight":
            overseer = _text(_fact(facts, "designated_overseer"))
            if not overseer:
                return [fail("designated_overseer is required (SEBI senior management oversight)")]
            return []

        if check.key == "no_discriminatory_outputs":
            fairness = _fact(facts, "fairness_assessment")
            if not fairness:
                return [fail("fairness_assessment is required to demonstrate no discriminatory outputs")]
            return []

        if check.key == "third_party_vendor_accountability":
            contract = _fact(facts, "vendor_liability_contract")
            if not contract:
                return [fail("vendor_liability_contract must show vendor accountability is not transferred")]
            return []

        if check.key == "ai_washing":
            claim = _text(_fact(facts, "ai_capability_claim"))
            evidence = _fact(facts, "claim_evidence")
            if claim and not evidence:
                return [fail("ai_capability_claim requires claim_evidence to substantiate it")]
            return []

        if check.key == "fiduciary_obligation":
            duty_met = _fact(facts, "fiduciary_duty_met")
            if duty_met is not True:
                return [fail("fiduciary_duty_met must be True for AI investment advice")]
            return []

        if check.key == "model_risk_audit_trail":
            trail = _fact(facts, "audit_trail_complete")
            if trail is not True:
                return [fail("audit_trail_complete must be True for AI trading decisions")]
            return []

        return []

    # -- introspection ----------------------------------------------------------------

    def describe(self) -> Dict[str, Any]:
        return {
            "checks": [
                {
                    "key": check.key,
                    "rule_id": check.rule_id,
                    "severity": check.severity,
                    "description": check.description,
                }
                for check in (DECISION_CHECKS[key] for key in self.checks)
            ],
            "attestations": list(self.attestations),
            "attestation_store": str(self.store),
        }


def _explanation_problems(facts: Mapping[str, Any]) -> List[str]:
    problems: List[str] = []
    if not _text(_fact(facts, "reason_code")):
        problems.append("reason_code is missing or empty")
    if _attribution(_fact(facts, "feature_attribution")) is None:
        problems.append("feature_attribution must be a non-empty mapping of feature to numeric weight")
    return problems


__all__ = [
    "DECISION_CHECKS",
    "DecisionCheck",
    "DecisionPolicy",
    "DecisionResult",
    "PolicyFinding",
]
