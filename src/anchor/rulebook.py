"""Load governance/*.anchor files and apply a client's policy on top."""
from pathlib import Path

import yaml

from anchor.python_rules import RULES

GOVERNANCE = Path(__file__).parent / "governance"
LEVELS = ["info", "warning", "error", "blocker"]
DETECTORS = {f.__name__ for f in RULES}
# Runtime audit controls the mappings point to. Not built in 7.0, so never "checked".
PLANNED = {"DAC-AuditEntry", "DAC-AuditLog"}


def read(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_rules(root: Path = GOVERNANCE) -> dict[str, dict]:
    rules: dict[str, dict] = {}
    for path in sorted((root / "domains").glob("*.anchor")):
        for rule in read(path).get("rules", []):
            rule_id = rule["id"]
            if rule_id in rules:
                raise ValueError(f"{path.name}: duplicate rule {rule_id}")
            if rule["severity"] not in LEVELS:
                raise ValueError(f"{rule_id}: unknown severity {rule['severity']}")
            detector = rule.get("detector")
            if detector and detector not in DETECTORS:
                raise ValueError(f"{rule_id}: no detector named {detector}")
            rules[rule_id] = {**rule, "domain": path.stem}
    return rules


def broken_mappings(rules: dict[str, dict], root: Path = GOVERNANCE) -> list[str]:
    broken = []
    for folder in ("frameworks", "government"):
        for path in sorted((root / folder).glob("*.anchor")):
            for entry in read(path).get("rules", []):
                targets = entry.get("maps_to", [])
                targets = [targets] if isinstance(targets, str) else targets
                broken += [f"{entry['id']} -> {t}" for t in targets if t not in rules and t not in PLANNED]
    return broken


def apply_policy(rules: dict[str, dict], policy: Path) -> dict[str, dict]:
    """A policy may change severity, but never below a rule's min_severity."""
    result = {rule_id: dict(rule) for rule_id, rule in rules.items()}
    for rule_id, setting in (read(policy).get("rules") or {}).items():
        if rule_id not in result:
            raise ValueError(f"policy: unknown rule {rule_id}")
        severity = setting if isinstance(setting, str) else setting.get("severity")
        if severity is None:
            continue
        if severity not in LEVELS:
            raise ValueError(f"policy: unknown severity {severity} for {rule_id}")
        floor = result[rule_id].get("min_severity", "info")
        if LEVELS.index(severity) < LEVELS.index(floor):
            raise ValueError(f"policy: {rule_id} cannot go below {floor}")
        result[rule_id]["severity"] = severity
    return result