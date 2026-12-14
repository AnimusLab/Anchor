"""Read-only view of the governance rules declared in the packaged rule files.

The files under ``anchor/governance`` are signed; this module only reads them. It
never infers that an implementation detector implements a declared rule — that
mapping lives in ``src/lib.rs`` and is verified by the rule-table tests.
"""
from __future__ import annotations

import functools
import os
from typing import Any, Dict

import yaml

SEVERITIES = ("info", "warning", "error", "blocker")


def _governance_dir() -> str:
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "governance"
    )


@functools.lru_cache(maxsize=1)
def declared_rules() -> Dict[str, Dict[str, Any]]:
    """Map rule id -> metadata from the packaged governance packs.

    Each entry carries at least ``id``, ``name``, ``severity`` and ``source_file``.
    A rule declared twice keeps the first declaration, matching the scanner's
    previous behaviour.
    """
    rules: Dict[str, Dict[str, Any]] = {}
    for dirpath, _dirs, files in os.walk(_governance_dir()):
        for fname in sorted(files):
            if not fname.endswith(".anchor"):
                continue
            path = os.path.join(dirpath, fname)
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = yaml.safe_load(fh)
            except Exception:
                continue
            declared = data.get("rules") if isinstance(data, dict) else None
            for rule in declared or []:
                if not isinstance(rule, dict) or not rule.get("id"):
                    continue
                rule_id = str(rule["id"])
                if rule_id in rules:
                    continue
                severity = str(rule.get("severity", "")).lower()
                rules[rule_id] = {
                    "id": rule_id,
                    "name": str(rule.get("name", "")).strip(),
                    "severity": severity if severity in SEVERITIES else "error",
                    "source_file": os.path.relpath(path, _governance_dir()),
                }
    return rules


def declared_rule_ids() -> frozenset:
    return frozenset(declared_rules())


def declared_rule_severities() -> Dict[str, str]:
    return {rule_id: meta["severity"] for rule_id, meta in declared_rules().items()}
