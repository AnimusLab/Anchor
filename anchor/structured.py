"""Structured Mode: machine-checkable shape and authorization for high-stakes decisions.

Two independent checks, used by ``@anchor.enforce``:

* ``validate_structured(result)``: a decision must carry a non-empty ``reason_code`` and a
  numeric ``feature_attribution``. Prose is rejected (STR-001) because the question "is the
  required structure present" is answerable exactly, unlike "is this explanation good".
  Attributions naming a prohibited proxy are rejected too (ETH-001).
* ``check_authorization(...)``: before an action runs, the call must carry a numeric amount
  AND the authorized limit for it; an amount over the limit is rejected (AUT-002) and a
  missing or malformed limit is rejected (AUT-001).

What this does NOT do: judge whether reasons are truthful, or whether a limit is the right one.
Structured validation gates the release of a decision; it cannot undo a side effect that
already happened, so use the authorization check for side-effecting actions.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from anchor.core.proxy_terms import find_proxies

STRUCTURED_RULES = {
    "STR-001": "Unstructured output for a high-stakes decision",
    "STR-002": "Malformed reason code or feature attribution",
    "ETH-001": "Bias and Discrimination: prohibited proxy used as a decision factor",
    "AUT-001": "No machine-readable authorization record",
    "AUT-002": "Amount exceeds authorized limit",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    message: str
    severity: str = "BLOCKER"


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _field(obj: Any, name: str) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def _attribution(raw: Any) -> Optional[Dict[str, float]]:
    """Accept {feature: weight} or [{"feature": ..., "weight"|"contribution": ...}]."""
    pairs: List[Tuple[Any, Any]] = []
    if isinstance(raw, Mapping):
        pairs = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if not isinstance(item, Mapping) or "feature" not in item:
                return None
            pairs.append((item["feature"], item.get("weight", item.get("contribution"))))
    else:
        return None
    out: Dict[str, float] = {}
    for name, weight in pairs:
        number = _num(weight)
        if not isinstance(name, str) or not name.strip() or number is None:
            return None
        out[name] = number
    return out or None


def validate_structured(result: Any) -> Tuple[Optional[Dict[str, Any]], List[Finding]]:
    """Return (normalized decision or None, findings). Empty findings means valid."""
    if result is None or isinstance(result, (str, bytes, int, float, bool)):
        return None, [Finding("STR-001", "decision is unstructured; it must provide reason_code and feature_attribution")]
    code, raw = _field(result, "reason_code"), _field(result, "feature_attribution")
    if code is None and raw is None:
        return None, [Finding("STR-001", "decision has no reason_code or feature_attribution")]
    findings: List[Finding] = []
    if not isinstance(code, str) or not code.strip():
        findings.append(Finding("STR-002", "reason_code must be a non-empty string"))
    attribution = _attribution(raw)
    if attribution is None:
        findings.append(Finding("STR-002", "feature_attribution must be a non-empty mapping of feature name to numeric weight"))
    if findings:
        return None, findings
    proxies = find_proxies(attribution)
    if proxies:
        names = ", ".join(f"{h.feature} ({h.canonical})" for h in proxies)
        return None, [Finding("ETH-001", f"decision relies on prohibited proxy attribute(s): {names}")]
    return {"reason_code": code.strip(), "feature_attribution": attribution}, []


def _locate(args: tuple, kwargs: Dict[str, Any], key: str) -> Any:
    if key in kwargs:
        return kwargs[key]
    for container in list(args) + list(kwargs.values()):
        if isinstance(container, Mapping) and key in container:
            return container[key]
    return None


def check_authorization(args: tuple, kwargs: Dict[str, Any], amount_key: str, limit_key: str) -> List[Finding]:
    amount, limit = _num(_locate(args, kwargs, amount_key)), _num(_locate(args, kwargs, limit_key))
    if amount is None or amount < 0:
        return [Finding("AUT-001", f"missing or invalid '{amount_key}' in call arguments")]
    if limit is None or limit <= 0:
        return [Finding("AUT-001", f"missing or invalid authorization limit '{limit_key}' in call arguments")]
    if amount > limit:
        return [Finding("AUT-002", f"amount {amount:,.2f} exceeds authorized limit {limit:,.2f} ({amount / limit:,.1f}x)")]
    return []
