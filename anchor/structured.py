"""Structured Mode: machine-checkable shape and authorization for high-stakes decisions.

Two independent checks, used by ``@anchor.enforce``:

* ``validate_structured(result)``: a decision must carry a non-empty ``reason_code`` and a
  numeric ``feature_attribution``. Prose is rejected (STR-001) because the question "is the
  required structure present" is answerable exactly, unlike "is this explanation good".
  Attributions naming a prohibited proxy are rejected too (ETH-001).
* ``check_authorization(...)``: before an action runs, the call must carry a numeric amount
  AND a trusted authorized limit for it; an amount over the limit is rejected (AUT-002) and a
  missing or malformed limit is rejected (AUT-001).

The limit is deliberately *not* read from the same call arguments as the amount. An agent
(or an attacker who can steer it) controls those arguments, so a limit taken from them can
be raised to whatever the amount needs. Instead the limit comes from one of two trusted
sources, chosen when the decorator is applied:

* a literal number: ``@enforce(authorize_amount=("amount", 5_000))``; or
* a name resolved from ``ANCHOR_AUTHORIZATION_LIMITS`` (JSON object) or
  :func:`register_authorization_limit`: ``@enforce(authorize_amount=("amount", "payments"))``.

Reading the limit from call arguments is still possible for migration by setting
``ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1``; that mode logs a security warning and should not
be used for new code.

What this does NOT do: judge whether reasons are truthful, or whether a limit is the right one.
Structured validation gates the release of a decision; it cannot undo a side effect that
already happened, so use the authorization check for side-effecting actions.
"""
from __future__ import annotations

import json
import logging
import math
import os
import warnings
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from anchor.core.proxy_terms import find_proxies

logger = logging.getLogger("anchor.structured")

# Programmatically registered trusted limits, keyed by the name used in the decorator.
_AUTHORIZATION_LIMITS: Dict[str, float] = {}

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


def register_authorization_limit(name: str, value: float) -> None:
    """Register a trusted limit that ``authorize_amount`` may reference by name.

    This is the in-process equivalent of the ``ANCHOR_AUTHORIZATION_LIMITS`` JSON
    variable. The value must be a positive, finite number; the function raises
    ``ValueError`` otherwise so a misconfigured limit cannot silently disable the
    check.
    """
    number = _num(value)
    if number is None or number <= 0:
        raise ValueError(f"authorization limit '{name}' must be a positive finite number")
    _AUTHORIZATION_LIMITS[name] = number


def reset_authorization_limits() -> None:
    """Clear programmatically registered limits (primarily for tests)."""
    _AUTHORIZATION_LIMITS.clear()


def _env_authorization_limits() -> Dict[str, float]:
    raw = os.environ.get("ANCHOR_AUTHORIZATION_LIMITS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        logger.warning("ANCHOR_AUTHORIZATION_LIMITS is not valid JSON; ignoring it")
        return {}
    if not isinstance(parsed, Mapping):
        logger.warning("ANCHOR_AUTHORIZATION_LIMITS must be a JSON object; ignoring it")
        return {}
    limits: Dict[str, float] = {}
    for name, value in parsed.items():
        number = _num(value)
        if number is not None and number > 0:
            limits[str(name)] = number
    return limits


def _trusted_limit(spec: Any) -> Optional[float]:
    """Resolve ``limit`` to a trusted number, never from the call arguments."""
    if isinstance(spec, bool):
        return None
    if isinstance(spec, (int, float)):
        number = _num(spec)
        return number if number is not None and number > 0 else None
    if not isinstance(spec, str) or not spec:
        return None
    return _env_authorization_limits().get(spec, _AUTHORIZATION_LIMITS.get(spec))


def _caller_supplied_limit_allowed() -> bool:
    return os.environ.get("ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT", "").strip().lower() in {
        "1", "true", "on", "yes"
    }


def check_authorization(
    args: tuple,
    kwargs: Dict[str, Any],
    amount_key: str,
    limit: Union[str, int, float],
) -> List[Finding]:
    """Check a caller-supplied amount against a trusted limit.

    ``limit`` is either a literal number or the name of a registered/env limit.
    It is intentionally resolved outside ``args``/``kwargs``; see the module
    docstring for why. ``ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT=1`` restores the old
    (unsafe) behaviour for migration.
    """
    amount = _num(_locate(args, kwargs, amount_key))
    if amount is None or amount < 0:
        return [Finding("AUT-001", f"missing or invalid '{amount_key}' in call arguments")]

    trusted = _trusted_limit(limit)
    if trusted is None and isinstance(limit, str) and _caller_supplied_limit_allowed():
        trusted = _num(_locate(args, kwargs, limit))
        if trusted is not None:
            warnings.warn(
                "Authorize limit was read from call arguments because "
                "ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT is set; a caller can raise its own limit. "
                "Register a trusted limit instead.",
                UserWarning,
                stacklevel=2,
            )
    if trusted is None or trusted <= 0:
        label = f"'{limit}'" if isinstance(limit, str) else repr(limit)
        return [Finding(
            "AUT-001",
            f"no trusted authorization limit {label}; register it with "
            "register_authorization_limit() or ANCHOR_AUTHORIZATION_LIMITS",
        )]
    if amount > trusted:
        return [Finding(
            "AUT-002",
            f"amount {amount:,.2f} exceeds authorized limit {trusted:,.2f} ({amount / trusted:,.1f}x)",
        )]
    return []
