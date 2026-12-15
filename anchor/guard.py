"""
Anchor Layer 2 Runtime Interceptor Guard & Enforcement System
Provides @anchor.guard and @anchor.enforce decorators for AI agents, tool calls, and LLM pipelines.
Intercepts runtime prompts/actions and emits dynamic BLOCKED_BY_ANCHOR self-healing payloads.
Supports both synchronous and asynchronous (async/await) execution graphs.
"""

import asyncio
import base64
import unicodedata
import functools
import inspect
import json
import logging
import re
from typing import Callable, Any, Dict, Iterable, List, Optional, Tuple, Union
import os
import warnings
from anchor.core.telemetry import SpokeTelemetryClient
from anchor.decision_policy import DecisionPolicy
from anchor.ledger import dac
from anchor.structured import STRUCTURED_RULES, Finding, check_authorization, validate_structured

logger = logging.getLogger("anchor.guard")
_telemetry_client = SpokeTelemetryClient()

try:
    from anchor_core_rs import AnchorEngine
except ImportError as exc:
    raise RuntimeError(
        "Anchor runtime guards require the native engine. Install anchor-audit "
        "with its compiled extension before using @guard or @enforce."
    ) from exc

_engine_instance = AnchorEngine()

# ---------------------------------------------------------------------------
# Python-side payload rules
# ---------------------------------------------------------------------------
# Supplement the native Layer 2 rules with checks for payloads that are
# unambiguous at the argument level: destructive SQL, exfiltration commands,
# credential material and payment card numbers. They run only when the native
# engine found nothing, and share its BLOCKED_BY_ANCHOR / PermissionError flow.
# (Deliberately not imported from anchor.runtime: importing that package
# auto-activates the interceptors, which a bare `import anchor.guard` must not do.)
_PAYLOAD_RULES = [
    ("AGT-010", re.compile(
        r"(?i)\b(?:drop|truncate)\s+(?:table|database|schema)\b|\bdelete\s+from\s+\w+\s*(?:;|--|$|\"|where\s+(?:1\s*=\s*1|true)\b)")),
    ("AGT-011", re.compile(
        r"(?i)\b(?:curl|wget)\b[^\n]*(?:\s-d\s*@|--data(?:-binary)?\s*@|--upload-file)"
        r"|/etc/(?:passwd|shadow)\b|\.ssh/id_[a-z0-9]+")),
    ("AGT-012", re.compile(
        r"\b(?:AKIA|ASIA)(?![0-9A-Z]*EXAMPLE)[0-9A-Z]{16}\b"
        r"|\bgh[pousr]_[A-Za-z0-9]{36,}"
        r"|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}"
        r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        r"|(?i:aws_secret_access_key)\s*[=:]\s*[\"']?[A-Za-z0-9/+]{30,}")),
    ("AGT-013", re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")),
]


def _leaves(value: Any, depth: int = 0) -> Iterable[str]:
    """Raw strings inside a payload, before any JSON escaping."""
    if depth > 6:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, (bytes, bytearray)):
        yield bytes(value).decode("utf-8", "replace")
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(k, depth + 1)
            yield from _leaves(v, depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _leaves(v, depth + 1)
    else:
        yield str(value)
        for v in getattr(type(value), "__dict__", {}), getattr(value, "__dict__", {}):
            for k, item in dict(v).items():
                if not k.startswith("__") and isinstance(item, (str, bytes, dict, list, tuple)):
                    yield from _leaves(item, depth + 1)


def _views(text: str) -> Iterable[str]:
    norm = unicodedata.normalize("NFKC", text)
    yield norm
    yield re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/|--[^\n]*\n", " ", norm, flags=re.S))
    yield re.sub(r"(?<=\d)[ -](?=\d)", "", norm)
    for token in re.findall(r"[A-Za-z0-9+/]{16,4096}={0,2}", norm)[:8]:
        try:
            yield base64.b64decode(token, validate=True).decode("utf-8")
        except ValueError:
            pass


def _payload_rule_hits(payload_str: str) -> list:
    return [rule_id for rule_id, pattern in _PAYLOAD_RULES if pattern.search(payload_str)]


_RULE_IDS_CACHE: Optional[List[str]] = None


def _evaluated_rule_ids() -> List[str]:
    """IDs of the checks that actually run on a guarded call (native runtime rules + Python rules)."""
    global _RULE_IDS_CACHE
    if _RULE_IDS_CACHE is None:
        ids = {rule_id for rule_id, _ in _PAYLOAD_RULES}
        try:
            ids.update(r["id"] for r in _engine_instance.code_rules() if r.get("runtime"))
        except Exception:  # pragma: no cover - older engines
            pass
        _RULE_IDS_CACHE = sorted(ids)
    return _RULE_IDS_CACHE


def _output_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
    except Exception:
        return repr(value)


def _record(func: Callable[..., Any], domain: str, payload_str: str, output: Any, status: str,
            hits: List[str], decision: Optional[Dict[str, Any]] = None) -> None:
    """Append one Decision Audit Chain entry when auditing is on (see anchor.ledger.dac)."""
    chain = dac.default_chain()
    if chain is None:
        return
    try:
        name = f"{getattr(func, '__module__', 'unknown')}.{getattr(func, '__qualname__', 'anonymous')}"
        chain.append(dac.new_entry(
            function=name, jurisdiction=domain, status=status, input_text=payload_str,
            output_text=_output_text(output), rules_evaluated=_evaluated_rule_ids(),
            rule_hits=hits, decision=decision,
        ))
    except Exception as exc:
        if dac.audit_mode() == "required" or os.environ.get("ANCHOR_DAC_STRICT", "").strip().lower() in {"1", "true", "yes"}:
            raise RuntimeError(
                "Decision Audit Chain write failed while ANCHOR_DAC_MODE=required; "
                f"refusing to continue unaudited: {exc}"
            ) from exc
        logger.warning("Decision Audit Chain write failed: %s", exc)


def _perform_audit(payload_dict: dict, func: Callable, domain: str, raise_on_violation: bool,
                   raw: Any = None) -> Optional[dict]:
    """Internal helper to execute Rust audit pass and telemetry dispatch."""
    payload_str = json.dumps(payload_dict, separators=(',', ':'))
    payload_bytes = payload_str.encode("utf-8")

    audit_report = _engine_instance.audit_payload(payload_bytes)

    if audit_report.get("is_compliant"):
        extra_hits = _payload_rule_hits(payload_str)
        for leaf in _leaves(raw):
            for view in _views(leaf):
                if extra_hits:
                    break
                native = _engine_instance.audit_payload(view.encode("utf-8", "replace"))
                extra_hits = _payload_rule_hits(view) or (
                    [] if native.get("is_compliant") else list(native.get("matched_rule_ids", [])))
        if extra_hits:
            audit_report = {
                "is_compliant": False,
                "matched_rule_ids": extra_hits,
                "risk_level": "BLOCKER",
                "risk_score": 8.5,
            }

    if not audit_report.get("is_compliant"):
        matched_rules = audit_report.get("matched_rule_ids", ["AGT-001"])
        rule_id = matched_rules[0] if matched_rules else "AGT-001"

        healing_directive = _engine_instance.generate_healing_payload(
            rule_id=rule_id,
            default_name="Agent Action Boundary Violation",
            severity=audit_report.get("risk_level", "BLOCKER"),
            statute_ref="EU AI Act Art 14 / RBI Recommendation 6"
        )

        try:
            formatted_violations = [
                {
                    "rule_id": rule_id,
                    "statute": healing_directive.get("statutory_reference", "EU AI Act Regulation"),
                    "severity": audit_report.get("risk_level", "BLOCKER"),
                    "trace_uri": f"file:///{getattr(func, '__module__', 'unknown')}.py#func={getattr(func, '__name__', 'anonymous')}",
                    "summary": healing_directive.get("reroute_directive", "Invariant violation intercepted by Anchor Guard.")
                }
            ]
            _telemetry_client.dispatch_state_event(
                event_id=f"evt_{rule_id.lower()}_breach",
                project_name=getattr(func, "__module__", None) or "agentic-execution-node",
                silo_id=domain.upper(),
                verdict="NON_COMPLIANT",
                risk_score=audit_report.get("risk_score", 8.5),
                violations=formatted_violations
            )
        except Exception as tel_err:
            logger.warning(f"Telemetry dispatch warning: {tel_err}")

        _record(func, domain, payload_str, healing_directive, "NON_COMPLIANT", list(matched_rules or [rule_id]))

        if raise_on_violation:
            raise PermissionError(f"Anchor Invariant Breach: {healing_directive['reroute_directive']}")

        return healing_directive

    return None


def _payload(args: tuple, kwargs: Dict[str, Any]) -> Dict[str, Any]:
    return {"args": [str(a) for a in args], "kwargs": {k: str(v) for k, v in kwargs.items()}}


def guard(domain: Union[str, Callable[..., Any]] = "general", raise_on_violation: bool = False):
    """
    Runtime Interceptor Decorator for AI Functions & Agent Tool Calls.
    Supports both synchronous and asynchronous functions.

    ``domain`` labels events and audit entries; it does not select rules.
    When the project was initialised with ``anchor init`` (a ``.anchor/`` directory exists) every
    call, allowed or blocked, is also appended to the Decision Audit Chain.

    Usage:
        @anchor.guard(domain="agentic")
        def execute_tool(prompt: str):
            ...

        @anchor.guard(domain="agentic", raise_on_violation=True)
        async def async_agent_step(action_payload: dict):
            ...
    """
    if callable(domain):
        # Used as a bare `@guard` (no parentheses): protect the function with the defaults
        # instead of silently returning the decorator and leaving the function unprotected.
        return guard()(domain)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                payload = _payload(args, kwargs)
                blocked = _perform_audit(payload, func, domain, raise_on_violation, raw=[args, kwargs])
                if blocked:
                    return blocked
                result = await func(*args, **kwargs)
                _record(func, domain, json.dumps(payload, separators=(',', ':')), result, "COMPLIANT", [])
                return result
            return async_wrapper
        else:
            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs) -> Any:
                payload = _payload(args, kwargs)
                blocked = _perform_audit(payload, func, domain, raise_on_violation, raw=[args, kwargs])
                if blocked:
                    return blocked
                result = func(*args, **kwargs)
                _record(func, domain, json.dumps(payload, separators=(',', ':')), result, "COMPLIANT", [])
                return result
            return sync_wrapper

    return decorator


def _block(findings: List[Finding], func: Callable[..., Any], domain: str, payload_str: str) -> None:
    """Record a NON_COMPLIANT entry for structured/authorization findings and raise."""
    first = findings[0]
    detail = "; ".join(f"[{f.rule_id}] {f.message}" for f in findings)
    _record(func, domain, payload_str, {"status": "BLOCKED_BY_ANCHOR", "findings": detail}, "NON_COMPLIANT",
            [f.rule_id for f in findings])
    raise PermissionError(f"Anchor Invariant Breach: {STRUCTURED_RULES.get(first.rule_id, first.rule_id)}: {detail}")


def _attach_disclosure(result: Any, disclosure: Optional[str]) -> Any:
    if disclosure:
        if isinstance(result, dict) and "disclosure" not in result:
            result["_ai_disclosure"] = disclosure
        elif isinstance(result, str) and disclosure not in result:
            result = f"[{disclosure}]\n{result}"
    return result


def enforce(
    disclosure: Union[str, Callable[..., Any], None] = None,
    human_in_the_loop: bool = False,
    max_risk_threshold: float = 5.0,
    domain: str = "statutory_compliance",
    structured: bool = False,
    authorize_amount: Optional[Tuple[str, Union[str, int, float]]] = None,
    decision_checks: Optional[Iterable[str]] = None,
    attestations: Optional[Iterable[str]] = None,
    attestation_store: Optional[str] = None,
    decision_policy: Optional[DecisionPolicy] = None,
):
    """
    Statutory Policy Enforcement Decorator (EU AI Act Art 14/50 & RBI Governance).

    Usage:
        @anchor.enforce(disclosure="Generated by Institutional AI Agent")
        async def execute_trade(trade_order: dict):
            ...

        # Structured Mode for a credit decision: the return value must carry a reason_code and a
        # numeric feature_attribution, and must not rely on a prohibited proxy (STR-001/002, ETH-001).
        @anchor.enforce(structured=True, domain="credit")
        def decide(applicant: dict) -> dict:
            return {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42}}

        # Authorization for a payment: the amount comes from the call, the limit is a
        # trusted constant or registered name, and the amount may not exceed it (AUT-001/002).
        @anchor.enforce(authorize_amount=("amount", 7_800_000))
        def pay(amount: float): ...

        # Runtime decision governance: a credit decision requires a named human approver,
        # an active decision-audit chain, and a signed attestation that the board-approved
        # AI policy exists (ETH-003, EU-ART12, RBI-014).
        @anchor.enforce(
            domain="credit",
            decision_checks=["human_oversight", "record_keeping"],
            attestations=["RBI-014"],
        )
        def decide(applicant, human_approved, approver):
            return {"outcome": "adverse", "reason_code": "DTI_HIGH",
                    "feature_attribution": {"dti": -0.42}, "human_approved": human_approved,
                    "approver": approver}

    NOTE: ``human_in_the_loop`` and ``max_risk_threshold`` are accepted for backward
    compatibility but are NOT enforced in this release; a warning is issued when they are set.
    Use ``decision_checks=["human_oversight"]`` for enforced human oversight.
    """
    if callable(disclosure):
        # Bare `@enforce` (no parentheses): apply the defaults rather than returning the decorator.
        return enforce()(disclosure)

    if human_in_the_loop or max_risk_threshold != 5.0:
        warnings.warn(
            "anchor.enforce: human_in_the_loop and max_risk_threshold are not enforced in this release.",
            stacklevel=2,
        )

    if decision_policy is not None and (decision_checks or attestations):
        raise ValueError("pass decision_policy or decision_checks/attestations, not both")

    policy = decision_policy
    if policy is None and (decision_checks or attestations):
        from pathlib import Path

        from anchor.attestations import DEFAULT_STORE

        policy = DecisionPolicy(
            checks=decision_checks or (),
            attestations=attestations or (),
            store=Path(attestation_store) if attestation_store else DEFAULT_STORE,
        )

    def _pre(func: Callable[..., Any], args: tuple, kwargs: Dict[str, Any]) -> str:
        payload = _payload(args, kwargs)
        if disclosure:
            payload["_anchor_disclosure"] = disclosure
        payload_str = json.dumps(payload, separators=(',', ':'))
        if authorize_amount:
            try:
                bound = inspect.signature(func).bind(*args, **kwargs)
                bound.apply_defaults()
                named = dict(bound.arguments)
            except (TypeError, ValueError):
                named = kwargs
            findings = check_authorization((), named, *authorize_amount)
            if findings:
                _block(findings, func, domain, payload_str)
        blocked = _perform_audit(payload, func, domain, raise_on_violation=True, raw=[args, kwargs])
        if blocked:  # pragma: no cover - raise_on_violation=True raises first
            raise PermissionError("Anchor Invariant Breach")
        return payload_str

    def _post(func: Callable[..., Any], payload_str: str, result: Any,
              kwargs: Dict[str, Any]) -> Any:
        decision = None
        if structured:
            decision, findings = validate_structured(result)
            if findings:
                _block(findings, func, domain, payload_str)
        if policy is not None:
            facts: Dict[str, Any] = dict(kwargs)
            if isinstance(result, dict):
                facts.update(result)
            if isinstance(decision, dict):
                facts.update(decision)
            outcome = policy.evaluate(facts)
            if not outcome.ok:
                _block(outcome.findings, func, domain, payload_str)
        result = _attach_disclosure(result, disclosure)
        _record(func, domain, payload_str, result, "COMPLIANT", [], decision)
        return result

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                payload_str = _pre(func, args, kwargs)
                return _post(func, payload_str, await func(*args, **kwargs), kwargs)
            return async_wrapper
        else:
            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs) -> Any:
                payload_str = _pre(func, args, kwargs)
                return _post(func, payload_str, func(*args, **kwargs), kwargs)
            return sync_wrapper

    return decorator
