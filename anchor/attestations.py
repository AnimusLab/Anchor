"""Signed attestations for declared rules that source code cannot evidence.

Most governance rules are not properties of a program. ``RBI-014 Board-Approved
AI Policy`` is a decision by a board, not a pattern a scanner can find. An
attestation records that a named owner has asserted such an obligation, with a
reference to the evidence and a hard expiry. It is a claim, signed and dated —
not a detector, and not a certification.

Design rules:

* An attestation must name a rule **declared** in ``anchor/governance``. Inventing
  an ID is rejected, so evidence cannot accrue to a rule that does not exist.
* ``owner`` and ``evidence`` are mandatory. An empty assertion is not evidence.
* ``expires_at`` is mandatory and must be in the future when created; nothing is
  perpetual. Verification fails closed on expiry.
* The signature is HMAC-SHA256 over a domain-separated canonical body, using the
  project's DAC key. A key that is absent means *unverified*, never *valid*.

The record is safe to commit; the key is not. Verification therefore happens
where the key exists (the CI secret store or the developer's machine).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from anchor.core.declared import declared_rules

SCHEMA = "anchor-attestation/1"
DEFAULT_STORE = Path(".anchor") / "attestations"
REQUIRED_FILE = "required.txt"
_SIGNING_CONTEXT = b"anchor-attestation/1\n"


class AttestationError(ValueError):
    """An attestation could not be created or written."""


# -- time helpers -----------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any, *, end_of_day: bool = False) -> Optional[datetime]:
    """Parse a date, an ISO datetime, or a datetime with ``Z`` into aware UTC."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        moment = datetime.combine(value, time.max if end_of_day else time.min)
        return moment.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    has_time = "T" in text or " " in text
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            day = date.fromisoformat(value.strip())
        except ValueError:
            return None
        moment = datetime.combine(day, time.max if end_of_day else time.min)
        return moment.replace(tzinfo=timezone.utc)
    if not has_time and end_of_day:
        # A bare date means "valid through the end of that day", not midnight.
        parsed = datetime.combine(parsed.date(), time.max)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _format(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# -- signing ----------------------------------------------------------------------


def _canonical(body: Dict[str, Any]) -> bytes:
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def record_body(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in record.items() if k != "signature"}


def key_id(key: bytes) -> str:
    """A non-secret identifier for the signing key, so a report can say which one."""
    return hashlib.sha256(key).hexdigest()[:16]


def sign_body(body: Dict[str, Any], key: bytes) -> str:
    return hmac.new(key, _SIGNING_CONTEXT + _canonical(body), hashlib.sha256).hexdigest()


def signature_valid(record: Dict[str, Any], key: bytes) -> bool:
    signature = record.get("signature")
    if not isinstance(signature, str) or not signature:
        return False
    return hmac.compare_digest(sign_body(record_body(record), key), signature)


# -- key resolution ---------------------------------------------------------------


def store_key_path(store: Path = DEFAULT_STORE) -> Path:
    """``.anchor/attestations`` -> ``.anchor/keys/dac_hmac.key``."""
    return Path(store).resolve().parent / "keys" / "dac_hmac.key"


def existing_key(key: Optional[bytes] = None, key_path: Optional[Path] = None) -> Optional[bytes]:
    """The verification key, or ``None``. Never creates one: absent is unverified."""
    if key:
        return key
    env = os.environ.get("ANCHOR_DAC_KEY")
    if env:
        return env.encode("utf-8")
    path = Path(key_path) if key_path else store_key_path()
    try:
        if path.exists():
            value = path.read_text(encoding="ascii").strip()
            if value:
                return value.encode("ascii")
    except OSError:
        return None
    return None


def signing_key(store: Path = DEFAULT_STORE, key_path: Optional[Path] = None) -> bytes:
    """The key used to sign a new attestation, created on first use (git-ignored)."""
    from anchor.ledger.dac import load_or_create_key

    return load_or_create_key(Path(key_path) if key_path else store_key_path(store))


# -- records ----------------------------------------------------------------------


def create_record(
    *,
    rule_id: str,
    owner: str,
    evidence: str,
    expires: Any,
    note: str = "",
    key: Optional[bytes] = None,
    key_path: Optional[Path] = None,
    store: Path = DEFAULT_STORE,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a signed attestation for a declared rule.

    Raises :class:`AttestationError` when the rule is not declared, a required
    field is empty, or the expiry is in the past.
    """
    rule = str(rule_id or "").strip()
    if rule not in declared_rules():
        raise AttestationError(
            f"'{rule}' is not a rule declared in anchor/governance; an attestation "
            "may only reference an existing rule"
        )
    owner = str(owner or "").strip()
    evidence = str(evidence or "").strip()
    if not owner:
        raise AttestationError("owner is required: an attestation needs a named accountable person or role")
    if not evidence:
        raise AttestationError("evidence is required: a path, URL or document reference")
    moment = _utc_now() if now is None else (_parse_time(now) or _utc_now())
    expiry = _parse_time(expires, end_of_day=True)
    if expiry is None:
        raise AttestationError(f"invalid expiry '{expires}'; use YYYY-MM-DD or an ISO datetime")
    if expiry <= moment:
        raise AttestationError(f"expiry {_format(expiry)} is not in the future")

    signing = key or signing_key(store=store, key_path=key_path)
    record: Dict[str, Any] = {
        "schema": SCHEMA,
        "rule_id": rule,
        "owner": owner,
        "evidence": evidence,
        "note": str(note or "").strip(),
        "issued_at": _format(moment),
        "expires_at": _format(expiry),
        "key_id": key_id(signing),
    }
    record["signature"] = sign_body(record, signing)
    return record


def write_record(record: Dict[str, Any], store: Path = DEFAULT_STORE) -> Path:
    store = Path(store)
    store.mkdir(parents=True, exist_ok=True)
    path = store / f"{record['rule_id']}.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_records(store: Path = DEFAULT_STORE) -> List[Dict[str, Any]]:
    store = Path(store)
    if not store.is_dir():
        return []
    records: List[Dict[str, Any]] = []
    for path in sorted(store.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            records.append(data)
    return records


def verify_record(
    record: Dict[str, Any],
    *,
    key: Optional[bytes] = None,
    key_path: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> List[str]:
    """Return every reason this record is not usable. Empty means valid."""
    problems: List[str] = []
    if record.get("schema") != SCHEMA:
        problems.append(f"unsupported schema '{record.get('schema')}'")
    rule_id = str(record.get("rule_id", ""))
    if rule_id not in declared_rules():
        problems.append(f"rule '{rule_id}' is not declared in anchor/governance")
    if not str(record.get("owner", "")).strip():
        problems.append("owner is empty")
    if not str(record.get("evidence", "")).strip():
        problems.append("evidence is empty")

    expiry = _parse_time(record.get("expires_at"))
    if expiry is None:
        problems.append("expires_at is missing or not a date")
    elif expiry <= (_utc_now() if now is None else now):
        problems.append(f"expired at {_format(expiry)}")

    verification = existing_key(key=key, key_path=key_path)
    if verification is None:
        problems.append(
            "no verification key available (set ANCHOR_DAC_KEY or provide .anchor/keys/dac_hmac.key)"
        )
    elif not signature_valid(record, verification):
        problems.append("signature does not match the verification key")
    return problems


def required_rules(store: Path = DEFAULT_STORE) -> List[str]:
    """Rule IDs listed in ``.anchor/attestations/required.txt``."""
    path = Path(store) / REQUIRED_FILE
    if not path.exists():
        return []
    rules: List[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry and entry not in rules:
            rules.append(entry)
    return rules


def attestation_report(
    required: Iterable[str],
    store: Path = DEFAULT_STORE,
    *,
    key: Optional[bytes] = None,
    key_path: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Status of every required rule: valid, or the reasons it is not.

    A record for a rule that is present but expired, unsigned, or signed with
    another key is invalid, not missing. Both fail a required check, but the
    report keeps them distinct because the remedy differs.
    """
    store = Path(store)
    declared = declared_rules()
    by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for record in load_records(store):
        by_rule.setdefault(str(record.get("rule_id", "")), []).append(record)

    rows: List[Dict[str, Any]] = []
    for rule_id in required:
        rule = str(rule_id).strip()
        if not rule:
            continue
        if rule not in declared:
            rows.append(
                {
                    "rule_id": rule,
                    "status": "unknown_rule",
                    "problems": ["this ID is not declared in anchor/governance"],
                }
            )
            continue
        candidates = by_rule.get(rule, [])
        if not candidates:
            rows.append(
                {
                    "rule_id": rule,
                    "status": "missing",
                    "problems": ["no attestation record in " + str(store)],
                }
            )
            continue
        best: Optional[Tuple[Dict[str, Any], List[str]]] = None
        for record in candidates:
            problems = verify_record(record, key=key, key_path=key_path, now=now)
            if not problems:
                best = (record, [])
                break
            if best is None or len(problems) < len(best[1]):
                best = (record, problems)
        assert best is not None
        record, problems = best
        rows.append(
            {
                "rule_id": rule,
                "name": declared[rule]["name"],
                "severity": declared[rule]["severity"],
                "status": "valid" if not problems else "invalid",
                "problems": problems,
                "owner": record.get("owner"),
                "evidence": record.get("evidence"),
                "issued_at": record.get("issued_at"),
                "expires_at": record.get("expires_at"),
                "key_id": record.get("key_id"),
            }
        )

    failing = [row for row in rows if row["status"] != "valid"]
    return {
        "store": str(store),
        "required_count": len(rows),
        "valid_count": len(rows) - len(failing),
        "ok": not failing,
        "rules": rows,
    }
