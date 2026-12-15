"""Decision Audit Chain (DAC): a hash-chained, HMAC-signed, append-only decision log.

Every guarded decision becomes one JSON line. Each entry stores the SHA-256 of the
previous entry, so editing, deleting or reordering any historical entry breaks every
entry after it, and each entry carries an HMAC-SHA256 signature over its chain hash.

Limits (read before relying on this as evidence):
  * HMAC protects against anyone WITHOUT the key. Whoever holds the key can rewrite
    the whole chain. Keep the key off the audited host, or export ``head()`` to an
    external system regularly.
  * Deleting the *last* entries cannot be detected from the file alone. Compare
    ``head()`` against an externally stored checkpoint to detect truncation.
  * Hashes, not raw inputs or outputs, are stored, so the log holds no prompts or PII.
  * The regulator renderers produce provisional field mappings. They are NOT validated
    against any regulator's schema and are not a compliance certification.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

try:  # POSIX cross-process lock; absent on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore

try:  # Windows cross-process lock
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None  # type: ignore

logger = logging.getLogger("anchor.ledger.dac")

GENESIS_HASH = "0" * 64
SCHEMA = "anchor-dac/1"
_UNSIGNED_FIELDS = ("chain_hash", "signature")

_TRUE_VALUES = {"1", "true", "yes", "on"}


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def audit_mode() -> str:
    """Effective DAC mode: ``optional`` (default), ``required`` or ``durable``.

    ``ANCHOR_DAC_MODE`` selects the mode; the legacy ``ANCHOR_DAC_STRICT`` /
    ``ANCHOR_DAC_REQUIRED`` flags and ``ANCHOR_DAC_DURABLE`` are still honoured.
    """
    mode = os.environ.get("ANCHOR_DAC_MODE", "").strip().lower()
    if mode in {"optional", "required", "durable"}:
        return mode
    if _env_flag("ANCHOR_DAC_REQUIRED") or _env_flag("ANCHOR_DAC_STRICT"):
        return "required"
    if _env_flag("ANCHOR_DAC_DURABLE"):
        return "durable"
    return "optional"


@contextmanager
def _cross_process_lock(path: Path, timeout: float = 30.0) -> Iterator[None]:
    """Serialise appends across processes on POSIX and Windows.

    The lock lives in a sidecar ``*.lock`` file so it does not interact with the
    ledger's own byte layout. On platforms with neither primitive the thread
    lock in :class:`DecisionAuditChain` still serialises callers in this process.
    """
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        if fcntl is not None:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
        elif msvcrt is not None:
            if fh.seek(0, os.SEEK_END) == 0:
                fh.write(b"\0")
                fh.flush()
            deadline = time.monotonic() + timeout
            while True:
                fh.seek(0)
                try:
                    # LK_LOCK retries for ~10s; loop until our own deadline.
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"timed out acquiring DAC lock: {lock_path}")
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - no supported platform lacks both
            yield
    finally:
        fh.close()


def sha256_hex(data: Union[bytes, str]) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass
class AuditEntry:
    entry_id: str
    timestamp: str
    function: str
    jurisdiction: str
    status: str  # "COMPLIANT" | "NON_COMPLIANT"
    input_sha256: str
    output_sha256: str
    rules_evaluated: List[str] = field(default_factory=list)
    rule_hits: List[str] = field(default_factory=list)
    git_commit: Optional[str] = None
    provider: Optional[str] = None
    model_version: Optional[str] = None
    decision: Optional[Dict[str, Any]] = None  # {"reason_code": ..., "feature_attribution": {...}}
    schema: str = SCHEMA
    prev_hash: str = GENESIS_HASH
    chain_hash: str = ""
    signature: str = ""

    def body(self) -> Dict[str, Any]:
        d = asdict(self)
        for k in _UNSIGNED_FIELDS:
            d.pop(k)
        return d

    def compute_hash(self) -> str:
        return sha256_hex(_canonical(self.body()))

    def canonical_body(self) -> str:
        """Return the exact string hashed into ``chain_hash`` for Hub verification."""
        return _canonical(self.body()).decode("utf-8")

    def ingest_payload(self, project: str, entity_type: str = "AI_AGENT") -> Dict[str, Any]:
        """Build the Hub ingest request body after this entry has been appended."""
        if not self.chain_hash:
            raise ValueError("entry has not been appended to a chain yet")
        return {
            "project": project,
            "entity_type": entity_type,
            "canonical_body": self.canonical_body(),
            "chain_hash": self.chain_hash,
            "signature": self.signature,
        }

    # -- jurisdiction renderers (provisional mappings, see module docstring) -------------
    def adverse_action_reasons(self, max_reasons: int = 4) -> List[Dict[str, Any]]:
        """Specific, ranked reasons for an adverse decision (CFPB Reg. B / Circular 2024-03 style).

        Raises ValueError when the decision is not structured: prose cannot be turned
        into specific reasons, which is exactly what the No-Prose Rule prevents.
        """
        d = self.decision or {}
        code, attribution = d.get("reason_code"), d.get("feature_attribution")
        if not code or not attribution:
            raise ValueError("entry has no structured decision (reason_code + feature_attribution)")
        ranked = sorted(attribution.items(), key=lambda kv: abs(kv[1]), reverse=True)[:max_reasons]
        return [
            {"rank": i, "reason_code": code if i == 1 else None, "factor": name, "weight": weight}
            for i, (name, weight) in enumerate(ranked, start=1)
        ]

    def cims_payload(self) -> Dict[str, Any]:
        """Per-decision record laid out for RBI FREE-AI Rec. 7 style reporting (provisional)."""
        return {
            "schema": "anchor-cims/0-provisional",
            "note": "Field mapping is not validated against the RBI CIMS specification.",
            "event_id": self.entry_id,
            "event_time": self.timestamp,
            "system": self.function,
            "outcome": self.status,
            "reason_code": (self.decision or {}).get("reason_code"),
            "checks_hit": self.rule_hits,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "software_version": self.git_commit,
            "integrity": {"prev_hash": self.prev_hash, "chain_hash": self.chain_hash, "signature": self.signature},
        }

    def eu_article12_record(self) -> Dict[str, Any]:
        """Automatic-log record for EU AI Act Art. 12 (provisional)."""
        return {
            "schema": "anchor-eu-art12/0-provisional",
            "note": "Field mapping has not been reviewed by counsel or a notified body.",
            "regulation": "EU 2024/1689",
            "article": 12,
            "event_id": self.entry_id,
            "recorded_at": self.timestamp,
            "system": self.function,
            "provider": self.provider,
            "model_version": self.model_version,
            "input_reference": self.input_sha256,
            "output_reference": self.output_sha256,
            "outcome": self.status,
            "checks_performed": self.rules_evaluated,
            "findings": self.rule_hits,
            "software_version": self.git_commit,
            "integrity": {
                "algorithm": "HMAC-SHA256",
                "prev_hash": self.prev_hash,
                "chain_hash": self.chain_hash,
                "signature": self.signature,
            },
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEntry":
        names = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in names})


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head: str
    index: Optional[int] = None  # 0-based index of the first bad entry
    error: Optional[str] = None


def _sign(key: bytes, chain_hash: str) -> str:
    return hmac.new(key, chain_hash.encode("ascii"), hashlib.sha256).hexdigest()


def load_or_create_key(key_path: Path) -> bytes:
    """Key from ANCHOR_DAC_KEY, else a 0600 key file (created on first use, git-ignored)."""
    env = os.environ.get("ANCHOR_DAC_KEY")
    if env:
        return env.encode("utf-8")
    key_path = Path(key_path)
    if key_path.exists():
        return key_path.read_text(encoding="ascii").strip().encode("ascii")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key + "\n")
    _gitignore(key_path)
    return key.encode("ascii")


def _gitignore(key_path: Path) -> None:
    try:
        project_root = key_path.resolve().parents[2] if key_path.parent.name == "keys" else key_path.parent
        gi = project_root / ".gitignore"
        rel = key_path.resolve().relative_to(project_root.resolve()).as_posix()
        existing = gi.read_text(encoding="utf-8") if gi.exists() else ""
        if rel not in existing.splitlines():
            with open(gi, "a", encoding="utf-8") as fh:
                fh.write(("" if existing.endswith("\n") or not existing else "\n") + rel + "\n")
    except Exception as exc:  # never fail the audit because of housekeeping
        logger.warning("could not git-ignore DAC key: %s", exc)


class DecisionAuditChain:
    def __init__(self, path: Union[str, Path], key: Optional[bytes] = None,
                 durable: Optional[bool] = None):
        self.path = Path(path)
        self._key = key
        self.mode = audit_mode()
        self._durable = (self.mode == "durable") if durable is None else durable
        self._lock = threading.Lock()

    @property
    def required(self) -> bool:
        return self.mode == "required"

    @property
    def key(self) -> bytes:
        if self._key is None:
            self._key = load_or_create_key(self.path.parent.parent / "keys" / "dac_hmac.key")
        return self._key

    def _last_chain_hash(self, fh) -> str:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return GENESIS_HASH
        block, data, pos = 8192, b"", size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            lines = [ln for ln in data.split(b"\n") if ln.strip()]
            if len(lines) >= 2 or pos == 0:
                break
        last = [ln for ln in data.split(b"\n") if ln.strip()][-1]
        return json.loads(last)["chain_hash"]

    def append(self, entry: AuditEntry) -> AuditEntry:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        key = self.key
        with self._lock, _cross_process_lock(self.path):
            with open(self.path, "a+b") as fh:
                entry.prev_hash = self._last_chain_hash(fh)
                entry.chain_hash = entry.compute_hash()
                entry.signature = _sign(key, entry.chain_hash)
                fh.seek(0, os.SEEK_END)
                fh.write(_canonical(asdict(entry)) + b"\n")
                fh.flush()
                if self._durable:
                    os.fsync(fh.fileno())
            # Write local .head file (always)
            head_file = self.path.with_suffix(".head")
            tmp = head_file.with_suffix(".head.tmp")
            tmp.write_text(f"{entry.chain_hash} {_sign(key, entry.chain_hash)}", encoding="ascii")
            os.replace(tmp, head_file)
            # Write external checkpoint if configured
            self._write_checkpoint(entry.chain_hash, key)
        return entry

    def _write_checkpoint(self, head: str, key: bytes) -> None:
        """Record the signed head outside the ledger. Only as strong as the storage it is on."""
        target = os.environ.get("ANCHOR_DAC_CHECKPOINT")
        if not target:
            return
        try:
            with open(target, "a", encoding="ascii") as fh:
                fh.write(f"{head} {_sign(key, head)}\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            if self.required:
                raise
            logger.warning("Decision Audit Chain checkpoint write failed: %s", exc)

    def entries(self) -> List[AuditEntry]:
        if not self.path.exists():
            return []
        with open(self.path, "r", encoding="utf-8") as fh:
            return [AuditEntry.from_dict(json.loads(ln)) for ln in fh if ln.strip()]

    def head(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        with open(self.path, "rb") as fh:
            return self._last_chain_hash(fh)

    def verify(self, expected_head: Optional[str] = None) -> VerifyResult:
        """Check linkage, hashes and signatures. Pass ``expected_head`` to also catch truncation."""
        key, prev, n = self.key, GENESIS_HASH, 0
        if not self.path.exists():
            return VerifyResult(False, 0, prev, None, "ledger file is missing")
        
        # Use external checkpoint (ANCHOR_DAC_CHECKPOINT) if configured
        if expected_head is None:
            target = os.environ.get("ANCHOR_DAC_CHECKPOINT")
            if target:
                try:
                    with open(target, "r", encoding="ascii") as fh:
                        lines = [ln for ln in fh if ln.strip()]
                        if not lines:
                            return VerifyResult(False, 0, prev, None, "configured checkpoint is empty")
                        expected_head, signature = lines[-1].split()
                except (OSError, ValueError, IndexError):
                    return VerifyResult(False, 0, prev, None, "configured checkpoint is missing or unreadable")
                if not hmac.compare_digest(_sign(key, expected_head), signature):
                    return VerifyResult(False, 0, prev, None, "checkpoint signature is invalid")
                # Verify chain against the external checkpoint
                if self.path.exists():
                    with open(self.path, "r", encoding="utf-8") as fh:
                        for i, line in enumerate(fh):
                            if not line.strip():
                                continue
                            try:
                                entry = AuditEntry.from_dict(json.loads(line))
                            except (ValueError, TypeError) as exc:
                                return VerifyResult(False, n, prev, i, f"unreadable entry: {exc}")
                            if entry.prev_hash != prev:
                                return VerifyResult(False, n, prev, i, "broken link: prev_hash does not match previous entry")
                            if entry.compute_hash() != entry.chain_hash:
                                return VerifyResult(False, n, prev, i, "entry contents do not match chain_hash")
                            if not hmac.compare_digest(_sign(key, entry.chain_hash), entry.signature):
                                return VerifyResult(False, n, prev, i, "invalid signature")
                            prev, n = entry.chain_hash, n + 1
                        # After verifying all entries, check that the final chain hash matches the checkpoint
                        if prev != expected_head:
                            return VerifyResult(False, n, prev, None, "head does not match the expected checkpoint (truncated or replaced)")
                        return VerifyResult(True, n, prev)
                    return VerifyResult(False, 0, prev, None, "ledger file is missing")
            # No external checkpoint and no expected_head provided: verify chain integrity only
            # (local .head file is not a security checkpoint; it can be rewritten with the ledger)
        if self.path.exists():
            with open(self.path, "r", encoding="utf-8") as fh:
                for i, line in enumerate(fh):
                    if not line.strip():
                        continue
                    try:
                        entry = AuditEntry.from_dict(json.loads(line))
                    except (ValueError, TypeError) as exc:
                        return VerifyResult(False, n, prev, i, f"unreadable entry: {exc}")
                    if entry.prev_hash != prev:
                        return VerifyResult(False, n, prev, i, "broken link: prev_hash does not match previous entry")
                    if entry.compute_hash() != entry.chain_hash:
                        return VerifyResult(False, n, prev, i, "entry contents do not match chain_hash")
                    if not hmac.compare_digest(_sign(key, entry.chain_hash), entry.signature):
                        return VerifyResult(False, n, prev, i, "invalid signature")
                    prev, n = entry.chain_hash, n + 1
        if expected_head is not None and expected_head != prev:
            return VerifyResult(False, n, prev, None, "head does not match the expected checkpoint (truncated or replaced)")
        return VerifyResult(True, n, prev)


# -- default chain used by the runtime guard ---------------------------------------------
_chains: Dict[str, DecisionAuditChain] = {}
_chains_lock = threading.Lock()
_git_cache: Dict[str, Tuple[float, Optional[str]]] = {}


def default_chain() -> Optional[DecisionAuditChain]:
    """Chain for the current project, or None when auditing is off.

    Off when ANCHOR_DAC is off/0/false, or when neither ANCHOR_DAC_PATH is set nor a
    ``.anchor/`` directory exists in the working directory (i.e. ``anchor init`` was not run).
    """
    if os.environ.get("ANCHOR_DAC", "").strip().lower() in {"off", "0", "false", "no"}:
        return None
    explicit = os.environ.get("ANCHOR_DAC_PATH")
    if explicit:
        path = Path(explicit).resolve()
    elif Path(".anchor").is_dir():
        path = (Path(".anchor") / "ledger" / "dac.jsonl").resolve()
    else:
        return None
    with _chains_lock:
        chain = _chains.get(str(path))
        if chain is None or chain.mode != audit_mode():
            chain = DecisionAuditChain(path)
            _chains[str(path)] = chain
        return chain


def git_commit(ttl: float = 30.0) -> Optional[str]:
    cwd = os.getcwd()
    cached = _git_cache.get(cwd)
    if cached and time.monotonic() - cached[0] < ttl:
        return cached[1]
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=2, cwd=cwd)
        commit = out.stdout.strip() if out.returncode == 0 else None
    except Exception:
        commit = None
    _git_cache[cwd] = (time.monotonic(), commit)
    return commit


def new_entry(*, function: str, jurisdiction: str, status: str, input_text: str, output_text: str,
              rules_evaluated: List[str], rule_hits: List[str],
              decision: Optional[Dict[str, Any]] = None, provider: Optional[str] = None,
              model_version: Optional[str] = None) -> AuditEntry:
    return AuditEntry(
        entry_id=secrets.token_hex(8), timestamp=_now(), function=function, jurisdiction=jurisdiction,
        status=status, input_sha256=sha256_hex(input_text), output_sha256=sha256_hex(output_text),
        rules_evaluated=sorted(rules_evaluated), rule_hits=list(rule_hits), git_commit=git_commit(),
        provider=provider, model_version=model_version, decision=decision,
    )
