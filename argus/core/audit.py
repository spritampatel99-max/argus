#!/usr/bin/env python3
"""Append-only audit logging with conservative secret redaction."""
from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List

from .models import utcnow

_SECRET_KEYS = re.compile(
    r"(api[_-]?key|apikey|token|secret|password|passwd|authorization|cookie|session|"
    r"credential|private[_-]?key)",
    re.IGNORECASE,
)
_SECRET_VALUES = [
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|pk|ghp|gho|glpat|xox[baprs])[-_][A-Za-z0-9._-]{12,}"),
    re.compile(r"\b[A-Za-z0-9_-]{32,}\b"),
]

# Keys whose values are audit-critical identifiers, not credentials.  These must
# survive redaction or the audit trail can no longer be verified against the
# evidence store (hashes, paths) or the authorization record.
_SAFE_KEYS = {
    "assessment_id",
    "task_id",
    "finding_id",
    "execution_id",
    "evidence_id",
    "correlation_group",
    "authorization_id",
    "authorization_note",
    "sha256",
    "fingerprint",
    "path",
}


def _is_safe_key(key: str) -> bool:
    return str(key).strip().lower() in _SAFE_KEYS


def redact(value: Any, *, key: str = "") -> Any:
    """Return a copy of *value* with likely secrets replaced."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for name, item in value.items():
            name = str(name)
            if not _is_safe_key(name) and _SECRET_KEYS.search(name):
                out[name] = "***redacted***"
            else:
                out[name] = redact(item, key=name)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item, key=key) for item in value]
    if isinstance(value, str):
        if _is_safe_key(key):
            return value
        text = value
        for pattern in _SECRET_VALUES:
            text = pattern.sub("***redacted***", text)
        return text
    return value


def _record_hash(record: Dict[str, Any]) -> str:
    """SHA-256 over the canonical record (excluding the ``hash`` field)."""
    payload = {key: value for key, value in record.items() if key != "hash"}
    canonical = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify the hash chain.  Legacy records without hashes are reported."""
    errors: List[str] = []
    legacy = 0
    previous_hash = ""
    for index, record in enumerate(records):
        stored = str(record.get("hash", "") or "")
        previous = str(record.get("prev_hash", "") or "")
        if not stored:
            legacy += 1
            previous_hash = ""
            continue
        if previous != previous_hash:
            errors.append(
                f"record {index} ({record.get('event', '?')}): prev_hash mismatch "
                f"(expected {previous_hash[:12] or 'none'}, found {previous[:12] or 'none'})"
            )
        expected = _record_hash(record)
        if stored != expected:
            errors.append(f"record {index} ({record.get('event', '?')}): hash mismatch")
        previous_hash = stored
    return {
        "ok": not errors,
        "checked": len(records),
        "hashed": len(records) - legacy,
        "legacy": legacy,
        "errors": errors,
    }


class AuditLog:
    """JSONL audit trail.  One record per event, never rewritten.

    New records form a hash chain: each record carries ``prev_hash`` (the
    previous record's hash) and its own ``hash`` over the canonical record.
    Records written before the chain existed have no hash and are reported as
    legacy by :meth:`verify`.
    """

    # Locks are shared per resolved path across instances: AssessmentStore
    # creates a fresh AuditLog per call, so a per-instance lock allowed two
    # writers to read the same prev_hash and fork the chain.
    _locks: Dict[str, threading.Lock] = {}
    _locks_guard = threading.Lock()

    @classmethod
    def _lock_for(cls, path: Path) -> threading.Lock:
        key = str(path.resolve()) if path.parent.exists() else str(path)
        with cls._locks_guard:
            return cls._locks.setdefault(key, threading.Lock())

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = self._lock_for(self.path)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return ""
        try:
            with open(self.path, "rb") as handle:
                handle.seek(0, 2)
                size = handle.tell()
                handle.seek(max(0, size - 65536))
                tail = handle.read().decode("utf-8", errors="replace")
            lines = tail.splitlines()
        except OSError:
            return ""
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            return str(record.get("hash", "") or "")
        return ""

    def write(self, event: str, **fields: Any) -> Dict[str, Any]:
        record = {"timestamp": utcnow(), "event": event}
        record.update(redact(fields))
        with self._lock:
            record["prev_hash"] = self._last_hash()
            record["hash"] = _record_hash(record)
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def verify(self) -> Dict[str, Any]:
        """Verify the whole chain in this log file."""
        return verify_records(self.read(limit=0))

    def read(self, limit: int = 1000) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: List[Dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    rows.append({"event": "audit.corrupt_line", "raw": line[:500]})
        return rows[-limit:] if limit > 0 else rows


def audit_summary(records: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for record in records:
        event = str(record.get("event", "unknown"))
        counts[event] = counts.get(event, 0) + 1
    return dict(sorted(counts.items()))
