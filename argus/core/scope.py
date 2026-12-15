#!/usr/bin/env python3
"""Strict scope validation for specialist tasks.

The legacy :mod:`argus.safety` module remains in place for the original CLI.
Integration tasks use this module instead: a private address is **not** proof
of authorization, and every task must name an authorization record plus an
explicit allow-list.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Sequence
from urllib.parse import urlparse

from .models import Scope, Target, TargetType, string_list

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
# Control characters and characters that commonly break argv-safe expectations.
_UNSAFE = re.compile(r"[\x00-\x1f\x7f]")


class ScopeError(ValueError):
    """Raised when a target fails structural or authorization validation."""


def _strip(value: str) -> str:
    return (value or "").strip()


def _host_of_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"}:
        raise ScopeError("only http/https URLs are accepted")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ScopeError(f"URL has no host: {value}")
    return host


def _validate_domain(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host or not _DOMAIN_RE.match(host):
        raise ScopeError(f"invalid domain/hostname: {value}")
    if any(ch in host for ch in "/\\@ "):
        raise ScopeError(f"invalid domain/hostname: {value}")
    return host


def validate_target(target: Target) -> Target:
    """Validate and canonicalise a target value.  Returns a new Target."""
    value = _strip(target.value)
    if not value:
        raise ScopeError("target value is empty")
    if _UNSAFE.search(value):
        raise ScopeError("target contains control characters")
    if value.startswith("-"):
        raise ScopeError("target must not start with '-': argument injection is refused")

    kind = target.type
    if not isinstance(kind, TargetType):
        kind = TargetType(str(kind).lower())
    label = target.label

    if kind in {TargetType.DOMAIN, TargetType.HOSTNAME}:
        return Target(kind, _validate_domain(value), label)

    if kind == TargetType.URL:
        if any(ch.isspace() for ch in value):
            raise ScopeError("URL must not contain whitespace")
        _host_of_url(value)
        return Target(kind, value, label)

    if kind == TargetType.IP:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeError(f"invalid IP address: {value}") from exc
        return Target(kind, str(ip), label)

    if kind == TargetType.CIDR:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid CIDR: {value}") from exc
        return Target(kind, str(network), label)

    if kind == TargetType.ASN:
        match = _ASN_RE.match(value)
        if not match:
            raise ScopeError(f"invalid ASN: {value}")
        return Target(kind, f"AS{match.group(1)}", label)

    if kind == TargetType.EMAIL:
        if not _EMAIL_RE.match(value):
            raise ScopeError(f"invalid email: {value}")
        return Target(kind, value.lower(), label)

    if kind == TargetType.USERNAME:
        if not _USERNAME_RE.match(value):
            raise ScopeError(f"invalid username: {value}")
        if value.startswith("-"):
            raise ScopeError("username must not start with '-'")
        return Target(kind, value, label)

    if kind == TargetType.REPO:
        if value.startswith("git@"):
            if not re.match(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+$", value):
                raise ScopeError(f"invalid git repository: {value}")
            return Target(kind, value, label)
        _host_of_url(value)
        return Target(kind, value, label)

    if kind == TargetType.PATH:
        if _UNSAFE.search(value):
            raise ScopeError("path contains control characters")
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        return Target(kind, str(path.resolve()), label)

    raise ScopeError(f"unsupported target type: {kind}")


def host_of(target: Target) -> str:
    """Best-effort host/asset identifier used for scope matching and reports."""
    if target.type in {TargetType.DOMAIN, TargetType.HOSTNAME, TargetType.IP}:
        return target.value.lower()
    if target.type == TargetType.CIDR:
        return target.value
    if target.type in {TargetType.URL, TargetType.REPO}:
        if target.value.startswith("git@"):
            return target.value.split("@", 1)[1].split(":", 1)[0].lower()
        return (urlparse(target.value).hostname or "").lower()
    if target.type == TargetType.EMAIL:
        return target.value.split("@", 1)[1].lower()
    if target.type == TargetType.PATH:
        return target.value
    return target.value.lower()


def _network(entry: str):
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def _guess_target(value: str) -> Target:
    """Infer a target type for a raw scope entry (used by ``allows_any``)."""
    text = _strip(value)
    if _network(text) is not None:
        return Target(TargetType.CIDR if "/" in text else TargetType.IP, text)
    if text.upper().startswith("AS") and _ASN_RE.match(text):
        return Target(TargetType.ASN, text)
    if "://" in text:
        return Target(TargetType.URL, text)
    if "@" in text:
        return Target(TargetType.EMAIL, text)
    return Target(TargetType.DOMAIN, text)


def _entry_matches(value: Target, entry: str) -> bool:
    entry = _strip(entry)
    if not entry:
        return False

    if value.type == TargetType.PATH:
        try:
            root = Path(entry).expanduser().resolve()
            candidate = Path(value.value).resolve()
            return candidate == root or root in candidate.parents
        except (OSError, ValueError):
            return False

    host = host_of(value)

    if value.type == TargetType.CIDR:
        net = _network(value.value)
        entry_net = _network(entry)
        if net is not None and entry_net is not None:
            if net.version != entry_net.version:
                return False  # subnet_of raises TypeError across IP versions
            return net.subnet_of(entry_net)  # type: ignore[arg-type]
        return entry == value.value

    if value.type == TargetType.ASN:
        return entry.upper() == value.value.upper()

    if value.type == TargetType.EMAIL:
        entry = entry.lower().lstrip("@")
        return host == entry or host.endswith("." + entry) or value.value.lower() == entry

    if value.type == TargetType.USERNAME:
        return entry.lower() == value.value.lower()

    entry_host = entry.lower()
    if "://" in entry_host:
        entry_host = (urlparse(entry_host).hostname or "").lower()
    # CIDR entries (10.0.0.0/8) must be tested as networks BEFORE stripping
    # the /prefix into a /32 (previous code authorized only 10.0.0.0).
    if value.type == TargetType.IP:
        raw_net = _network(entry_host)
        if raw_net is not None and "/" in entry_host:
            try:
                return ipaddress.ip_address(value.value) in raw_net
            except (ValueError, TypeError):
                return False
    entry_host = entry_host.split("/")[0].strip().rstrip(".")

    if value.type == TargetType.IP:
        entry_net = _network(entry_host)
        if entry_net is not None:
            try:
                return ipaddress.ip_address(value.value) in entry_net
            except (ValueError, TypeError):
                return False
        return entry_host == value.value

    net = _network(entry_host)
    if net is not None:
        # An IP/CIDR allow-list entry authorizes an IP-literal host (including
        # URL/hostname targets whose host is that IP). It does NOT authorize a
        # DNS name just because it might resolve to that IP.
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    return host == entry_host or host.endswith("." + entry_host)


def _parse_window(value: str) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass
class ScopePolicy:
    scope: Scope

    @classmethod
    def from_scope(cls, scope: Scope, legacy_scope_file: Optional[Path] = None) -> "ScopePolicy":
        if not scope.allowed_targets and legacy_scope_file:
            try:
                data = json.loads(Path(legacy_scope_file).read_text(encoding="utf-8-sig"))
                entries = data.get("allow", []) if isinstance(data, dict) else data
                scope = Scope.from_dict(
                    {**scope.to_dict(), "allowed_targets": string_list(entries)}
                )
            except (OSError, ValueError, TypeError):
                pass
        return cls(scope)

    def check_target(self, target: Target) -> Optional[str]:
        """Return a refusal string, or None when the target is authorized."""
        scope = self.scope
        if not scope.authorization_id.strip():
            return "authorization_id is required; record written authorization before testing"
        if not scope.allowed_targets:
            return "no allowed targets configured; add an explicit allow-list entry"

        if not any(_entry_matches(target, entry) for entry in scope.allowed_targets):
            return f"target '{target.value}' is not in the authorized allow-list"
        for entry in scope.excluded_targets:
            if _entry_matches(target, entry):
                return f"target '{target.value}' matches an excluded scope entry"

        now = datetime.now(timezone.utc)
        start = _parse_window(scope.window_start)
        end = _parse_window(scope.window_end)
        if scope.window_start.strip() and start is None:
            return (
                "authorization window start is not a valid ISO8601 timestamp "
                f"({scope.window_start})"
            )
        if scope.window_end.strip() and end is None:
            return (
                "authorization window end is not a valid ISO8601 timestamp "
                f"({scope.window_end})"
            )
        if start and now < start:
            return f"authorization window has not started ({scope.window_start})"
        if end and now > end:
            return f"authorization window has expired ({scope.window_end})"
        return None

    def check_operation(self, operation: str) -> Optional[str]:
        # Fail closed: an empty permitted list authorizes no operation.
        # The coordinator (Orchestrator.prepare) populates this from
        # policies.yaml operations for the planned specialists when the
        # operator did not specify it explicitly.
        permitted = self.scope.permitted_operations
        if not permitted:
            return "no permitted_operations configured; nothing is authorized (coordinator populates from policies)"
        if operation not in permitted:
            return f"operation '{operation}' is not in scope.permitted_operations"
        return None

    def check(self, target: Target, operation: str) -> Optional[str]:
        return self.check_target(target) or self.check_operation(operation)

    def describe(self) -> List[str]:
        return list(self.scope.allowed_targets)

    def allows_any(self, targets: Iterable[str]) -> List[str]:
        accepted: List[str] = []
        for value in targets:
            try:
                parsed = validate_target(_guess_target(str(value)))
            except ScopeError:
                continue
            if self.check_target(parsed) is None:
                accepted.append(parsed.value)
        return accepted


def validate_scope_entries(entries: Sequence[str], *, allow_paths: bool = False) -> List[str]:
    """Validate allow/exclude entries early so mistakes fail before a scan."""
    errors: List[str] = []
    for entry in string_list(entries):
        text = _strip(entry)
        if not text:
            continue
        if _UNSAFE.search(text):
            errors.append(f"scope entry contains control characters: {text!r}")
            continue
        if allow_paths:
            is_path = (
                text.startswith(("/", "\\", ".", "~"))
                or os.path.isabs(text)
                or (
                    "/" in text
                    and "://" not in text
                    and _network(text) is None
                    and not text.upper().startswith("AS")
                )
            )
            if is_path:
                try:
                    Path(text).expanduser().resolve()
                except (OSError, ValueError):
                    errors.append(f"invalid path scope entry: {text}")
                continue
        try:
            if _network(text) is not None:
                continue
            if text.upper().startswith("AS") and _ASN_RE.match(text):
                continue
            if "://" in text:
                _host_of_url(text)
                continue
            _validate_domain(text)
        except ScopeError as exc:
            errors.append(f"{exc} (entry: {text})")
    return errors
