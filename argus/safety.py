#!/usr/bin/env python3
"""
Safety gate: scope enforcement + approval policy.

Rules:
- Only targets that are in scope may be touched. Scope is: explicit allow-list
  (scope.json) OR private/lab ranges (RFC1918, loopback, link-local, .local).
- Actions marked *destructive* need explicit approval before running.
- Everything is deny-by-default for the public internet.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlparse

DESTRUCTIVE_ACTIONS = {
    "sqlmap",
    "hydra",
    "msf",
    "msfvenom",
    "linpeas",
    "winpeas",
    "http_post",
    "http_upload",
    "browser_click",
    "browser_type",
    "browser_submit",
    "desktop_type",
    "desktop_key",
    "desktop_click",
    "desktop_open_app",
    "desktop_click",
    "desktop_type",
    "install_tool",
}

DEFAULT_SCOPE_FILE = Path(__file__).resolve().parent.parent / "scope.json"


def _host_of(target: str) -> str:
    if "://" in target:
        host = urlparse(target).hostname or ""
    else:
        host = target.split("/")[0].split(":")[0]
    return host.strip().lower()


def load_scope(scope_file: Optional[Path] = None) -> Iterable[str]:
    path = Path(scope_file) if scope_file else DEFAULT_SCOPE_FILE
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    entries = data.get("allow", []) if isinstance(data, dict) else data
    return [str(e).strip().lower() for e in entries if str(e).strip()]


def _is_private_host(host: str) -> bool:
    if not host:
        return False
    if host in {"localhost"} or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def is_in_scope(target: str, scope_file: Optional[Path] = None) -> bool:
    host = _host_of(target)
    if not host:
        return False
    allow = list(load_scope(scope_file))
    if any(host == entry or host.endswith("." + entry) for entry in allow):
        return True
    return _is_private_host(host)


def scope_check(target: str, scope_file: Optional[Path] = None) -> Optional[str]:
    """Return None if allowed, else a human-readable refusal."""
    if is_in_scope(target, scope_file):
        return None
    return (
        f"OUT OF SCOPE: {target} is not a private/lab address and not in scope.json. "
        "Add it to scope.json only if you have written authorization."
    )


def requires_approval(action: str) -> bool:
    return action in DESTRUCTIVE_ACTIONS


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


_SHELL_BLOCKERS = [
    (re.compile(r"\brm\s+(?:-\S+\s+)*/(?:\*|\s|$)"), "recursive delete of /"),
    (re.compile(r"\bmkfs(?:\.\w+)?\s+.*?/dev/(?:sd|nvme|vd|hd|mmcblk)"), "formatting a block device"),
    (re.compile(r"\bdd\b.*\bof=/dev/(?:sd|nvme|vd|hd|mmcblk)"), "raw write to a block device"),
    (re.compile(r"\b(?:shutdown|reboot|halt|poweroff)\b"), "host shutdown"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "fork bomb"),
    (re.compile(r"\bchmod\s+-R\s+0*00\s+/(?:\s|$)"), "removing permissions from /"),
    (re.compile(r">\s*/dev/(?:sd|nvme|vd|hd|mmcblk)"), "raw write to a block device"),
]


def shell_refusal(command: str) -> Optional[str]:
    """Block only catastrophic host-wide shell commands; labs stay powerful."""
    text = (command or "").strip()
    if not text:
        return "empty command"
    for pattern, reason in _SHELL_BLOCKERS:
        if pattern.search(text):
            return reason
    return None


def safe_slug(text: str, limit: int = 60) -> str:
    return _SAFE_NAME.sub("_", text)[:limit].strip("_") or "item"
