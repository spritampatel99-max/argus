#!/usr/bin/env python3
"""
Safety gate: scope enforcement + approval policy.

Rules:
- Only targets that are in scope may be touched. Scope is: explicit allow-list
  (scope.json) OR RFC1918/loopback lab ranges. Link-local addresses
  (169.254.0.0/16, fe80::/10 — incl. cloud metadata 169.254.169.254) are
  denied unless explicitly allow-listed.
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
    "http_cookie_set",
    "browser_click",
    "browser_type",
    "browser_submit",
    "browser_evaluate",
    "browser_cookie_set",
    "desktop_type",
    "desktop_key",
    "desktop_click",
    "desktop_open_app",
    "desktop_focus_window",
    "local_shell",
    "pack_exec_exploit",
    "webshell_exec",
    "ssh_exec",
    "win_exec",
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
        return []  # fail closed for public hosts; malformed scope authorizes nothing extra
    entries = data.get("allow", []) if isinstance(data, dict) else data
    if isinstance(entries, str):  # a bare string is one entry, not chars
        entries = [entries]
    if not isinstance(entries, (list, tuple, set)):
        return []
    return [str(e).strip().lower() for e in entries if str(e).strip()]


# Explicit lab networks. ip.is_private also matches documentation/reserved
# ranges on modern Python, which must not be auto-authorized.
_LAB_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128")
)
_METADATA_IPS = {"169.254.169.254", "fd00:ec2::254"}


def _is_private_host(host: str) -> bool:
    if not host:
        return False
    if host in {"localhost"} or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if str(ip) in _METADATA_IPS or ip.is_link_local:
        return False  # link-local/metadata only via explicit allow-list
    return any(ip.version == net.version and ip in net for net in _LAB_NETWORKS)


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
