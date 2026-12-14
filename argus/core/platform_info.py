#!/usr/bin/env python3
"""Cross-platform host detection.

Identifies the operating system, version, architecture, user context, shell and
Python runtime without assuming a particular username or home directory.
"""
from __future__ import annotations

import getpass
import os
import platform as _platform
import sys
from pathlib import Path
from typing import Any, Dict


def _read_os_release() -> Dict[str, str]:
    data: Dict[str, str] = {}
    path = Path("/etc/os-release")
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                data[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return data


def is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:  # pragma: no cover - non-Windows or hardened
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:  # pragma: no cover
        return False


def _shell() -> Dict[str, str]:
    if os.name == "nt":
        # PowerShell sets PSModulePath; otherwise fall back to cmd.exe.
        if os.environ.get("PSModulePath"):
            return {"name": "powershell", "path": "powershell.exe"}
        return {"name": "cmd", "path": os.environ.get("ComSpec", "cmd.exe")}
    shell_path = os.environ.get("SHELL") or "/bin/sh"
    return {"name": Path(shell_path).name, "path": shell_path}


def _family_and_profile() -> tuple[str, str]:
    if os.name == "nt":
        return "windows", "windows"
    system = _platform.system().lower()
    if system == "linux":
        release = _read_os_release()
        if release.get("ID", "").lower() == "kali":
            return "linux", "kali"
        return "linux", "linux"
    if system == "darwin":
        return "macos", "macos"
    return system or "unknown", "unknown"


def detect_platform() -> Dict[str, Any]:
    family, profile = _family_and_profile()
    release = _read_os_release() if family == "linux" else {}
    uname = _platform.uname()
    return {
        "os": {
            "family": family,
            "profile": profile,
            "system": _platform.system(),
            "id": release.get("ID", "") if family == "linux" else ("windows" if family == "windows" else ""),
            "name": release.get("PRETTY_NAME", "") if family == "linux" else _platform.system(),
            "version": release.get("VERSION_ID", "") if family == "linux" else _platform.version(),
            "release": _platform.release(),
            "machine": _platform.machine() or uname.machine,
            "architecture": _platform.architecture()[0],
        },
        "host": {
            "hostname": _platform.node(),
            "user": _safe_user(),
            "home": str(Path.home()),
            "is_admin": is_admin(),
        },
        "shell": _shell(),
        "python": {
            "version": _platform.python_version(),
            "implementation": _platform.python_implementation(),
            "executable": sys.executable,
        },
        "supported": profile in {"windows", "kali"},
        "notes": []
        if profile in {"windows", "kali"}
        else ["This host profile is not a validated target (expected Windows 10/11 or Kali)."],
    }


def _safe_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - unusual container
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
