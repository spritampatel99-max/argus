#!/usr/bin/env python3
"""
Windows privilege-escalation enumeration.

Runs over WinRM (`win_exec`, registered when Windows credentials are given)
and turns the output into privesc candidates: dangerous token privileges,
AlwaysInstallElevated, unquoted service paths, stored credentials and
readable flag files.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..planner import Context, Skill
from ..protocol import Result

CHECKS: List[Dict[str, str]] = [
    {"label": "whoami", "cmd": "whoami /all"},
    {"label": "systeminfo", "cmd": 'systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"Hotfix"'},
    {"label": "admins", "cmd": "net localgroup administrators"},
    {"label": "stored_creds", "cmd": "cmdkey /list"},
    {"label": "install_elevated", "cmd": 'reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated & reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated'},
    {"label": "services", "cmd": 'wmic service get name,pathname,startmode 2>nul | findstr /i "Auto" | findstr /i /v "C:\\\\Windows"'},
    {"label": "flag_files", "cmd": 'dir /s /b C:\\Users\\*root*.txt C:\\Users\\*flag* C:\\Users\\*user*.txt 2>nul'},
]

DANGEROUS_PRIVS = ("SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege")


class WindowsPrivescSkill(Skill):
    name = "windows_privesc"
    description = "Enumerate Windows privesc vectors over WinRM."
    max_steps = len(CHECKS)

    def __init__(self):
        self._i = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if not ctx.fact("win_target") or self._i >= len(CHECKS):
            return None
        return {"tool": "win_exec", "target": ctx.target, "params": {"cmd": CHECKS[self._i]["cmd"]}}

    def observe(self, ctx: Context, result: Result) -> None:
        label = CHECKS[self._i]["label"]
        log_file = result.data.get("log_file")
        text = Path(log_file).read_text(errors="replace") if log_file and Path(log_file).exists() else ""
        if result.status == "success":
            ctx.set_fact(f"win_{label}", text[-1200:], source=self.name)
            found: List[str] = []
            if label == "whoami":
                found = [p for p in DANGEROUS_PRIVS if p in text and "Enabled" in text]
            elif label == "install_elevated" and "0x1" in text:
                found = ["AlwaysInstallElevated = 1 (MSI runs as SYSTEM)"]
            elif label == "stored_creds":
                found = [ln.strip() for ln in text.splitlines() if "Target:" in ln][:5]
            elif label == "services":
                found = [ln.strip() for ln in text.splitlines() if re.search(r"C:\\\\[^\\\\]+\s", ln)][:5]
            elif label == "flag_files":
                flags = [ln.strip() for ln in text.splitlines() if re.search(r"\.txt|flag", ln, re.I)]
                if flags:
                    ctx.set_fact("win_flag_files", flags[:10], source=self.name)
            for f in found[:5]:
                proof = 3 if label in ("install_elevated", "stored_creds") else 2
                ctx.validator.add(title=f"windows: {label} - {f}", evidence=f[:500], proof_level=proof)
        self._i += 1

    def done(self, ctx: Context) -> bool:
        return self._i >= len(CHECKS) or not ctx.fact("win_target")
