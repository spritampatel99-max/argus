#!/usr/bin/env python3
"""
Active Directory enumeration skill (SMB / LDAP exposed).

Runs a single governed enumeration command and extracts domain, shares and
users into the blackboard. Credentialed attacks stay out of scope.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional

from ..planner import Context, Skill
from ..protocol import Result

SHARE_RE = re.compile(r"^\s*(\S+)\s+Disk", re.MULTILINE)
USER_RE = re.compile(r"user:\[([^\]]+)\]", re.IGNORECASE)
DOMAIN_RE = re.compile(r"(?:Domain Name|domain)\s*[:=]\s*(\S+)", re.IGNORECASE)

AD_PORTS = {445, 139, 389, 636, 88, 3268, 3269}


class AdEnumSkill(Skill):
    name = "ad_enum"
    description = "Enumerate SMB/LDAP on domain services."
    max_steps = 2

    def __init__(self):
        self._attempts = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        ports = ctx.fact("ports") or {}
        if not any(int(p) in AD_PORTS for p in ports.keys()):
            return None
        if "ad_enum" in ctx.facts or self._attempts >= 1:
            return None
        self._attempts += 1
        return {"tool": "smb_enum", "target": ctx.target}

    def observe(self, ctx: Context, result: Result) -> None:
        log_file = result.data.get("log_file")
        text = Path(log_file).read_text(errors="replace") if log_file and Path(log_file).exists() else ""
        shares = sorted(set(SHARE_RE.findall(text)))
        users = sorted(set(USER_RE.findall(text)))[:50]
        domain = DOMAIN_RE.search(text)
        summary = {"domain": domain.group(1) if domain else "", "shares": shares, "users": users}
        ctx.set_fact("ad_enum", summary, source=self.name)
        if shares or users:
            ctx.validator.add(
                title="ad: anonymous SMB/LDAP enumeration",
                evidence=str(summary)[:1200],
                proof_level=1,
            )

    def done(self, ctx: Context) -> bool:
        return "ad_enum" in ctx.facts or self._attempts >= 1
