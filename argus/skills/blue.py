#!/usr/bin/env python3
"""
Blue-team skill: defensive audit of a Linux host over SSH.

Collects exposure data (listening services, SSH config, firewall, auth
failures, world-writable files, accounts) and turns it into hardening
candidates with severity.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..planner import Context, Skill
from ..protocol import Result

CHECKS: List[Dict[str, str]] = [
    {"label": "listening", "cmd": "ss -tlnp 2>/dev/null | head -25 || netstat -tlnp 2>/dev/null | head -25"},
    {"label": "ssh_config", "cmd": "grep -vE '^#|^$' /etc/ssh/sshd_config 2>/dev/null | head -25"},
    {"label": "firewall", "cmd": "(ufw status 2>/dev/null || iptables -L -n 2>/dev/null || nft list ruleset 2>/dev/null) | head -20"},
    {"label": "services", "cmd": "ps aux --sort=-%cpu 2>/dev/null | head -15"},
    {"label": "world_writable", "cmd": "find / -xdev -perm -o+w -type f 2>/dev/null | grep -vE '^/(proc|sys|tmp|var/www)' | head -20"},
    {"label": "auth_log", "cmd": "grep -iE 'failed password|invalid user|accepted' /var/log/auth.log 2>/dev/null | tail -15; last -10 2>/dev/null"},
    {"label": "accounts", "cmd": "awk -F: '($3>=1000 && $1!=\"nobody\"){print $1, $3, $7}' /etc/passwd"},
]


class BlueTeamSkill(Skill):
    name = "blue_audit"
    description = "Defensive audit: exposure, hardening gaps and auth anomalies."
    max_steps = len(CHECKS)

    def __init__(self):
        self._i = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if not ctx.fact("ssh_target") or self._i >= len(CHECKS):
            return None
        return {"tool": "ssh_exec", "target": ctx.target, "params": {"cmd": CHECKS[self._i]["cmd"]}}

    def observe(self, ctx: Context, result: Result) -> None:
        label = CHECKS[self._i]["label"]
        text = result.data.get("text", "") or ""
        findings: List[str] = []
        if result.status == "success":
            low = text.lower()
            if label == "ssh_config":
                if re.search(r"^permitrootlogin\s+yes", low, re.M):
                    findings.append("PermitRootLogin yes")
                if re.search(r"^passwordauthentication\s+yes", low, re.M):
                    findings.append("PasswordAuthentication yes")
            if label == "firewall" and not re.search(r"active|chain|table ip", low):
                findings.append("no firewall rules detected")
            if label == "world_writable":
                files = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("/")][:5]
                findings += [f"world-writable: {f}" for f in files]
            if label == "auth_log":
                fails = len(re.findall(r"failed password", low))
                if fails >= 3:
                    findings.append(f"{fails} failed SSH password attempts in log tail")
            if label == "accounts":
                shells = [ln for ln in text.splitlines() if "/bin/bash" in ln or "/bin/sh" in ln]
                ctx.set_fact("interactive_accounts", shells[:20], source=self.name)
        ctx.set_fact(f"blue_{label}", text[:1000], source=self.name)
        if findings:
            ctx.set_fact(f"blue_findings_{label}", findings[:10], source=self.name)
            for f in findings[:4]:
                ctx.validator.add(
                    title=f"hardening: {f}",
                    evidence=f"[{label}] {f}\n{text[:400]}",
                    proof_level=1,
                    answers={"reproducible": True, "security_impact": False, "actionable": True, "root_cause_known": True},
                )
        self._i += 1

    def done(self, ctx: Context) -> bool:
        return self._i >= len(CHECKS) or not ctx.fact("ssh_target")
