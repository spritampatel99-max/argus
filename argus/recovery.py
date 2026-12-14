#!/usr/bin/env python3
"""
Recovery engine: Argus diagnoses its own failures, applies a remedy, and
learns the lesson so the next run starts stronger.

Remedy kinds:
- alt:<tool>      retry with an alternative tool from the registry
- install:<pkg>   install the missing tool (approved runs only) and retry
- scheme swap     retry http:// as https://
Lessons are persisted in memory (signature -> remedy, attempts, successes).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional

ALT_TOOLS = {
    "curl": "http_get",
    "http_get": "curl",
    "ffuf": "gobuster",
    "gobuster": "ffuf",
    "nmap": "ping",
    "ping": "nmap",
    "smb_enum": "nmap",
}

INSTALLABLE = {"feroxbuster", "commix", "dalfox", "wfuzz", "gobuster", "nikto", "nuclei"}


@dataclass
class Diagnosis:
    signature: str
    tool: str
    reason: str
    remedy: str
    retry_proposal: Optional[Dict[str, Any]] = None
    install_package: Optional[str] = None
    give_up: bool = False


class RecoveryEngine:
    def __init__(self, memory, registry_names):
        self.memory = memory
        self.registry_names = set(registry_names)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def signature(tool: str, summary: str) -> str:
        s = summary.lower()
        s = re.sub(r"https?://\S+", "<url>", s)
        s = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "<ip>", s)
        s = re.sub(r"\b\d+\b", "<n>", s)
        s = re.sub(r"\s+", " ", s).strip()
        return f"{tool}|{s[:140]}"

    def _retry(self, tool: str, target: str, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if tool not in self.registry_names:
            return None
        return {"tool": tool, "target": target, "params": params}

    # --------------------------------------------------------------- diagnose
    def diagnose(self, proposal: Dict[str, Any], result) -> Optional[Diagnosis]:
        tool = proposal.get("tool", "")
        summary = result.summary or ""
        sig = self.signature(tool, summary)
        low = summary.lower()
        target = proposal.get("target", "")
        params = proposal.get("params", {}) or {}

        # Reuse a lesson that worked before.
        prior = self.memory.find_lesson(sig)
        if prior and prior["successes"] > 0:
            remedy = prior["remedy"]
            if remedy.startswith("alt:"):
                retry = self._retry(remedy.split(":", 1)[1], target, params)
                if retry:
                    return Diagnosis(sig, tool, "known lesson", remedy, retry_proposal=retry)
            if remedy.startswith("install:"):
                pkg = remedy.split(":", 1)[1]
                if pkg in INSTALLABLE:  # re-validate: DB lessons never widen the allow-list
                    return Diagnosis(sig, tool, "known lesson", remedy, install_package=pkg)

        # Tool missing.
        if re.search(r"tool not found|command not found|not installed|no such file or directory", low):
            alt = ALT_TOOLS.get(tool)
            retry = self._retry(alt, target, params) if alt else None
            if retry:
                return Diagnosis(sig, tool, "tool missing", f"alt:{alt}", retry_proposal=retry)
            if tool in INSTALLABLE:
                return Diagnosis(sig, tool, "tool missing", f"install:{tool}", install_package=tool)
            return Diagnosis(sig, tool, "tool missing", "give up: no alternative", give_up=True)

        # Connection failures: try the other scheme once.
        if re.search(r"connection refused|could not connect|failed to connect|connection reset|unreachable", low):
            if target.startswith("http://"):
                new_target = target.replace("http://", "https://", 1)
                new_params = dict(params)
                if isinstance(new_params.get("url"), str) and new_params["url"].startswith("http://"):
                    # Swap ONLY the scheme: keep path/query (was: target root).
                    new_params["url"] = "https://" + new_params["url"][len("http://"):]
                return Diagnosis(
                    sig, tool, "connection failed", "scheme:http->https",
                    retry_proposal={"tool": tool, "target": new_target, "params": new_params},
                )
            return Diagnosis(sig, tool, "connection failed", "give up: target unreachable", give_up=True)

        # Timeouts: try a faster alternative.
        if re.search(r"timed? out|timeout", low):
            alt = ALT_TOOLS.get(tool)
            retry = self._retry(alt, target, params) if alt else None
            if retry:
                return Diagnosis(sig, tool, "timeout", f"alt:{alt}", retry_proposal=retry)
            return Diagnosis(sig, tool, "timeout", "give up: no faster alternative", give_up=True)

        # Authorization failures.
        if re.search(r"logon[ _]failure|authentication[ _]failure|access[ _]denied|permission[ _]denied", low):
            return Diagnosis(sig, tool, "authz denied", "give up: credentials/privileges insufficient", give_up=True)

        return Diagnosis(sig, tool, "unclassified", "give up: no rule matched", give_up=True)

    def learn(self, diag: Diagnosis, success: bool) -> None:
        self.memory.record_lesson(diag.signature, diag.tool, diag.reason, diag.remedy, success)
