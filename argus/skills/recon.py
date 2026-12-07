#!/usr/bin/env python3
"""
Recon skills: port scan, then fingerprint whatever web service is exposed.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional

from ..planner import Context, Skill
from ..protocol import Result

PORT_RE = re.compile(r"(\d+)/tcp\s+open\s+([^\s]+)")


class ReconSkill(Skill):
    name = "recon"
    description = "Nmap the target and record open ports."
    max_steps = 3

    def __init__(self):
        self._attempts = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if "ports" in ctx.facts:
            return None
        if self._attempts >= 2:
            return None
        self._attempts += 1
        return {"tool": "nmap", "target": ctx.target}

    def observe(self, ctx: Context, result: Result) -> None:
        if result.status != "success":
            ctx.set_fact("recon_error", result.summary, source=self.name)
            return
        log_file = result.data.get("log_file")
        text = Path(log_file).read_text(errors="replace") if log_file and Path(log_file).exists() else ""
        ports = {int(p): svc for p, svc in PORT_RE.findall(text)}
        ctx.set_fact("ports", ports, source=self.name)
        web_ports = [p for p in ports if p in (80, 443, 8000, 8080, 8443, 3000, 5000)]
        if web_ports:
            ctx.set_fact("web_port", web_ports[0], source=self.name)
            scheme = "https" if web_ports[0] in (443, 8443) else "http"
            ctx.set_fact("base_url", f"{scheme}://{ctx.target}:{web_ports[0]}", source=self.name)

    def done(self, ctx: Context) -> bool:
        return "ports" in ctx.facts or self._attempts >= 2


class WebDetectSkill(Skill):
    name = "web_detect"
    description = "Fetch the web root and fingerprint the application."
    max_steps = 3

    def __init__(self):
        self._attempts = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if "web_app" in ctx.facts or "web_port" not in ctx.facts:
            return None
        if self._attempts >= 2:
            return None
        self._attempts += 1
        base = ctx.fact("base_url") or f"http://{ctx.target}/"
        return {"tool": "curl", "target": base, "params": {"url": base}}

    def observe(self, ctx: Context, result: Result) -> None:
        if result.status != "success":
            ctx.set_fact("web_error", result.summary, source=self.name)
            return
        log_file = result.data.get("log_file")
        text = Path(log_file).read_text(errors="replace") if log_file and Path(log_file).exists() else ""
        low = text.lower()
        if "dvwa" in low or "damn vulnerable web application" in low:
            app = "dvwa"
        elif "wordpress" in low:
            app = "wordpress"
        elif "joomla" in low:
            app = "joomla"
        elif "<html" in low:
            app = "unknown-web"
        else:
            app = "unknown"
        title = re.search(r"(?is)<title>(.*?)</title>", text)
        ctx.set_fact("web_app", app, source=self.name)
        ctx.set_fact("web_title", title.group(1).strip() if title else "", source=self.name)

    def done(self, ctx: Context) -> bool:
        return "web_app" in ctx.facts or "web_port" not in ctx.facts or self._attempts >= 2
