#!/usr/bin/env python3
"""
Advisor skill: LLM-driven next-step selection.

Runs after the deterministic skills. Given the blackboard facts and recent
results, the LLM picks ONE read-only tool call from a restricted catalog and
explains why. Destructive tools are never offered to it - approvals stay with
the deterministic skills and the registry.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Optional

from ..llm import LLMClient
from ..planner import Context, Skill
from ..protocol import Result

READ_ONLY_TOOLS = {
    "curl": "fetch a URL over HTTP",
    "http_get": "HTTP GET with session cookies",
    "browser_text": "read the current browser page text",
    "browser_links": "list links and forms on the current page",
    "nmap": "port/service scan a host",
    "ffuf": "fuzz a URL template containing FUZZ",
}

SYSTEM_PROMPT = """You are Argus, an autonomous pentest agent working an authorized lab.
You get the current facts and recent action results. Choose exactly ONE next action
from the allowed tools, aimed at making progress (finding more surface or a flag).

Allowed tools: {tools}

Reply with ONLY a JSON object:
{{"tool": "<name>", "target": "<ip or url>", "params": {{}}, "why": "<one sentence>"}}
For ffuf, the target must contain FUZZ. Prefer http_get/browser_links for web apps."""


class LLMAdvisorSkill(Skill):
    name = "llm_advisor"
    description = "LLM picks the next read-only action from the blackboard."
    max_steps = 6

    def __init__(self, client: Optional[LLMClient] = None):
        self.client = client or LLMClient()
        self._asked = 0
        self._pending: Optional[Dict[str, Any]] = None
        self.advice: list = []

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if not self.client.available() or self._asked >= 6:
            return None
        if ctx.fact("flag") or ctx.fact("flags"):
            return None
        if self._pending is not None:
            return self._pending

        recent = [
            {"status": r.status, "summary": r.summary[:300]}
            for r in ctx.history[-6:]
        ]
        facts = {k: (str(v)[:400]) for k, v in ctx.facts.items() if not k.startswith("last_result:")}
        user = json.dumps({"target": ctx.target, "facts": facts, "recent": recent}, indent=2)
        try:
            decision = self.client.chat_json(
                [
                    {"role": "system", "content": SYSTEM_PROMPT.format(tools=json.dumps(READ_ONLY_TOOLS, indent=2))},
                    {"role": "user", "content": user},
                ]
            )
        except Exception as e:
            ctx.set_fact("llm_error", str(e)[:500], source=self.name)
            self._asked = 6
            return None

        # Validate LLM output types before any use (a non-dict / non-str tool
        # used to crash the planner loop), and rebuild params server-side:
        # the LLM may never aim a tool at a host other than this run's target
        # (prompt-injection via page content must not become SSRF).
        if not isinstance(decision, dict):
            ctx.set_fact("llm_rejected_tool", "non-dict decision", source=self.name)
            self._asked = 6
            return None
        tool = decision.get("tool")
        if not isinstance(tool, str) or tool not in READ_ONLY_TOOLS:
            ctx.set_fact("llm_rejected_tool", str(tool)[:100], source=self.name)
            self._asked = 6
            return None
        params = self._safe_params(tool, decision.get("params"), ctx)
        if params is None:
            ctx.set_fact("llm_rejected_tool", f"unsafe params for {tool}", source=self.name)
            self._asked = 6
            return None
        self._pending = {
            "tool": tool,
            "target": ctx.target,
            "params": params,
        }
        self.advice.append({"why": decision.get("why", ""), **self._pending})
        ctx.set_fact("llm_why", decision.get("why", ""), source=self.name)
        return self._pending

    @staticmethod
    def _safe_params(tool: str, raw: Any, ctx: Context) -> Optional[Dict[str, Any]]:
        """Rebuild advisor params from an allow-list; None = refuse."""
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            return None
        from urllib.parse import urlparse

        def _host(value: str) -> str:
            text = str(value or "")
            if "://" in text:
                return (urlparse(text).hostname or "").lower()
            return text.split("/")[0].split(":")[0].lower()

        ctx_host = _host(ctx.target)
        if tool in ("curl", "http_get", "ffuf"):
            url = raw.get("url")
            params: Dict[str, Any] = {}
            if url is not None:
                if not isinstance(url, str) or url.startswith("-"):
                    return None
                if _host(url) != ctx_host:
                    return None  # LLM may not redirect the tool off-target
                params["url"] = url
            if tool == "ffuf":
                effective = params.get("url", ctx.target)
                if "FUZZ" not in str(effective):
                    return None
                wordlist = raw.get("wordlist")
                if isinstance(wordlist, str) and not wordlist.startswith("-"):
                    params["wordlist"] = wordlist
            return params
        if tool == "browser_text":
            url = raw.get("url")
            if url is None:
                return {}
            if not isinstance(url, str) or _host(url) != ctx_host:
                return None
            return {"url": url}
        return {}  # browser_links / nmap: target only, no LLM params

    def observe(self, ctx: Context, result: Result) -> None:
        self._pending = None
        self._asked += 1
        ctx.set_fact(
            "llm_last_outcome",
            {"status": result.status, "summary": result.summary[:300]},
            source=self.name,
        )

    def done(self, ctx: Context) -> bool:
        return (not self.client.available()) or self._asked >= 6 or bool(ctx.fact("flag") or ctx.fact("flags"))
