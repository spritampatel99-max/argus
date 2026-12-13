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

        tool = decision.get("tool")
        if tool not in READ_ONLY_TOOLS:
            ctx.set_fact("llm_rejected_tool", str(tool)[:100], source=self.name)
            self._asked = 6
            return None
        self._pending = {
            "tool": tool,
            "target": decision.get("target") or ctx.target,
            "params": decision.get("params") or {},
        }
        self.advice.append({"why": decision.get("why", ""), **self._pending})
        ctx.set_fact("llm_why", decision.get("why", ""), source=self.name)
        return self._pending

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
