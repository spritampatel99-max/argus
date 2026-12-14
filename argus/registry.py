#!/usr/bin/env python3
"""
Tool registry: the single dispatch table the planner acts through.

Every capability (CLI tool, browser action, GUI action) is registered as a
Tool with metadata. The planner never calls tools directly - it dispatches
through this registry, which enforces scope and approval centrally.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .protocol import Result
from .safety import requires_approval, scope_check

Handler = Callable[..., Result]


@dataclass
class Tool:
    name: str
    category: str  # cli | browser | gui | report
    description: str
    handler: Handler
    requires_approval: bool = False
    needs_target: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


class ToolRegistry:
    def __init__(self, approved: bool = False, scope_file=None):
        self._tools: Dict[str, Tool] = {}
        self.approved = approved
        self.scope_file = scope_file

    def register(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool registration: {tool.name} (refusing to silently overwrite)")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def names(self) -> List[str]:
        return sorted(self._tools)

    def describe(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": t.name,
                "category": t.category,
                "description": t.description,
                "requires_approval": t.requires_approval,
            }
            for t in sorted(self._tools.values(), key=lambda x: (x.category, x.name))
        ]

    def dispatch(self, name: str, target: str = "", params: Optional[Dict[str, Any]] = None) -> Result:
        params = params or {}
        tool = self._tools.get(name)
        if tool is None:
            return Result(task_id="", status="failed", summary=f"Unknown tool: {name}")

        # Scope-check the target AND every URL/host-bearing param actually used
        # by handlers (params["url"] etc.). Checking only `target` let an
        # in-scope target smuggle an out-of-scope URL to the handler.
        url_params = ("url", "href", "address", "host", "hostname", "endpoint")
        candidates = [target] if tool.needs_target else []
        for key in url_params:
            value = params.get(key)
            if isinstance(value, str) and value.strip():
                candidates.append(value)
        for candidate in candidates:
            text = str(candidate).strip()
            if text.startswith("-") or any(ord(c) < 32 for c in text):
                return Result(task_id="", status="needs_human",
                              summary=f"OUT OF SCOPE: unsafe target {candidate!r} (leading '-' / control chars refused)",
                              data={"out_of_scope": True})
            refusal = scope_check(text, self.scope_file)
            if refusal:
                return Result(task_id="", status="needs_human", summary=refusal, data={"out_of_scope": True})

        if (tool.requires_approval or requires_approval(name)) and not self.approved:
            return Result(
                task_id="",
                status="needs_approval",
                summary=f"APPROVE required: {name} against {target or 'desktop'}",
                data={"requires_approval": True},
            )

        try:
            return tool.handler(target=target, params=params)
        except Exception as e:  # pragma: no cover - defensive
            return Result(task_id="", status="failed", summary=f"{name} crashed: {e}")
