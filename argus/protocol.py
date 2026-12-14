#!/usr/bin/env python3
"""
Protocol definitions for Argus Brain <-> GUI Agent communication.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Task:
    task_id: str
    action: str
    target: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = False
    created_at: str = field(default_factory=lambda: _now())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Task":
        return Task(
            task_id=data["task_id"],
            action=data["action"],
            target=data.get("target", ""),
            params=data.get("params", {}),
            requires_approval=data.get("requires_approval", False),
            created_at=data.get("created_at", _now()),
        )

    @staticmethod
    def from_json(s: str) -> "Task":
        return Task.from_dict(json.loads(s))

    @staticmethod
    def new(action: str, target: str = "", params: Optional[Dict[str, Any]] = None, requires_approval: bool = False) -> "Task":
        return Task(
            task_id=str(uuid.uuid4()),
            action=action,
            target=target,
            params=params or {},
            requires_approval=requires_approval,
        )


@dataclass
class Result:
    task_id: str
    status: str  # success | failed | needs_human | needs_approval
    summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    evidence_files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Result":
        return Result(
            task_id=data["task_id"],
            status=data.get("status", "failed"),
            summary=data.get("summary", ""),
            data=data.get("data", {}),
            evidence_files=data.get("evidence_files", []),
        )

    @staticmethod
    def from_json(s: str) -> "Result":
        return Result.from_dict(json.loads(s))
