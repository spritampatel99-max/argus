#!/usr/bin/env python3
"""
Task tree: the planner's explicit working memory (PentestGPT's PTT idea).

Every proposal becomes a node with a status; the tree is rendered into the
report so an engagement's progress (and blockers) are auditable at a glance.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

STATUSES = ("open", "active", "solved", "blocked")


@dataclass
class TaskNode:
    node_id: str
    title: str
    parent: Optional[str] = None
    status: str = "open"
    notes: str = ""


class TaskTree:
    def __init__(self):
        self.nodes: Dict[str, TaskNode] = {}

    def add(self, node_id: str, title: str, parent: Optional[str] = None) -> TaskNode:
        node = self.nodes.get(node_id) or TaskNode(node_id=node_id, title=title, parent=parent)
        node.title = title
        if parent:
            node.parent = parent
        self.nodes[node_id] = node
        return node

    def set_status(self, node_id: str, status: str, notes: str = "") -> None:
        if status not in STATUSES:
            raise ValueError(f"bad status: {status}")
        node = self.nodes.get(node_id)
        if node is None:
            node = self.add(node_id, node_id)
        node.status = status
        node.notes = notes[:500]  # always assign: "" clears stale blocker notes

    def get(self, node_id: str) -> Optional[TaskNode]:
        return self.nodes.get(node_id)

    def by_status(self, status: str) -> List[TaskNode]:
        return [n for n in self.nodes.values() if n.status == status]

    def render(self) -> str:
        lines = ["## Task tree", ""]
        roots = [n for n in self.nodes.values() if not n.parent or n.parent not in self.nodes]
        def walk(node: TaskNode, depth: int) -> None:
            mark = {"open": " ", "active": "~", "solved": "x", "blocked": "!"}.get(node.status, "?")
            lines.append(f"{'  ' * depth}- [{mark}] {node.title} ({node.status})" + (f" - {node.notes}" if node.notes else ""))
            for child in self.nodes.values():
                if child.parent == node.node_id:
                    walk(child, depth + 1)
        for r in roots:
            walk(r, 0)
        return "\n".join(lines)

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {s: 0 for s in STATUSES}
        for n in self.nodes.values():
            counts[n.status] = counts.get(n.status, 0) + 1
        return counts
