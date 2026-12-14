#!/usr/bin/env python3
"""
Evidence store: logs, screenshots, findings.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .protocol import Result, Task
from .core import usb_guard

_SAFE_FILE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(value: str, limit: int = 80) -> str:
    cleaned = _SAFE_FILE.sub("_", str(value or "")).strip("._")
    return (cleaned or "item")[:limit]


class EvidenceStore:
    def __init__(self, base_dir: Optional[Path] = None):
        if base_dir is not None:
            self.base_dir = Path(base_dir)
            usb_guard.assert_host_write(self.base_dir)
        else:
            # Operational data always lives on the host, never on the toolkit USB.
            self.base_dir = usb_guard.host_data_root() / "evidence"
            usb_guard.assert_host_write(self.base_dir)
        self.screenshots_dir = self.base_dir / "screenshots"
        self.logs_dir = self.base_dir / "logs"
        self.tasks_dir = self.base_dir / "tasks"
        self.queue_dir = self.tasks_dir / "queue"
        self.results_dir = self.tasks_dir / "results"
        self.findings_path = self.base_dir / "findings.md"
        self._ensure_dirs()

    def _ensure_dirs(self):
        for d in [self.screenshots_dir, self.logs_dir, self.queue_dir, self.results_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def save_log(self, name: str, content: str) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        p = self.logs_dir / f"{ts}_{_safe_name(name)}.txt"
        p.write_text(content, encoding="utf-8", errors="replace")
        return p

    def screenshot_path(self, label: str) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return self.screenshots_dir / f"{ts}_{_safe_name(label)}.png"

    def add_finding(self, title: str, body: str):
        header = f"\n## {title}\n\n"
        entry = header + body.strip() + "\n"
        if not self.findings_path.exists():
            self.findings_path.write_text("# Argus Findings\n", encoding="utf-8")
        with open(self.findings_path, "a", encoding="utf-8") as f:
            f.write(entry)

    def save_task(self, task: Task) -> Path:
        """Persist a Task to the queue so a GUI agent (or the Brain) can pick it up."""
        p = self.queue_dir / f"{_safe_name(task.task_id)}.json"
        p.write_text(task.to_json(), encoding="utf-8")
        return p

    def save_result(self, result: Result) -> Path:
        """Persist a Result to the results folder for later review/reporting."""
        p = self.results_dir / f"{_safe_name(result.task_id)}.json"
        p.write_text(result.to_json(), encoding="utf-8")
        return p

    def list_evidence(self) -> List[str]:
        items = []
        for root in [self.screenshots_dir, self.logs_dir]:
            for p in sorted(root.glob("*")):
                items.append(str(p))
        return items