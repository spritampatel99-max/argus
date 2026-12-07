#!/usr/bin/env python3
"""
Desktop browser: real GUI typing/clicking inside a Chromium window.

Selenium's renderer is unreliable on some hosts, but the desktop is real:
launch Chromium as a normal X11 window and drive the focused window with
xdotool (type, key, click). Screenshots via ImageMagick.

Security model: launch/screenshot/read are free; typing, keys and clicks
need approval (they affect the live desktop).
"""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Optional

from .evidence import EvidenceStore
from .protocol import Result, Task
from .safety import requires_approval, safe_slug


class DesktopBrowser:
    def __init__(self, store: EvidenceStore, approved: bool = False, profile_dir: Optional[Path] = None):
        self.store = store
        self.approved = approved
        self.profile_dir = Path(profile_dir) if profile_dir else store.base_dir / "desktop_browser_profile"
        self._proc: Optional[subprocess.Popen] = None
        self._window_id: Optional[str] = None

    # ---------------------------------------------------------------- helpers
    def _task(self, action: str, target: str = "", params=None) -> Task:
        task = Task.new(action=action, target=target, params=params or {})
        self.store.save_task(task)
        return task

    def _finish(self, result: Result) -> Result:
        self.store.save_result(result)
        return result

    def _guard(self, task: Task, approved: bool) -> Optional[Result]:
        if requires_approval(task.action) and not (approved or self.approved):
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required: {task.action} ({task.target or 'desktop'})",
                    data={"requires_approval": True},
                )
            )
        return None

    @staticmethod
    def _chromium() -> Optional[str]:
        for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
            p = shutil.which(name)
            if p:
                return p
        return None

    def _find_window(self) -> Optional[str]:
        for args in (["--onlyvisible", "--class", "chromium"], ["--onlyvisible", "--name", "Chromium"], ["--onlyvisible", "--class", "Chromium"]):
            proc = subprocess.run(["xdotool", "search"] + args, capture_output=True, text=True, timeout=10)
            ids = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            if ids:
                return ids[-1]
        return None

    def _activate(self) -> bool:
        self._window_id = self._find_window()
        if not self._window_id:
            return False
        subprocess.run(["xdotool", "windowactivate", "--sync", self._window_id], capture_output=True, timeout=10)
        return True

    # ----------------------------------------------------------------- actions
    def open(self, url: str = "about:blank") -> Result:
        task = self._task("desktop_browser_open", url, {"url": url})
        binary = self._chromium()
        if not binary:
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No chromium binary found."))
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self._proc = subprocess.Popen(
            [binary, "--no-sandbox", "--disable-gpu", f"--user-data-dir={self.profile_dir}", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            time.sleep(0.5)
            if self._activate():
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Chromium window open ({url}), window id {self._window_id}.")
                )
        return self._finish(Result(task_id=task.task_id, status="failed", summary="Chromium did not open a window."))

    def type_text(self, text: str, approved: bool = False) -> Result:
        task = self._task("desktop_type", "browser", {"chars": len(text)})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        if not self._activate():
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No browser window to type into."))
        proc = subprocess.run(["xdotool", "type", "--clearmodifiers", "--delay", "25", text], capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Typed {len(text)} chars into the browser window."))
        return self._finish(Result(task_id=task.task_id, status="failed", summary=f"xdotool type failed: {proc.stderr.strip()}"))

    def key(self, keys: str, approved: bool = False) -> Result:
        task = self._task("desktop_key", keys, {"keys": keys})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        if not self._activate():
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No browser window for key press."))
        proc = subprocess.run(["xdotool", "key", "--clearmodifiers", keys], capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Pressed {keys}."))
        return self._finish(Result(task_id=task.task_id, status="failed", summary=f"xdotool key failed: {proc.stderr.strip()}"))

    def click(self, x: int, y: int, approved: bool = False) -> Result:
        task = self._task("desktop_click", f"{x},{y}", {"x": x, "y": y})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        proc = subprocess.run(["xdotool", "mousemove", str(x), str(y), "click", "1"], capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Clicked ({x},{y})."))
        return self._finish(Result(task_id=task.task_id, status="failed", summary=f"xdotool click failed: {proc.stderr.strip()}"))

    def screenshot(self, label: str = "desktop_browser") -> Result:
        task = self._task("desktop_screenshot", label)
        out = self.store.screenshot_path(safe_slug(label))
        if not shutil.which("import"):
            return self._finish(Result(task_id=task.task_id, status="failed", summary="ImageMagick import not found."))
        proc = subprocess.run(["import", "-window", "root", str(out)], capture_output=True, text=True, timeout=30)
        if proc.returncode == 0 and out.exists():
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Screenshot: {out}", evidence_files=[str(out)]))
        return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Screenshot failed: {proc.stderr.strip()}"))

    def window_title(self) -> Result:
        task = self._task("desktop_window_title", "browser")
        if not self._activate():
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No browser window."))
        proc = subprocess.run(["xdotool", "getwindowname", self._window_id or ""], capture_output=True, text=True, timeout=10)
        return self._finish(Result(task_id=task.task_id, status="success", summary=f"Window title: {proc.stdout.strip()}", data={"title": proc.stdout.strip()}))

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=10)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
