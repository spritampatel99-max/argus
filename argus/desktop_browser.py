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
from typing import Optional

from .evidence import EvidenceStore
from .protocol import Result, Task
from .safety import requires_approval, safe_slug


def _sandbox_args() -> list:
    """--no-sandbox only when root (can't sandbox) or explicitly opted in."""
    import os as _os
    if _os.environ.get("ARGUS_BROWSER_NO_SANDBOX") == "1":
        return ["--no-sandbox"]
    if hasattr(_os, "geteuid") and _os.geteuid() == 0:
        return ["--no-sandbox"]
    return []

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
        # Only ever drive the window this process created (open() sets it);
        # never fall back to some other Chromium window on the desktop.
        return self._window_id

    @staticmethod
    def _chromium_ids() -> set:
        ids: set = set()
        if not shutil.which("xdotool"):
            return ids
        for args in (["--onlyvisible", "--class", "chromium"], ["--onlyvisible", "--name", "Chromium"]):
            try:
                proc = subprocess.run(["xdotool", "search"] + args, capture_output=True, text=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                continue
            ids |= {line.strip() for line in proc.stdout.splitlines() if line.strip()}
        return ids

    def _newest_chromium_window(self) -> Optional[str]:
        ids = self._chromium_ids()
        # Window ids are numeric strings: lexicographic sort picks "999" > "1000".
        return sorted(ids, key=lambda x: int(x) if str(x).isdigit() else -1)[-1] if ids else None

    def _activate(self) -> bool:
        self._window_id = self._find_window()
        if not self._window_id:
            return False
        for _ in range(5):
            subprocess.run(["xdotool", "windowactivate", "--sync", self._window_id], capture_output=True, timeout=10)
            subprocess.run(["xdotool", "windowraise", self._window_id], capture_output=True, timeout=10)
            subprocess.run(["xdotool", "windowfocus", self._window_id], capture_output=True, timeout=10)
            time.sleep(0.3)
            focus = subprocess.run(["xdotool", "getwindowfocus"], capture_output=True, text=True, timeout=5).stdout.strip()
            if focus == self._window_id:
                return True
        return False

    # ----------------------------------------------------------------- actions
    def open(self, url: str = "about:blank") -> Result:
        task = self._task("desktop_browser_open", url, {"url": url})
        if str(url).startswith("-") or not (str(url).startswith(("http://", "https://")) or url == "about:blank"):
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Refused URL (http/https/about:blank only, no leading '-'): {url!r}"))
        if not shutil.which("xdotool"):
            return self._finish(Result(task_id=task.task_id, status="failed", summary="xdotool not found; install it for desktop browser control."))
        binary = self._chromium()
        if not binary:
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No chromium binary found."))
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        before = self._chromium_ids()
        self._proc = subprocess.Popen(
            [binary, *_sandbox_args(), "--disable-gpu", f"--user-data-dir={self.profile_dir}", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Only ever drive the window this process just created.
        for _ in range(40):
            time.sleep(0.5)
            new_ids = self._chromium_ids() - before
            if new_ids:
                self._window_id = sorted(new_ids, key=lambda x: int(x) if str(x).isdigit() else -1)[-1]
                subprocess.run(["xdotool", "windowactivate", "--sync", self._window_id], capture_output=True, timeout=10)
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Chromium window open ({url}), window id {self._window_id}.")
                )
        return self._finish(Result(task_id=task.task_id, status="failed", summary="Chromium did not open a new window."))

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
        if not self._activate():
            return self._finish(Result(task_id=task.task_id, status="failed", summary="Could not focus the Argus browser window; refusing to click."))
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
        if not self._window_id:
            return self._finish(Result(task_id=task.task_id, status="failed", summary="No browser window."))
        # Read-only: query the known window WITHOUT activating/focusing it.
        proc = subprocess.run(["xdotool", "getwindowname", self._window_id or ""], capture_output=True, text=True, timeout=10)
        return self._finish(Result(task_id=task.task_id, status="success", summary=f"Window title: {proc.stdout.strip()}", data={"title": proc.stdout.strip()}))

    # ------------------------------------------------- full-device control
    APP_COMMANDS = {
        "chromium": ["chromium"],
        "browser": ["chromium"],
        "burpsuite": ["java", "-jar", str(Path.home() / "Burpsuite-Professional-Updated" / "burpsuite_pro_v2025.8.1.jar")],
        "wireshark": ["wireshark"],
        "zenmap": ["zenmap"],
        "terminal": ["qterminal"],
        "files": ["thunar"],
        "flameshot": ["flameshot"],
    }

    def open_app(self, app: str, approved: bool = False) -> Result:
        task = self._task("desktop_open_app", app, {"app": app})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        cmd = self.APP_COMMANDS.get(app.lower())
        if not cmd:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Unknown app: {app}. Known: {sorted(self.APP_COMMANDS)}"))
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return self._finish(
                Result(task_id=task.task_id, status="success", summary=f"Launched {app} (pid {proc.pid}).", data={"pid": proc.pid})
            )
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Launch failed: {e}"))

    def flameshot(self, label: str = "flameshot") -> Result:
        task = self._task("desktop_flameshot", label)
        out = self.store.screenshot_path(safe_slug(label))
        if not shutil.which("flameshot"):
            return self._finish(Result(task_id=task.task_id, status="failed", summary="flameshot not installed."))
        try:
            proc = subprocess.run(["flameshot", "full", "--path", str(out)], capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            return self._finish(
                Result(task_id=task.task_id, status="failed", summary="Flameshot timed out (needs a tray/session; use 'import' screenshots instead).")
            )
        if out.exists():
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Flameshot capture: {out}", evidence_files=[str(out)]))
        return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Flameshot failed: {proc.stderr.strip()}"))

    def list_windows(self) -> Result:
        task = self._task("desktop_list_windows", "desktop")
        proc = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", ""], capture_output=True, text=True, timeout=10)
        windows = []
        for wid in [w for w in proc.stdout.splitlines() if w.strip()]:
            name = subprocess.run(["xdotool", "getwindowname", wid], capture_output=True, text=True, timeout=5).stdout.strip()
            if name:
                windows.append({"id": wid, "title": name})
        return self._finish(Result(task_id=task.task_id, status="success", summary=f"{len(windows)} windows: " + ", ".join(w["title"][:40] for w in windows[:8]), data={"windows": windows}))

    def focus_window(self, name: str, approved: bool = False) -> Result:
        task = self._task("desktop_focus_window", name)
        blocked = self._guard(task, approved)  # desktop_focus_window is destructive-gated
        if blocked:
            return blocked
        proc = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", name], capture_output=True, text=True, timeout=10)
        ids = [i for i in proc.stdout.splitlines() if i.strip()]
        if not ids:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"No window matching {name!r}."))
        subprocess.run(["xdotool", "windowactivate", "--sync", ids[-1]], capture_output=True, timeout=10)
        return self._finish(Result(task_id=task.task_id, status="success", summary=f"Focused window {ids[-1]} ({name})."))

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
