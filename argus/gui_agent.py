#!/usr/bin/env python3
"""
GUI Agent: screenshots, browser capture, and approval-gated input.

Security model:
- ``screenshot`` / ``browser_screenshot`` / ``ocr`` are read-only and run freely.
- ``click`` / ``type_text`` are blocked unless the caller explicitly approves.
"""
from __future__ import annotations

import html
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .evidence import EvidenceStore
from .protocol import Result, Task


def _sandbox_args() -> list:
    """--no-sandbox only when root (can't sandbox) or explicitly opted in."""
    import os as _os
    if _os.environ.get("ARGUS_BROWSER_NO_SANDBOX") == "1":
        return ["--no-sandbox"]
    if hasattr(_os, "geteuid") and _os.geteuid() == 0:
        return ["--no-sandbox"]
    return []

class GuiAgent:
    def __init__(self, store: EvidenceStore, approved: bool = False):
        self.store = store
        self.approved = approved

    def _finish(self, result: Result) -> Result:
        self.store.save_result(result)
        return result

    def _task(self, action: str, target: str = "", params: Optional[Dict[str, Any]] = None) -> Task:
        task = Task.new(action=action, target=target, params=params or {})
        self.store.save_task(task)
        return task

    # ------------------------------------------------------------------ capture
    def screenshot(self, label: str = "desktop") -> Result:
        task = self._task("screenshot", label)
        out_path = self.store.screenshot_path(label)

        candidates: List[List[str]] = []
        if shutil.which("scrot"):
            candidates.append(["scrot", str(out_path)])
        if shutil.which("gnome-screenshot"):
            candidates.append(["gnome-screenshot", "-f", str(out_path)])
        if shutil.which("import"):
            candidates.append(["import", "-window", "root", str(out_path)])

        if not candidates:
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="failed",
                    summary="No screenshot tool found (install scrot, gnome-screenshot, or imagemagick).",
                )
            )

        errors = []
        for cmd in candidates:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except Exception as e:  # pragma: no cover - environment dependent
                errors.append(f"{cmd[0]}: {e}")
                continue
            if proc.returncode == 0 and out_path.exists():
                return self._finish(
                    Result(
                        task_id=task.task_id,
                        status="success",
                        summary=f"Screenshot captured with {Path(cmd[0]).name}.",
                        data={"tool": Path(cmd[0]).name},
                        evidence_files=[str(out_path)],
                    )
                )
            errors.append(f"{cmd[0]}: {proc.stderr.strip() or proc.returncode}")
            out_path.unlink(missing_ok=True)

        return self._finish(
            Result(
                task_id=task.task_id,
                status="failed",
                summary="Screenshot commands failed. If headless, set DISPLAY or use browser capture instead.",
                data={"errors": errors},
            )
        )

    @staticmethod
    def _chromium_binary() -> Optional[str]:
        for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
            path = shutil.which(name)
            if path:
                return path
        return None

    @staticmethod
    def _html_to_text(raw: str) -> str:
        raw = re.sub(r"(?is)<(script|style|noscript).*?</\1>", " ", raw)
        raw = re.sub(r"(?s)<[^>]+>", " ", raw)
        return re.sub(r"\s+", " ", html.unescape(raw)).strip()

    def _browser_playwright(self, url: str, out_path: Path) -> str:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 1024})
                page.goto(url, timeout=30000)
                page.screenshot(path=str(out_path), full_page=True)
                return page.inner_text("body")
            finally:
                browser.close()

    def _browser_chromium(self, url: str, out_path: Path) -> str:
        binary = self._chromium_binary()
        if not binary:
            raise RuntimeError("no chromium binary found")

        base = [
            binary,
            "--headless=new",
            *_sandbox_args(),
            "--disable-gpu",
            "--hide-scrollbars",
            "--window-size=1280,2000",
        ]
        shot = subprocess.run(
            base + [f"--screenshot={out_path}", url],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if shot.returncode != 0 or not out_path.exists():
            raise RuntimeError((shot.stderr or shot.stdout).strip() or "chromium screenshot failed")

        dom = subprocess.run(base + ["--dump-dom", url], capture_output=True, text=True, timeout=60)
        return self._html_to_text(dom.stdout or "")

    def browser_screenshot(self, url: str, label: Optional[str] = None) -> Result:
        task = self._task("browser_screenshot", url, {"url": url})
        slug = url.replace("://", "_").replace("/", "_")[:60]
        out_path = self.store.screenshot_path(label or f"browser_{slug}")

        errors = []
        text = ""
        engine = "chromium"
        try:
            text = self._browser_chromium(url, out_path)
        except Exception as e:
            errors.append(f"chromium: {e}")
            engine = "playwright"
            try:
                text = self._browser_playwright(url, out_path)
            except Exception as e2:
                errors.append(f"playwright: {e2}")
                return self._finish(
                    Result(
                        task_id=task.task_id,
                        status="failed",
                        summary=f"Browser screenshot failed: {errors[-1]}",
                        data={"errors": errors},
                    )
                )

        text_log = self.store.save_log(f"browser_{slug}", text)
        return self._finish(
            Result(
                task_id=task.task_id,
                status="success",
                summary=f"Browser capture for {url} via {engine} ({len(text)} chars of text).",
                data={"url": url, "engine": engine, "text": text[:4000], "text_file": str(text_log)},
                evidence_files=[str(out_path), str(text_log)],
            )
        )

    def ocr(self, image_path: str) -> Result:
        task = self._task("ocr", image_path)
        try:
            import pytesseract
            from PIL import Image
        except Exception:
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="failed",
                    summary="pytesseract/Pillow not installed; review the image manually.",
                    evidence_files=[image_path],
                )
            )
        try:
            text = pytesseract.image_to_string(Image.open(image_path))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"OCR failed: {e}"))
        text_log = self.store.save_log("ocr", text)
        return self._finish(
            Result(
                task_id=task.task_id,
                status="success",
                summary=f"OCR extracted {len(text)} chars.",
                data={"text": text[:4000], "text_file": str(text_log)},
                evidence_files=[image_path, str(text_log)],
            )
        )

    # ------------------------------------------------------- approval-gated input
    def _input_guard(self, task: Task, approved: bool) -> Optional[Result]:
        if not (approved or self.approved):
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required: {task.action} ({task.target or 'desktop'})",
                    data={"requires_approval": True},
                )
            )
        return None

    def click(self, x: int, y: int, approved: bool = False) -> Result:
        task = self._task("click", f"{x},{y}", {"x": x, "y": y})
        blocked = self._input_guard(task, approved)
        if blocked:
            return blocked
        try:
            import pyautogui
        except Exception:
            pyautogui = None
        if pyautogui is not None:
            try:
                pyautogui.click(x, y)
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Clicked ({x}, {y}) with pyautogui.")
                )
            except Exception as e:
                return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Click failed: {e}"))
        if shutil.which("xdotool"):
            proc = subprocess.run(["xdotool", "mousemove", str(x), str(y), "click", "1"], capture_output=True, text=True, timeout=15)
            if proc.returncode == 0:
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Clicked ({x}, {y}) with xdotool.")
                )
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"xdotool click failed: {proc.stderr.strip()}"))
        return self._finish(
            Result(task_id=task.task_id, status="failed", summary="No click backend (install pyautogui or xdotool).")
        )

    def type_text(self, text: str, approved: bool = False) -> Result:
        task = self._task("type", "desktop", {"chars": len(text)})
        blocked = self._input_guard(task, approved)
        if blocked:
            return blocked
        try:
            import pyautogui
        except Exception:
            pyautogui = None
        if pyautogui is not None:
            try:
                pyautogui.write(text)
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Typed {len(text)} chars with pyautogui.")
                )
            except Exception as e:
                return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Type failed: {e}"))
        if shutil.which("xdotool"):
            proc = subprocess.run(["xdotool", "type", "--clearmodifiers", "--delay", "20", text], capture_output=True, text=True, timeout=30)
            if proc.returncode == 0:
                return self._finish(
                    Result(task_id=task.task_id, status="success", summary=f"Typed {len(text)} chars with xdotool.")
                )
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"xdotool type failed: {proc.stderr.strip()}"))
        return self._finish(
            Result(task_id=task.task_id, status="failed", summary="No type backend (install pyautogui or xdotool).")
        )
