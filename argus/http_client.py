#!/usr/bin/env python3
"""
HTTP session: reliable "hands" for web work without a browser.

Keeps cookies across requests (so a login persists), records every request as
Task/Result evidence, and is the backend the DVWA-style skills run on.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from .evidence import EvidenceStore
from .protocol import Result, Task
from .safety import requires_approval, safe_slug


class HttpSession:
    def __init__(self, store: EvidenceStore, approved: bool = False, timeout: int = 20):
        import requests

        self.store = store
        self.approved = approved
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "Argus/2.0 (pentest-argus)"})

    # ---------------------------------------------------------------- helpers
    def _task(self, action: str, target: str, params: Optional[Dict[str, Any]] = None) -> Task:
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
                    summary=f"APPROVE required: {task.action} ({task.target})",
                    data={"requires_approval": True},
                )
            )
        return None

    _MAX_BODY = 1_000_000
    _SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization"}

    def _record(self, task: Task, resp, extra: Optional[Dict[str, Any]] = None) -> Result:
        # Stream with a byte cap when possible so a slow/huge body cannot OOM.
        text = ""
        try:
            if hasattr(resp, "iter_content"):
                chunks = []
                total = 0
                for chunk in resp.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8", "replace")
                    total += len(chunk)
                    chunks.append(chunk[: self._MAX_BODY - sum(len(c) for c in chunks)] if total > self._MAX_BODY else chunk)
                    if total >= self._MAX_BODY:
                        break
                text = b"".join(chunks).decode("utf-8", "replace")
            else:
                text = (resp.text or "")[: self._MAX_BODY]
        except Exception:
            text = (getattr(resp, "text", "") or "")[: self._MAX_BODY]
        log = self.store.save_log(f"http_{safe_slug(resp.url)}", text)
        headers = {k: "***redacted***" if k.lower() in self._SECRET_HEADERS else v for k, v in dict(resp.headers).items()}
        data = {
            "url": resp.url,
            "status_code": resp.status_code,
            "text": text[:8000],
            "text_file": str(log),
            "headers": headers,
        }
        if extra:
            data.update(extra)
        status = "success" if int(resp.status_code) < 400 else "failed"
        return self._finish(
            Result(
                task_id=task.task_id,
                status=status,
                summary=f"HTTP {resp.status_code} {resp.url} ({len(text)} chars)",
                data=data,
                evidence_files=[str(log)],
            )
        )

    # ----------------------------------------------------------------- actions
    def get(self, url: str, headers: Optional[Dict[str, str]] = None, allow_redirects: bool = True) -> Result:
        task = self._task("http_get", url, {"url": url})
        try:
            resp = self._session.get(url, timeout=self.timeout, allow_redirects=allow_redirects, headers=headers or {}, stream=True)
            return self._record(task, resp)
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"GET failed: {e}"))

    def post(self, url: str, data: Optional[Dict[str, Any]] = None, approved: bool = False,
             json_body: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None) -> Result:
        data = data or {}
        task = self._task("http_post", url, {"url": url, "keys": sorted(data),
                                             "json_keys": sorted(json_body) if isinstance(json_body, dict) else []})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        try:
            if isinstance(json_body, dict):
                resp = self._session.post(url, json=json_body, headers=headers or {},
                                          timeout=self.timeout, allow_redirects=True, stream=True)
            else:
                resp = self._session.post(url, data=data, headers=headers or {},
                                          timeout=self.timeout, allow_redirects=True, stream=True)
            return self._record(task, resp)
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"POST failed: {e}"))

    def upload(self, url: str, field: str, filename: str, content: bytes, content_type: str = "application/octet-stream", approved: bool = False) -> Result:
        task = self._task("http_upload", url, {"url": url, "field": field, "filename": filename})
        blocked = self._guard(task, approved)  # http_upload is destructive; post() already gated
        if blocked:
            return blocked
        try:
            files = {field: (filename, content, content_type)}
            resp = self._session.post(url, files=files, timeout=self.timeout, allow_redirects=True, stream=True)
            return self._record(task, resp, extra={"filename": filename, "field": field})
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Upload failed: {e}"))

    def set_cookie(self, name: str, value: str, domain: str = "", approved: bool = False) -> Result:
        task = self._task("http_cookie_set", domain or name, {"name": name})
        blocked = self._guard(task, approved)
        if blocked:
            return blocked
        try:
            if domain:
                self._session.cookies.set(name, value, domain=domain)
            else:
                self._session.cookies.set(name, value)
            return self._finish(Result(task_id=task.task_id, status="success", summary=f"Set cookie {name} (value redacted)"))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"Cookie set failed: {e}"))

    def cookies(self) -> Result:
        task = self._task("http_cookies", "")
        data = [{"name": c.name, "domain": c.domain, "value_redacted": True, "value_length": len(c.value or "")} for c in self._session.cookies]
        return self._finish(Result(task_id=task.task_id, status="success", summary=f"{len(data)} cookies", data={"cookies": data}))
