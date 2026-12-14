#!/usr/bin/env python3
"""
Brain: allow-listed CLI runner for Argus.

Every action is recorded as a Task in ``evidence/tasks/queue`` and a Result in
``evidence/tasks/results`` so runs are reproducible and auditable.
"""
from __future__ import annotations

import subprocess
from typing import Any, Dict, List, Optional

from .evidence import EvidenceStore
from .protocol import Result, Task

_MAX_TIMEOUT = 600
_MAX_OUTPUT = 1_000_000


def _check_target(value: str) -> str:
    text = str(value or "").strip()
    if not text or text.startswith("-") or any(ord(c) < 32 for c in text):
        raise ValueError(f"unsafe target refused (empty/leading '-' /control chars): {value!r}")
    return text


def _kill_group(proc: "subprocess.Popen[str]") -> None:
    try:
        import os as _os
        import signal as _signal
        if hasattr(_os, "killpg"):
            _os.killpg(_os.getpgid(proc.pid), _signal.SIGKILL)
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _redact_cmd(cmd: List[str]) -> List[str]:
    out: List[str] = []
    hide_next = False
    for tok in cmd:
        text = str(tok)
        low = text.lower()
        if hide_next:
            out.append("***redacted***")
            hide_next = False
            continue
        if any(k in low for k in ("password", "passwd", "apikey", "api-key", "token", "secret")):
            if "=" in text:
                out.append(text.split("=", 1)[0] + "=***redacted***")
            else:
                out.append("***redacted***")
                if low in {"-p", "-password", "--password"}:
                    hide_next = True
            continue
        if low in {"-p"}:
            hide_next = True
        out.append(text)
    return out


APPROVAL_REQUIRED_ACTIONS = {"sqlmap", "hydra", "msf", "msfvenom", "linpeas", "winpeas"}


class Brain:
    def __init__(self, store: EvidenceStore, approved: bool = False):
        self.store = store
        self.approved = approved

    @staticmethod
    def _log_name(action: str, target: str) -> str:
        raw = f"{action}_{target}" if target else action
        return raw.replace("://", "_").replace("/", "_").replace(" ", "_")

    def _finish(self, result: Result) -> Result:
        self.store.save_result(result)
        return result

    def run_command(
        self,
        cmd: List[str],
        action: str,
        target: str = "",
        params: Optional[Dict[str, Any]] = None,
        timeout: int = 120,
    ) -> Result:
        timeout = max(1, min(int(timeout or 120), _MAX_TIMEOUT))
        # Reject option-injection in any argv element that is a bare target/url
        # (values consumed as an option's argument, e.g. after -u/-w, are safe).
        task = Task.new(action=action, target=target, params=params or {})
        self.store.save_task(task)

        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                stdout, stderr = proc.communicate()
                out = ((stdout or "") + (stderr or ""))[:_MAX_OUTPUT]
                log_path = self.store.save_log(self._log_name(action, target), out)
                return self._finish(Result(task_id=task.task_id, status="failed",
                    summary=f"Timeout for: {action}", data={"timeout": True, "command": _redact_cmd(cmd), "log_file": str(log_path)}, evidence_files=[str(log_path)]))
            out = ((stdout or "") + (stderr or ""))[:_MAX_OUTPUT]
            log_path = self.store.save_log(self._log_name(action, target), out)
            status = "success" if proc.returncode == 0 else "failed"
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status=status,
                    summary=f"{action} exit={proc.returncode}",
                    data={
                        "command": _redact_cmd(cmd),
                        "returncode": proc.returncode,
                        "log_file": str(log_path),
                    },
                    evidence_files=[str(log_path)],
                )
            )
        except FileNotFoundError:
            return self._finish(
                Result(task_id=task.task_id, status="failed", summary=f"Tool not found for: {action}")
            )
        except subprocess.TimeoutExpired:
            return self._finish(
                Result(task_id=task.task_id, status="failed", summary=f"Timeout for: {action}")
            )

    def ping(self, target: str) -> Result:
        return self.run_command(["ping", "-c", "2", "--", _check_target(target)], "ping", target)

    def nmap(self, target: str) -> Result:
        return self.run_command(
            ["nmap", "-sV", "--top-ports", "100", "--", _check_target(target)], "nmap", target
        )

    def curl_url(self, url: str) -> Result:
        return self.run_command(["curl", "-sL", "--max-time", "30", "--", _check_target(url)], "curl", url, {"url": url})

    def ffuf(self, url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> Result:
        _check_target(url)
        if str(wordlist).startswith("-"):
            raise ValueError("unsafe wordlist path refused")
        return self.run_command(
            ["ffuf", "-u", url, "-w", wordlist, "-s"],
            "ffuf",
            url,
            {"url": url, "wordlist": wordlist},
        )

    def sqlmap(self, url: str) -> Result:
        if not self.approved:
            task = Task.new(action="sqlmap", target=url, params={"url": url}, requires_approval=True)
            self.store.save_task(task)
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required: sqlmap against {url}",
                    data={"requires_approval": True},
                )
            )
        return self.run_command(
            ["sqlmap", "-u", url, "--batch"], "sqlmap", url, {"url": url}
        )

    def hydra(self, target: str, service: str = "ssh") -> Result:
        if not self.approved:
            task = Task.new(
                action="hydra",
                target=target,
                params={"service": service},
                requires_approval=True,
            )
            self.store.save_task(task)
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required: hydra {service} against {target}",
                    data={"requires_approval": True},
                )
            )
        task = Task.new(action="hydra", target=target, params={"service": service})
        self.store.save_task(task)
        return self._finish(
            Result(
                task_id=task.task_id,
                status="failed",
                summary="hydra command template not configured; provide explicit params in implementation.",
            )
        )

    def dispatch(self, action: str, target: str, params: Dict[str, Any]) -> Result:
        if action in APPROVAL_REQUIRED_ACTIONS and not self.approved:
            task = Task.new(action=action, target=target, params=params, requires_approval=True)
            self.store.save_task(task)
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status="needs_approval",
                    summary=f"APPROVE required before running: {action}",
                    data={"requires_approval": True},
                )
            )

        if action == "ping":
            return self.ping(target)
        if action == "nmap":
            return self.nmap(target)
        if action == "curl":
            return self.curl_url(params.get("url", target))
        if action == "ffuf":
            return self.ffuf(
                params.get("url", target),
                params.get("wordlist", "/usr/share/wordlists/dirb/common.txt"),
            )
        if action == "sqlmap":
            return self.sqlmap(params.get("url", target))
        if action == "hydra":
            return self.hydra(target, params.get("service", "ssh"))
        task = Task.new(action=action, target=target, params=params)
        self.store.save_task(task)
        return self._finish(
            Result(task_id=task.task_id, status="failed", summary=f"Unknown action: {action}")
        )
