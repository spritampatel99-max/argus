#!/usr/bin/env python3
"""
SSH session: remote shell hands for lab machines (e.g. THM Linux PrivEsc Arena).

Uses sshpass when a password is configured, otherwise ssh with a key/agent.
Every command is recorded as Task/Result evidence.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from .evidence import EvidenceStore
from .protocol import Result, Task
from .safety import safe_slug


class SshSession:
    def __init__(
        self,
        store: EvidenceStore,
        host: str,
        user: str,
        password: Optional[str] = None,
        keyfile: Optional[str] = None,
        port: int = 22,
        timeout: int = 30,
        legacy_algorithms: bool = False,
    ):
        self.store = store
        self.host = host
        self.user = user
        self.password = password
        self.keyfile = keyfile
        self.port = port
        self.timeout = timeout
        self.legacy_algorithms = legacy_algorithms

    def _task(self, cmd: str) -> Task:
        task = Task.new("ssh_exec", self.host, {"cmd": cmd[:300]})
        self.store.save_task(task)
        return task

    def _finish(self, result: Result) -> Result:
        self.store.save_result(result)
        return result

    def _known_hosts(self) -> Path:
        path = self.store.base_dir / "known_hosts"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _base_cmd(self) -> Optional[List[str]]:
        ssh = [
            "ssh",
            # TOFU with a persistent, per-store known_hosts: first contact is
            # recorded (impersonation is detectable on later runs), unlike
            # StrictHostKeyChecking=no + /dev/null which forgets every host.
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"UserKnownHostsFile={self._known_hosts()}",
            "-o", "ConnectTimeout=10",
            "-p", str(self.port),
        ]
        if self.legacy_algorithms:
            # Legacy lab VMs (old THM/HTB boxes) only offer ssh-rsa/ssh-dss.
            # SHA1 KEX/MAC + RSA-SHA1 are a downgrade surface: opt-in only.
            ssh += [
                "-o", "HostKeyAlgorithms=+ssh-rsa",
                "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
                "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
                "-o", "MACs=+hmac-sha1",
            ]
        if self.keyfile:
            ssh += ["-i", self.keyfile]
        if self.password:
            if not shutil.which("sshpass"):
                return None
            # Password via environment (SSHPASS), never argv (visible in ps).
            return ["sshpass", "-e"] + ssh + [f"{self.user}@{self.host}"]
        return ssh + [f"{self.user}@{self.host}"]

    def exec(self, cmd: str, timeout: Optional[int] = None) -> Result:
        task = self._task(cmd)
        base = self._base_cmd()
        if base is None:
            return self._finish(Result(task_id=task.task_id, status="failed", summary="sshpass not installed for password SSH."))
        try:
            env = {**os.environ, "SSHPASS": self.password} if self.password else None
            proc = subprocess.run(base + [cmd], capture_output=True, text=True, timeout=timeout or self.timeout, env=env)
            out = (proc.stdout or "") + (proc.stderr or "")
            log = self.store.save_log(f"ssh_{safe_slug(cmd)}", out)
            status = "success" if proc.returncode == 0 else "failed"
            return self._finish(
                Result(
                    task_id=task.task_id,
                    status=status,
                    summary=f"ssh {self.user}@{self.host} exit={proc.returncode}: {cmd[:80]}",
                    data={"cmd": cmd, "returncode": proc.returncode, "log_file": str(log), "text": out[:8000]},
                    evidence_files=[str(log)],
                )
            )
        except subprocess.TimeoutExpired:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"SSH timeout: {cmd[:80]}"))
        except Exception as e:
            return self._finish(Result(task_id=task.task_id, status="failed", summary=f"SSH error: {e}"))
