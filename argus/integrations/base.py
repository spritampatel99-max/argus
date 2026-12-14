#!/usr/bin/env python3
"""Base adapter contract for every Argus specialist integration.

Adapters are intentionally thin: they validate their own operation and target
type, build an argv array, run the upstream tool without a shell, and return
normalized findings plus raw artifacts.  Argus core owns scope, approvals,
evidence storage, correlation and reporting.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.models import (
    Confidence,
    FalsePositiveStatus,
    Finding,
    RiskLevel,
    Severity,
    TaskSpec,
    VerificationStatus,
    utcnow,
)
from ..core.store import AssessmentStore

_SECRET_ARG = re.compile(
    r"(?i)(api[-_]?key|apikey|token|secret|password|passwd|authorization|bearer|cookie)"
)


class IntegrationError(RuntimeError):
    """Base class for integration failures."""


class IntegrationNotAvailable(IntegrationError):
    """The upstream tool or a required dependency is missing."""


class IntegrationBlocked(IntegrationError):
    """The task is not permitted (bad operation, missing runtime prerequisite)."""


class IntegrationExecutionFailed(IntegrationError):
    """The upstream process failed in a way the adapter cannot recover from."""


@dataclass
class ProcessOutcome:
    argv: List[str]
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.timed_out and not self.cancelled and self.exit_code == 0


@dataclass
class RawArtifact:
    name: str
    content: str
    media_type: str = "application/json"
    suffix: str = "json"
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "media_type": self.media_type,
            "suffix": self.suffix,
            "source": self.source,
            "bytes": len(self.content.encode("utf-8", errors="replace")),
        }


@dataclass
class IntegrationResult:
    status: str = "completed"  # completed | failed | blocked | timeout | cancelled
    summary: str = ""
    findings: List[Finding] = field(default_factory=list)
    raw: List[RawArtifact] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    exit_code: Optional[int] = None
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "completed"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "raw": [a.to_dict() for a in self.raw],
            "metadata": self.metadata,
            "exit_code": self.exit_code,
            "error": self.error,
        }


def _kill_and_collect(process: subprocess.Popen) -> tuple[str, str]:
    """Kill the whole child process group and collect output without hanging.

    Tools such as SpiderFoot spawn helpers that can keep the stdout pipe open
    after the main process dies. A bare ``communicate()`` would then block
    forever, so the wait is bounded and the pipes are closed on failure.
    """
    killed = False
    try:
        if os.name == "nt":
            # Windows has no process groups; taskkill /T removes children that
            # would otherwise keep the inherited stdout pipe open.
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            killed = True
        else:
            getpgid = getattr(os, "getpgid", None)
            killpg = getattr(os, "killpg", None)
            if getpgid is not None and killpg is not None:
                killpg(getpgid(process.pid), getattr(signal, "SIGKILL", signal.SIGTERM))
                killed = True
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - platform specific
        pass
    if not killed:
        try:
            process.kill()
        except OSError:
            pass
    try:
        stdout, stderr = process.communicate(timeout=5)
        return stdout or "", stderr or ""
    except subprocess.TimeoutExpired:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        return "", ""


def redact_argv(argv: List[str]) -> List[str]:
    """Hide secret values in a command recorded for audit."""
    out: List[str] = []
    secret_next = False
    for item in argv:
        text = str(item)
        if secret_next:
            out.append("***redacted***")
            secret_next = False
            continue
        if _SECRET_ARG.search(text) and "=" not in text:
            if text.startswith("-"):
                out.append(text)
                secret_next = True
            elif ":" in text:
                out.append(text.split(":", 1)[0] + ": ***redacted***")
            else:
                out.append("***redacted***")
            continue
        if "=" in text and _SECRET_ARG.search(text.split("=", 1)[0]):
            key = text.split("=", 1)[0]
            out.append(f"{key}=***redacted***")
            continue
        out.append(text)
    return out


class BaseIntegration(ABC):
    name: str = ""
    display_name: str = ""
    role: str = ""
    upstream: str = ""
    license: str = ""
    tool: str = ""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        *,
        store: Optional[AssessmentStore] = None,
        runner: Optional[Any] = None,
    ):
        self.config: Dict[str, Any] = dict(config or {})
        self.store = store
        self._runner = runner  # test hook: callable(argv, timeout, cwd, env)
        self._active: Dict[str, subprocess.Popen] = {}
        self._cancel_requested: set = set()
        self._lock = threading.Lock()
        self._last_results: Dict[str, IntegrationResult] = {}

    # -- contract ------------------------------------------------------
    @abstractmethod
    def detect(self) -> Dict[str, Any]:
        """Check installation, version, runtime dependencies and readiness."""

    @abstractmethod
    def capabilities(self) -> Dict[str, Any]:
        """Describe supported operations, target types, risk and limitations."""

    @abstractmethod
    def execute(self, task: TaskSpec) -> IntegrationResult:
        """Execute an approved task and return normalized findings."""

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        if not isinstance(self.config, dict):
            errors.append("integration config must be a mapping")
        if not self.name:
            errors.append("adapter name is not defined")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    def health_check(self) -> Dict[str, Any]:
        detection = self.detect()
        config = self.validate_config()
        ready = bool(detection.get("ready")) and bool(config.get("valid"))
        return {
            "name": self.name,
            "ready": ready,
            "detection": detection,
            "config": config,
            "checked_at": utcnow(),
        }

    def detect_timeout(self, default: int = 90) -> int:
        """Version checks are often slow on live Kali systems.

        Operators can raise this with ARGUS_DETECT_TIMEOUT without changing
        code. It is bounded so a hung tool cannot block the CLI forever.
        """
        try:
            value = int(os.environ.get("ARGUS_DETECT_TIMEOUT") or default)
        except (TypeError, ValueError):
            return default
        return max(10, min(value, 600))

    def prepare_task(self, task: TaskSpec) -> TaskSpec:
        caps = self.capabilities()
        operations = caps.get("operations", [])
        if task.operation not in operations:
            raise IntegrationBlocked(
                f"{self.name} does not support operation '{task.operation}'; expected one of {operations}"
            )
        target_types = caps.get("target_types", [])
        if target_types and task.target.type.value not in target_types:
            raise IntegrationBlocked(
                f"{self.name} does not accept target type '{task.target.type.value}'"
            )
        return task

    def operation_risk(self, operation: str) -> RiskLevel:
        caps = self.capabilities()
        mapping = caps.get("risk_by_operation", {})
        try:
            return RiskLevel(str(mapping.get(operation, "active")).lower())
        except ValueError:
            return RiskLevel.ACTIVE

    def collect_results(
        self, execution_id: str, *, assessment_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Retrieve persisted execution metadata plus normalized findings."""
        if not self.store or not assessment_id:
            return {"execution_id": execution_id, "status": "unknown"}
        execution = next(
            (e for e in self.store.list_executions(assessment_id) if e.execution_id == execution_id),
            None,
        )
        if execution is None:
            return {"execution_id": execution_id, "status": "unknown"}
        findings = [
            f.to_dict()
            for f in self.store.load_findings(assessment_id)
            if f.task_id == execution.task_id
        ]
        return {
            "execution": execution.to_dict(),
            "findings": findings,
            "evidence": [
                e.to_dict()
                for e in self.store.list_evidence(assessment_id)
                if e.task_id == execution.task_id
            ],
        }

    # -- helpers -------------------------------------------------------
    def which(self, name: str) -> Optional[str]:
        if not name:
            return None
        candidate = Path(name).expanduser()
        if candidate.is_absolute():
            return str(candidate) if candidate.is_file() else None
        found = shutil.which(name)
        return found

    def python_binary(self) -> str:
        configured = str(self.config.get("python") or "").strip()
        if configured:
            return configured
        return "python" if os.name == "nt" else "python3"

    def _resolve_argv(self, argv: List[str]) -> List[str]:
        if not argv or not isinstance(argv, list):
            raise IntegrationExecutionFailed("argv must be a non-empty list")
        if any(not isinstance(item, str) or item == "" for item in argv):
            raise IntegrationExecutionFailed("argv must contain non-empty strings")
        executable = self.which(argv[0])
        if not executable:
            raise IntegrationNotAvailable(
                f"{self.name}: executable not found: {argv[0]!r}. "
                "Run 'python main.py integrations detect' and install it explicitly."
            )
        return [executable] + argv[1:]

    def run_process(
        self,
        argv: List[str],
        *,
        timeout: int,
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        execution_id: Optional[str] = None,
    ) -> ProcessOutcome:
        resolved = self._resolve_argv(argv)
        merged_env = os.environ.copy()
        if env:
            merged_env.update({str(k): str(v) for k, v in env.items()})

        if self._runner is not None:
            outcome = self._runner(resolved, timeout, cwd, merged_env)
            if isinstance(outcome, ProcessOutcome):
                return outcome
            if isinstance(outcome, dict):
                return ProcessOutcome(argv=resolved, **outcome)
            raise IntegrationExecutionFailed("test runner returned an unsupported result")

        exec_id = execution_id or f"run_{uuid.uuid4().hex[:12]}"
        try:
            process = subprocess.Popen(
                resolved,
                cwd=str(cwd) if cwd else None,
                env=merged_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise IntegrationNotAvailable(
                f"{self.name}: could not start {resolved[0]!r}: {exc}"
            ) from exc
        except OSError as exc:
            raise IntegrationExecutionFailed(f"{self.name}: failed to start process: {exc}") from exc

        import time

        deadline = time.monotonic() + max(0, int(timeout))
        with self._lock:
            self._active[exec_id] = process
            already_cancelled = exec_id in self._cancel_requested
        if already_cancelled:
            stdout, stderr = _kill_and_collect(process)
            return ProcessOutcome(
                argv=resolved,
                exit_code=-1,
                stdout=stdout,
                stderr=(stderr or "") + f"\n[{self.name}] cancelled by operator",
                cancelled=True,
                error="cancelled by operator",
            )
        try:
            # Poll in short slices so an operator cancel lands promptly even
            # when nobody on another thread kills the process directly.
            while True:
                try:
                    stdout, stderr = process.communicate(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    with self._lock:
                        cancelled = exec_id in self._cancel_requested
                    if cancelled:
                        stdout, stderr = _kill_and_collect(process)
                        return ProcessOutcome(
                            argv=resolved,
                            exit_code=-1,
                            stdout=stdout or "",
                            stderr=(stderr or "") + f"\n[{self.name}] cancelled by operator",
                            cancelled=True,
                            error="cancelled by operator",
                        )
                    # Wall-clock guard against a wedged communicate() slice.
                    if time.monotonic() > deadline:
                        stdout, stderr = _kill_and_collect(process)
                        return ProcessOutcome(
                            argv=resolved,
                            exit_code=-1,
                            stdout=stdout or "",
                            stderr=(stderr or "") + f"\n[{self.name}] timeout after {timeout}s",
                            timed_out=True,
                            error=f"timeout after {timeout}s",
                        )
                    continue
            with self._lock:
                was_cancelled = exec_id in self._cancel_requested
            return ProcessOutcome(
                argv=resolved,
                exit_code=process.returncode if process.returncode is not None else -1,
                stdout=stdout or "",
                stderr=stderr or "",
                cancelled=was_cancelled,
                error="cancelled by operator" if was_cancelled else "",
            )
        finally:
            with self._lock:
                self._active.pop(exec_id, None)
                self._cancel_requested.discard(exec_id)

    def cancel(self, execution_id: str) -> bool:
        """Request cancellation of a running process (may be called pre-start)."""
        with self._lock:
            self._cancel_requested.add(execution_id)
            process = self._active.get(execution_id)
        if process is None:
            return True  # recorded; run_process will honour it immediately
        try:
            process.kill()
        except OSError:
            return False
        return True

    def workdir(self, task: TaskSpec, label: str = "") -> Path:
        if self.store:
            base = self.store.assessment_dir(task.assessment_id) / "tmp" / (label or self.name.lower())
        else:
            import tempfile

            base = Path(tempfile.mkdtemp(prefix=f"argus_{self.name.lower()}_"))
        base.mkdir(parents=True, exist_ok=True)
        return base

    def make_finding(
        self,
        task: TaskSpec,
        *,
        title: str,
        severity: Severity = Severity.INFO,
        confidence: Confidence = Confidence.LOW,
        verification: VerificationStatus = VerificationStatus.UNVERIFIED,
        category: str = "general",
        description: str = "",
        affected_asset: str = "",
        references: Optional[List[str]] = None,
        remediation: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        return Finding.create(
            assessment_id=task.assessment_id,
            source_specialist=self.name,
            source_tool=self.tool,
            title=title,
            severity=severity,
            confidence=confidence,
            verification_status=verification,
            category=category,
            description=description,
            target=task.target.value,
            affected_asset=affected_asset or task.target.value,
            references=list(references or []),
            remediation=list(remediation or []),
            false_positive_status=FalsePositiveStatus.NOT_REVIEWED,
            task_id=task.task_id,
            metadata=dict(metadata or {}),
        )

    def get_config(self, key: str, default: Any = None) -> Any:
        value = self.config.get(key, default)
        return default if value is None else value

    @staticmethod
    def parse_json(text: str) -> Any:
        cleaned = (text or "").strip()
        if not cleaned:
            raise IntegrationExecutionFailed("empty JSON output")
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            pass
        # Some upstream tools print banners before/after the JSON payload.
        for opener, closer in (("[", "]"), ("{", "}")):
            start = cleaned.find(opener)
            end = cleaned.rfind(closer)
            if start != -1 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    continue
        raise IntegrationExecutionFailed("upstream output was not valid JSON")
