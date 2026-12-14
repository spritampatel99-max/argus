#!/usr/bin/env python3
"""Assessment orchestration.

The orchestrator is the only place that combines scope, approvals, adapters,
evidence, correlation and reporting.  It never bypasses the core checks.
"""
from __future__ import annotations

import json
import os
import threading
import traceback
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..core.audit import AuditLog
from ..core.config import load_policies, risk_for_operation
from ..core.models import (
    Approval,
    ApprovalStatus,
    Assessment,
    ExecutionRecord,
    FalsePositiveStatus,
    Finding,
    RiskLevel,
    Scope,
    Target,
    TaskSpec,
    TaskStatus,
    VerificationStatus,
    utcnow,
)
from ..core.coordinator import ArgusCoordinator
from ..core.report import build_markdown, build_payload, build_sarif
from ..core.scope import ScopeError, ScopePolicy, validate_target
from ..core.store import AssessmentStore
from .base import (
    IntegrationError,
    IntegrationExecutionFailed,
    IntegrationNotAvailable,
    IntegrationResult,
)
from .plans import build_steps
from .registry import IntegrationRegistry


def _task_id() -> str:
    import uuid

    return f"tsk_{uuid.uuid4().hex[:16]}"


class Orchestrator:
    def __init__(
        self,
        *,
        store: Optional[AssessmentStore] = None,
        registry: Optional[IntegrationRegistry] = None,
        policies: Optional[Dict[str, Any]] = None,
        runner: Optional[Any] = None,
    ):
        self.store = store or AssessmentStore()
        self.policies = policies or load_policies()
        self.registry = registry or IntegrationRegistry(store=self.store, runner=runner)
        # ARGUS-as-head: the coordinator plans/distributes work to the five
        # agents; it grants nothing (scope/approval gates stay below).
        _coord_cfg_path = Path(__file__).resolve().parent.parent.parent / "config" / "coordinator.yaml"
        self.coordinator = ArgusCoordinator(policies=self.policies, config_path=_coord_cfg_path)

    # -- prepare -------------------------------------------------------
    def prepare(
        self,
        *,
        target: Target,
        scope: Scope,
        profile: str = "methodology",
        specialists: Optional[List[str]] = None,
        approvals: Optional[List[str]] = None,
        approved_by: str = "",
        settings: Optional[Dict[str, Dict[str, Any]]] = None,
        requested_by: str = "opencode",
        name: str = "",
        assessment_id: str = "",
    ) -> Assessment:
        canonical = validate_target(target)
        refusal = ScopePolicy(scope).check_target(canonical)
        if refusal:
            raise ScopeError(refusal)

        steps = build_steps(
            profile,
            specialists=specialists,
            settings_by_specialist=settings,
        )
        if not steps:
            raise ValueError("assessment plan is empty; choose a profile or --specialists")
        # Coordinator distribution: passive -> active -> destructive (stable).
        steps = self.coordinator.distribute(steps)
        # Coordinator default: populate permitted_operations from the plan so
        # ScopePolicy fails closed on any operation outside it.
        if not scope.permitted_operations:
            scope.permitted_operations = self.coordinator.default_permitted_operations(
                [name for name, _op, _s in steps]
            )
        max_tasks = int(self.policies.get("limits", {}).get("max_tasks", 25) or 25)
        if len(steps) > max_tasks:
            raise ValueError(
                f"assessment plan has {len(steps)} steps; "
                f"policies.limits.max_tasks is {max_tasks}"
            )

        # Validate specialist names early so a typo fails before an assessment
        # directory is created.
        for specialist, operation, _ in steps:
            self.registry.get(specialist)
            if not operation:
                raise ValueError(f"specialist {specialist} has no operation")

        missing_types = [
            name
            for name, _, _ in steps
            if canonical.type.value
            not in self.registry.get(name).capabilities().get("target_types", [])
        ]
        if len(missing_types) == len(steps):
            raise ScopeError(
                f"no specialist in profile '{profile}' supports target type "
                f"'{canonical.type.value}'"
            )

        assessment = Assessment.create(
            target=canonical,
            scope=scope,
            profile=str(profile or "custom"),
            name=name,
            requested_by=requested_by,
        )
        if assessment_id:
            assessment.assessment_id = str(assessment_id)
        assessment.specialists = sorted({name for name, _, _ in steps})
        self.store.create_assessment(assessment)
        self.store.save_request(
            assessment.assessment_id,
            {
                "target": canonical.to_dict(),
                "scope": scope.to_dict(),
                "profile": assessment.profile,
                "specialists": list(specialists or []),
                "steps": [
                    {"specialist": name, "operation": operation, "settings": dict(step_settings)}
                    for name, operation, step_settings in steps
                ],
                "approvals": [str(item).lower() for item in (approvals or [])],
                "approved_by": approved_by or "",
                "settings": settings or {},
                "requested_by": requested_by,
                "created_at": utcnow(),
            },
        )
        self.store.audit(assessment.assessment_id).write(
            "assessment.prepared",
            profile=assessment.profile,
            steps=[
                {"specialist": name, "operation": operation}
                for name, operation, _ in steps
            ],
            approvals=[str(item).lower() for item in (approvals or [])],
            approved_by=approved_by or "",
        )
        return assessment

    # -- run -----------------------------------------------------------
    def run(
        self,
        *,
        target: Target,
        scope: Scope,
        profile: str = "methodology",
        specialists: Optional[List[str]] = None,
        approvals: Optional[List[str]] = None,
        approved_by: str = "",
        settings: Optional[Dict[str, Dict[str, Any]]] = None,
        requested_by: str = "opencode",
        name: str = "",
    ) -> Assessment:
        assessment = self.prepare(
            target=target,
            scope=scope,
            profile=profile,
            specialists=specialists,
            approvals=approvals,
            approved_by=approved_by,
            settings=settings,
            requested_by=requested_by,
            name=name,
        )
        return self.run_assessment(assessment.assessment_id)

    def _write_pid(self, assessment_id: str) -> None:
        path = self.store.assessment_dir(assessment_id) / "run.pid"
        path.write_text(
            json.dumps({"pid": os.getpid(), "started_at": utcnow()}), encoding="utf-8"
        )

    def _clear_pid(self, assessment_id: str) -> None:
        try:
            (self.store.assessment_dir(assessment_id) / "run.pid").unlink()
        except OSError:
            pass

    def run_assessment(self, assessment_id: str) -> Assessment:
        assessment = self.store.load_assessment(assessment_id)
        request = self.store.load_request(assessment_id)
        if not request:
            raise ValueError(f"assessment {assessment_id} has no saved request")

        audit = self.store.audit(assessment_id)
        self.store.set_status(assessment, "running")
        self._write_pid(assessment_id)
        audit.write("assessment.started", profile=assessment.profile, target=assessment.target.to_dict())

        try:
            tasks = self.store.list_tasks(assessment_id)
            if not tasks:
                tasks = self._materialize_tasks(assessment, request)
                for task in tasks:
                    self.store.save_task(task)
                    if task.status == TaskStatus.BLOCKED:
                        audit.write(
                            "task.blocked",
                            task_id=task.task_id,
                            specialist=task.specialist,
                            operation=task.operation,
                            reason=task.error,
                        )
            else:
                audit.write("assessment.resumed", tasks=len(tasks))
        except Exception as exc:
            # Materialization runs AFTER set_status("running")/pid write and
            # BEFORE the main try: without this, a malformed setting wedges
            # the assessment in "running" forever (audit M10).
            assessment.status = "failed"
            assessment.notes = f"run error: {exc}"[:2000]
            self.store.save_assessment(assessment)
            audit.write("assessment.failed", error=str(exc)[:1000])
            self._clear_pid(assessment_id)
            raise

        findings: List[Finding] = self.store.load_findings(assessment_id)
        methodology_path = self.store.assessment_dir(assessment_id) / "methodology.json"
        methodology: Optional[Dict[str, Any]] = None
        if methodology_path.exists():
            try:
                data = json.loads(methodology_path.read_text(encoding="utf-8"))
                methodology = data if isinstance(data, dict) else None
            except (OSError, ValueError):
                methodology = None
        cancelled = False
        try:
            for task in tasks:
                if self.store.cancel_requested(assessment_id):
                    cancelled = True
                if cancelled:
                    if task.status in {TaskStatus.PENDING, TaskStatus.QUEUED}:
                        task.status = TaskStatus.CANCELLED
                        task.error = "assessment cancelled by operator"
                        self.store.save_task(task)
                    continue
                if task.status != TaskStatus.PENDING:
                    continue
                result, execution = self._execute_task(assessment, task, audit)
                if result is not None:
                    cap = int(
                        self.policies.get("limits", {}).get(
                            "max_findings_per_specialist", 500
                        )
                        or 500
                    )
                    if len(result.findings) > cap:
                        audit.write(
                            "findings.truncated",
                            task_id=task.task_id,
                            specialist=task.specialist,
                            kept=cap,
                            dropped=len(result.findings) - cap,
                        )
                        result.findings = result.findings[:cap]
                    saved, evidence = self._persist_result(assessment, task, result, audit)
                    findings.extend(saved)
                    if task.specialist == "ATHENA":
                        pack = result.metadata.get("methodology")
                        if isinstance(pack, dict):
                            methodology = pack
                            try:
                                methodology_path.write_text(
                                    json.dumps(pack, indent=2, ensure_ascii=False),
                                    encoding="utf-8",
                                )
                            except OSError:
                                pass
                # Update task status from the adapter result.
                task.status = self._status_for(result)
                task.error = (result.error if result else "") or ""
                task.result_ref = execution.stdout_ref
                self.store.save_task(task)
                execution.status = task.status
                execution.finished_at = utcnow()
                execution.error = task.error
                self.store.save_execution(execution)
                audit.write(
                    f"task.{task.status.value}",
                    task_id=task.task_id,
                    specialist=task.specialist,
                    operation=task.operation,
                    exit_code=execution.exit_code,
                    error=task.error[:500],
                )

            findings, groups = self._correlate(assessment_id, findings)
            assessment.finding_ids = [finding.finding_id for finding in findings]
            assessment.task_ids = [task.task_id for task in tasks]
            assessment.specialists = sorted({task.specialist for task in tasks})
            status = self._assessment_status(assessment, tasks, cancelled)
            assessment.status = status
            self.store.save_assessment(assessment)

            audit_records = audit.read()
            payload = build_payload(
                assessment=assessment,
                findings=findings,
                tasks=tasks,
                executions=self.store.list_executions(assessment_id),
                evidence=self.store.list_evidence(assessment_id),
                methodology=methodology,
                correlation_groups=[group.to_dict() for group in groups],
                audit_records=audit_records,
            )
            markdown = build_markdown(
                assessment=assessment,
                findings=findings,
                tasks=tasks,
                executions=self.store.list_executions(assessment_id),
                evidence=self.store.list_evidence(assessment_id),
                methodology=methodology,
                correlation_groups=[group.to_dict() for group in groups],
                audit_records=audit_records,
            )
            paths = self.store.save_report(assessment_id, markdown, payload)
            try:
                paths["markdown"].with_name("report.sarif").write_text(
                    json.dumps(
                        build_sarif(assessment=assessment, findings=findings),
                        indent=2,
                        ensure_ascii=False,
                    ),
                    encoding="utf-8",
                )
            except OSError:  # pragma: no cover
                pass
            audit.write(
                "assessment.completed",
                status=status,
                findings=len(findings),
                tasks=len(tasks),
                cancelled=cancelled,
            )
            return assessment
        except Exception as exc:
            # A crash must not leave the assessment stuck in "running" forever.
            assessment.status = "failed"
            note = f"run error: {exc}"
            assessment.notes = (
                f"{assessment.notes}; {note}" if assessment.notes else note
            )[:2000]
            self.store.save_assessment(assessment)
            audit.write("assessment.failed", error=str(exc)[:1000])
            raise
        finally:
            self._clear_pid(assessment_id)

    # -- planning ------------------------------------------------------
    def _materialize_tasks(self, assessment: Assessment, request: Dict[str, Any]) -> List[TaskSpec]:
        policy = ScopePolicy(assessment.scope)
        approvals = {str(item).lower() for item in request.get("approvals", [])}
        approved_by = str(request.get("approved_by") or "")
        default_timeout = int(self.policies.get("limits", {}).get("default_timeout_seconds", 600))
        max_timeout = int(self.policies.get("limits", {}).get("max_timeout_seconds", 3600))
        tasks: List[TaskSpec] = []

        for step in request.get("steps", []):
            specialist = str(step.get("specialist", "")).strip().upper()
            operation = str(step.get("operation", "")).strip()
            step_settings = dict(step.get("settings") or {})
            try:
                adapter = self.registry.get(specialist)
            except KeyError:
                tasks.append(
                    self._blocked_task(
                        assessment,
                        specialist,
                        operation,
                        step_settings,
                        f"unknown specialist: {specialist}",
                        default_timeout,
                    )
                )
                continue

            risk_value = risk_for_operation(specialist, operation, self.policies)
            try:
                risk = RiskLevel(risk_value)
            except ValueError:
                risk = RiskLevel.ACTIVE

            try:
                timeout = int(
                    step_settings.get("timeout_seconds")
                    or adapter.config.get("timeout_seconds")
                    or default_timeout
                )
            except (TypeError, ValueError):
                timeout = default_timeout  # malformed settings must not wedge the run
            timeout = max(5, min(timeout, max_timeout))

            task = TaskSpec(
                task_id=_task_id(),
                assessment_id=assessment.assessment_id,
                specialist=specialist,
                operation=operation,
                target=assessment.target,
                scope=assessment.scope,
                risk=risk,
                settings=step_settings,
                requested_by=str(request.get("requested_by") or "opencode"),
                timeout_seconds=timeout,
            )

            errors = task.validate(
                allowed_specialists=self.registry.names(),
                max_timeout_seconds=max_timeout,
            )
            if errors:
                task.status = TaskStatus.BLOCKED
                task.error = "; ".join(errors)
                tasks.append(task)
                continue

            if not self.registry.enabled(specialist):
                task.status = TaskStatus.BLOCKED
                task.error = f"{specialist} is disabled in integrations configuration"
                tasks.append(task)
                continue

            caps = adapter.capabilities()
            if operation not in caps.get("operations", []):
                task.status = TaskStatus.BLOCKED
                task.error = (
                    f"{specialist} does not support operation '{operation}'; "
                    f"expected one of {caps.get('operations', [])}"
                )
                tasks.append(task)
                continue
            if assessment.target.type.value not in caps.get("target_types", []):
                task.status = TaskStatus.BLOCKED
                task.error = (
                    f"{specialist} does not accept target type "
                    f"'{assessment.target.type.value}'"
                )
                tasks.append(task)
                continue

            refusal = policy.check(assessment.target, operation)
            if refusal:
                task.status = TaskStatus.BLOCKED
                task.error = refusal
                tasks.append(task)
                continue

            if self._requires_approval(risk) and not self._is_approved(
                specialist, operation, risk, approvals
            ):
                task.approval = Approval(
                    required=True,
                    status=ApprovalStatus.PENDING,
                    note=f"approval required for risk '{risk.value}'",
                )
                task.status = TaskStatus.BLOCKED
                task.error = (
                    f"approval required for risk '{risk.value}' "
                    f"({specialist}.{operation}); re-run with --approve {risk.value} "
                    "after confirming authorization"
                )
                tasks.append(task)
                continue

            task.approval = Approval(
                required=self._requires_approval(risk),
                status=(
                    ApprovalStatus.APPROVED
                    if self._requires_approval(risk)
                    else ApprovalStatus.NOT_REQUIRED
                ),
                approved_by=approved_by if self._requires_approval(risk) else "",
                approved_at=utcnow() if self._requires_approval(risk) else "",
                note=f"risk={risk.value}",
            )
            task.status = TaskStatus.PENDING
            tasks.append(task)
        return tasks

    def _blocked_task(
        self,
        assessment: Assessment,
        specialist: str,
        operation: str,
        settings: Dict[str, Any],
        reason: str,
        timeout: int,
    ) -> TaskSpec:
        return TaskSpec(
            task_id=_task_id(),
            assessment_id=assessment.assessment_id,
            specialist=specialist or "UNKNOWN",
            operation=operation or "unknown",
            target=assessment.target,
            scope=assessment.scope,
            settings=settings,
            timeout_seconds=timeout,
            status=TaskStatus.BLOCKED,
            error=reason,
        )

    def _requires_approval(self, risk: RiskLevel) -> bool:
        config = (self.policies.get("risk") or {}).get(risk.value, {}) or {}
        if bool(config.get("requires_approval", False)):
            return True
        if risk == RiskLevel.DESTRUCTIVE and bool(
            config.get("requires_destructive_approval", False)
        ):
            return True
        return risk in {RiskLevel.ACTIVE, RiskLevel.DESTRUCTIVE}

    @staticmethod
    def _is_approved(
        specialist: str, operation: str, risk: RiskLevel, approvals: set
    ) -> bool:
        if not approvals:
            return False
        keys = {
            "all",
            risk.value,
            specialist.lower(),
            f"{specialist.lower()}:{operation.lower()}",
        }
        return bool(keys & approvals)

    # -- execution -----------------------------------------------------
    def _execute_task(
        self, assessment: Assessment, task: TaskSpec, audit: AuditLog
    ) -> Tuple[Optional[IntegrationResult], ExecutionRecord]:
        adapter = self.registry.get(task.specialist)
        detection: Dict[str, Any] = {}
        if task.specialist != "ATHENA":
            detection = self.registry.detect(task.specialist)
            if not detection.get("ready"):
                message = str(
                    detection.get("message")
                    or f"{task.specialist} is not ready on this host"
                )
                audit.write(
                    "task.blocked",
                    task_id=task.task_id,
                    specialist=task.specialist,
                    reason=message,
                )
                return (
                    IntegrationResult(status="blocked", summary=message, error=message),
                    ExecutionRecord(
                        execution_id=f"exe_{task.task_id}",
                        assessment_id=assessment.assessment_id,
                        task_id=task.task_id,
                        specialist=task.specialist,
                        operation=task.operation,
                        status=TaskStatus.BLOCKED,
                        started_at=utcnow(),
                        finished_at=utcnow(),
                        error=message,
                        metadata={"detection": detection},
                    ),
                )

        execution = ExecutionRecord(
            execution_id=f"exe_{task.task_id}",
            assessment_id=assessment.assessment_id,
            task_id=task.task_id,
            specialist=task.specialist,
            operation=task.operation,
            status=TaskStatus.RUNNING,
            started_at=utcnow(),
        )
        self.store.save_execution(execution)
        audit.write(
            "task.started",
            task_id=task.task_id,
            specialist=task.specialist,
            operation=task.operation,
            risk=task.risk.value,
        )
        # Per-task cancellation: watch the cancel flag while the adapter runs
        # and kill its subprocess (adapters key processes by task_id).
        stop_watch = threading.Event()

        def _watch_cancel() -> None:
            while not stop_watch.wait(0.25):
                try:
                    if self.store.cancel_requested(assessment.assessment_id):
                        adapter.cancel(task.task_id)
                        return
                except Exception:  # pragma: no cover - watcher must not crash a run
                    return

        watcher = threading.Thread(target=_watch_cancel, daemon=True)
        watcher.start()
        try:
            result = adapter.execute(task)
        except IntegrationNotAvailable as exc:
            result = IntegrationResult(status="blocked", summary=str(exc), error=str(exc))
        except (IntegrationExecutionFailed, IntegrationError) as exc:
            result = IntegrationResult(status="failed", summary=str(exc), error=str(exc))
        except Exception as exc:  # never let one adapter crash the assessment
            result = IntegrationResult(
                status="failed",
                summary=f"{task.specialist} adapter error: {exc}",
                error=f"{exc}\n{traceback.format_exc()[-2000:]}",
            )
        finally:
            stop_watch.set()
            watcher.join(timeout=1)

        if self.store.cancel_requested(assessment.assessment_id) and result.status != "blocked":
            result.status = "cancelled"
            result.error = result.error or "cancelled by operator"
            result.metadata = {
                **(result.metadata or {}),
                "cancelled_during_task": True,
            }

        command = []
        metadata = result.metadata or {}
        command_meta = metadata.get("command")
        if isinstance(command_meta, dict):
            command = [str(item) for item in command_meta.get("command", []) or []]
        execution.command = command
        execution.exit_code = result.exit_code
        execution.finished_at = utcnow()
        execution.error = result.error or ""
        execution.metadata = {
            "summary": result.summary,
            "adapter_metadata": metadata,
            "detection": detection,
        }
        return result, execution

    def _persist_result(
        self,
        assessment: Assessment,
        task: TaskSpec,
        result: IntegrationResult,
        audit: AuditLog,
    ) -> Tuple[List[Finding], List[Any]]:
        raw_paths: List[Tuple[Path, Any]] = []
        for artifact in result.raw:
            try:
                path = self.store.save_raw(
                    assessment.assessment_id,
                    task.specialist,
                    artifact.name,
                    artifact.content,
                    suffix=artifact.suffix or "txt",
                )
                raw_paths.append((path, artifact))
            except (OSError, ValueError) as exc:
                audit.write(
                    "artifact.error",
                    task_id=task.task_id,
                    artifact=artifact.name,
                    error=str(exc),
                )

        base = self.store.assessment_dir(assessment.assessment_id)
        relative = [
            str(path.relative_to(base)).replace("\\", "/") for path, _ in raw_paths
        ]
        finding_ids = [finding.finding_id for finding in result.findings]
        evidence_records = []
        for path, artifact in raw_paths:
            try:
                record = self.store.add_evidence(
                    assessment_id=assessment.assessment_id,
                    task_id=task.task_id,
                    specialist=task.specialist,
                    tool=artifact.source or self.registry.get(task.specialist).tool,
                    target=task.target.value,
                    source_path=path,
                    media_type=artifact.media_type,
                    finding_ids=finding_ids,
                )
                evidence_records.append(record)
                audit.write(
                    "evidence.stored",
                    evidence_id=record.evidence_id,
                    task_id=task.task_id,
                    path=record.path,
                    sha256=record.sha256,
                )
            except (OSError, ValueError) as exc:
                audit.write(
                    "evidence.error",
                    task_id=task.task_id,
                    error=str(exc),
                )

        saved: List[Finding] = []
        for finding in result.findings:
            if not finding.raw_result_reference and relative:
                finding.raw_result_reference = relative[0]
            if not finding.evidence and evidence_records:
                finding.evidence = [record.path for record in evidence_records[:5]]
            try:
                self.store.record_finding(finding)
                saved.append(finding)
                audit.write(
                    "finding.recorded",
                    finding_id=finding.finding_id,
                    specialist=finding.source_specialist,
                    severity=finding.severity.value,
                    title=finding.title[:200],
                )
            except (OSError, ValueError) as exc:
                audit.write(
                    "finding.error",
                    task_id=task.task_id,
                    title=finding.title[:200],
                    error=str(exc),
                )
        return saved, evidence_records

    def _status_for(self, result: Optional[IntegrationResult]) -> TaskStatus:
        if result is None:
            return TaskStatus.FAILED
        return {
            "completed": TaskStatus.COMPLETED,
            "failed": TaskStatus.FAILED,
            "blocked": TaskStatus.BLOCKED,
            "timeout": TaskStatus.TIMEOUT,
            "cancelled": TaskStatus.CANCELLED,
        }.get(str(result.status), TaskStatus.FAILED)

    # -- results -------------------------------------------------------
    def _correlate(
        self, assessment_id: str, findings: Iterable[Finding]
    ) -> Tuple[List[Finding], List[Any]]:
        from ..core.correlation import correlate

        items = list(findings)
        annotated, groups = correlate(items)
        for finding in annotated:
            try:
                self.store.update_finding(finding)
            except (OSError, ValueError):
                continue
        self.store.save_findings(assessment_id, annotated)
        if groups:
            self.store.audit(assessment_id).write(
                "findings.correlated",
                groups=[group.to_dict() for group in groups],
            )
        return annotated, groups

    def _assessment_status(
        self, assessment: Assessment, tasks: List[TaskSpec], cancelled: bool
    ) -> str:
        statuses = {task.status for task in tasks}
        completed = TaskStatus.COMPLETED in statuses
        if cancelled:
            # Mixed completed+cancelled is partial, not a clean cancel/complete.
            return "partial" if completed else "cancelled"
        if statuses == {TaskStatus.BLOCKED}:
            return "blocked"
        if statuses & {TaskStatus.FAILED, TaskStatus.TIMEOUT, TaskStatus.BLOCKED, TaskStatus.CANCELLED}:
            return "partial" if completed else "failed"
        return "completed" if completed else "failed"

    # -- triage / report rebuild --------------------------------------
    def _load_methodology(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        path = self.store.assessment_dir(assessment_id) / "methodology.json"
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _previous_correlation_groups(self, assessment_id: str) -> List[Dict[str, Any]]:
        directory = self.store.assessment_dir(assessment_id) / "reports"
        candidates = sorted(directory.glob("report_*.json")) if directory.exists() else []
        for candidate in reversed(candidates):
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            groups = data.get("correlation_groups")
            if isinstance(groups, list):
                return groups
        return []

    def rebuild_report(self, assessment_id: str) -> Assessment:
        """Regenerate Markdown/JSON/SARIF reports from persisted state."""
        assessment = self.store.load_assessment(assessment_id)
        findings = self.store.load_findings(assessment_id)
        tasks = self.store.list_tasks(assessment_id)
        audit = self.store.audit(assessment_id)
        payload = build_payload(
            assessment=assessment,
            findings=findings,
            tasks=tasks,
            executions=self.store.list_executions(assessment_id),
            evidence=self.store.list_evidence(assessment_id),
            methodology=self._load_methodology(assessment_id),
            correlation_groups=self._previous_correlation_groups(assessment_id),
            audit_records=audit.read(),
        )
        markdown = build_markdown(
            assessment=assessment,
            findings=findings,
            tasks=tasks,
            executions=self.store.list_executions(assessment_id),
            evidence=self.store.list_evidence(assessment_id),
            methodology=self._load_methodology(assessment_id),
            correlation_groups=self._previous_correlation_groups(assessment_id),
            audit_records=audit.read(),
        )
        paths = self.store.save_report(assessment_id, markdown, payload)
        try:
            sarif_path = paths["markdown"].with_name("report.sarif")
            sarif_path.write_text(
                json.dumps(
                    build_sarif(assessment=assessment, findings=findings),
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError:  # pragma: no cover - report extras must not fail triage
            pass
        return assessment

    def triage_finding(
        self,
        assessment_id: str,
        finding_id: str,
        status: str,
        *,
        note: str = "",
        triaged_by: str = "",
    ) -> Finding:
        """Set a finding's verification status, audit it, rebuild reports."""
        try:
            new_status = VerificationStatus(str(status).strip().lower())
        except ValueError as exc:
            valid = ", ".join(item.value for item in VerificationStatus)
            raise ValueError(f"invalid triage status '{status}'; expected one of {valid}") from exc
        finding = self.store.get_finding(assessment_id, finding_id)
        previous = finding.verification_status
        finding.verification_status = new_status
        if new_status == VerificationStatus.FALSE_POSITIVE:
            finding.false_positive_status = FalsePositiveStatus.CONFIRMED_FALSE_POSITIVE
        elif new_status in {
            VerificationStatus.CONFIRMED,
            VerificationStatus.DUPLICATE,
            VerificationStatus.ACCEPTED_RISK,
        }:
            finding.false_positive_status = FalsePositiveStatus.REVIEWED
        finding.triage_note = str(note or "")
        finding.triaged_by = str(triaged_by or "")
        finding.triaged_at = utcnow()
        finding.last_seen = finding.triaged_at
        history = finding.metadata.get("triage_history")
        if not isinstance(history, list):
            history = []
        history.append(
            {
                "from": previous.value,
                "to": new_status.value,
                "note": finding.triage_note,
                "by": finding.triaged_by,
                "at": finding.triaged_at,
            }
        )
        finding.metadata["triage_history"] = history
        self.store.update_finding(finding)
        # Keep the findings snapshot consistent for resume/report consumers.
        self.store.save_findings(
            assessment_id, self.store.load_findings(assessment_id)
        )
        self.store.audit(assessment_id).write(
            "finding.triaged",
            finding_id=finding.finding_id,
            task_id=finding.task_id,
            specialist=finding.source_specialist,
            from_status=previous.value,
            to_status=new_status.value,
            note=finding.triage_note,
            triaged_by=finding.triaged_by,
        )
        self.rebuild_report(assessment_id)
        return finding

    # -- status helpers ------------------------------------------------
    def status(self, assessment_id: str) -> Dict[str, Any]:
        assessment = self.store.load_assessment(assessment_id)
        tasks = self.store.list_tasks(assessment_id)
        executions = self.store.list_executions(assessment_id)
        findings = self.store.load_findings(assessment_id)
        severity: Dict[str, int] = {}
        for finding in findings:
            severity[finding.severity.value] = severity.get(finding.severity.value, 0) + 1
        return {
            "assessment": assessment.to_dict(),
            "tasks": [task.to_dict() for task in tasks],
            "executions": [execution.to_dict() for execution in executions],
            "findings": len(findings),
            "by_severity": severity,
            "evidence": len(self.store.list_evidence(assessment_id)),
            "cancelled": self.store.cancel_requested(assessment_id),
            "report": self._report_paths(assessment_id),
        }

    def _report_paths(self, assessment_id: str) -> Dict[str, str]:
        directory = self.store.assessment_dir(assessment_id) / "reports"
        return {
            "markdown": str(directory / "report.md") if (directory / "report.md").exists() else "",
            "json": str(next(iter(sorted(directory.glob("report_*.json"))), ""))
            if directory.exists()
            else "",
            "sarif": str(directory / "report.sarif")
            if (directory / "report.sarif").exists()
            else "",
        }

    def latest(self) -> Optional[Assessment]:
        return self.store.latest_assessment()
