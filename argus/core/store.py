#!/usr/bin/env python3
"""Durable assessment store: tasks, executions, raw output, evidence, findings.

Layout (per assessment)::

    evidence/assessments/<assessment_id>/
        assessment.json
        tasks/<task_id>.json
        executions/<execution_id>.json
        raw/<specialist>/<timestamp>_<name>.json
        findings/<finding_id>.json
        findings.json
        evidence/<evidence_id>__<name>
        evidence.jsonl
        audit.jsonl
        report.md / report.json
        request.json
        cancel.requested

Raw upstream output is always preserved separately from normalized findings.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import usb_guard
from .audit import AuditLog
from .models import (
    Assessment,
    EvidenceRecord,
    ExecutionRecord,
    Finding,
    TaskSpec,
    utcnow,
)

log = logging.getLogger(__name__)

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,120}$")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_SUFFIX = re.compile(r"^[A-Za-z0-9]{1,10}$")
_APPEND_LOCK = threading.Lock()


def _atomic_write(path: Path, text: str) -> Path:
    """Write via a sibling temp file so a crash cannot corrupt the target."""
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return path


def _safe_id(value: str, label: str) -> str:
    text = (value or "").strip()
    if not _SAFE_ID.match(text) or ".." in text:
        raise ValueError(f"invalid {label}: {value!r}")
    return text


def _safe_filename(value: str, limit: int = 80) -> str:
    cleaned = _SAFE_NAME.sub("_", value or "").strip("._")
    return (cleaned or "artifact")[:limit]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class AssessmentStore:
    def __init__(self, base_dir: Optional[Path] = None):
        if base_dir is not None:
            self.base_dir = Path(base_dir)
            usb_guard.assert_host_write(self.base_dir)
        else:
            # Operational data always lives on the host, never on the toolkit USB.
            self.base_dir = usb_guard.host_data_root() / "evidence"
            usb_guard.assert_host_write(self.base_dir)
        self.assessments_dir = self.base_dir / "assessments"
        self.assessments_dir.mkdir(parents=True, exist_ok=True)

    # -- paths ---------------------------------------------------------
    def assessment_dir(self, assessment_id: str) -> Path:
        return self.assessments_dir / _safe_id(assessment_id, "assessment_id")

    def _dir(self, assessment_id: str, name: str) -> Path:
        path = self.assessment_dir(assessment_id) / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def audit(self, assessment_id: str) -> AuditLog:
        return AuditLog(self.assessment_dir(assessment_id) / "audit.jsonl")

    # -- assessment ----------------------------------------------------
    def create_assessment(self, assessment: Assessment) -> Assessment:
        directory = self.assessment_dir(assessment.assessment_id)
        if directory.exists():
            raise FileExistsError(f"assessment already exists: {assessment.assessment_id}")
        for sub in ("tasks", "executions", "raw", "findings", "evidence"):
            (directory / sub).mkdir(parents=True, exist_ok=True)
        self.save_assessment(assessment)
        self.audit(assessment.assessment_id).write(
            "assessment.created",
            assessment_id=assessment.assessment_id,
            target=assessment.target.to_dict(),
            scope=assessment.scope.to_dict(),
            profile=assessment.profile,
        )
        return assessment

    def save_assessment(self, assessment: Assessment) -> Path:
        path = self.assessment_dir(assessment.assessment_id) / "assessment.json"
        return _atomic_write(path, json.dumps(assessment.to_dict(), indent=2, ensure_ascii=False))

    def load_assessment(self, assessment_id: str) -> Assessment:
        path = self.assessment_dir(assessment_id) / "assessment.json"
        if not path.exists():
            raise FileNotFoundError(f"unknown assessment: {assessment_id}")
        return Assessment.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def list_assessments(self) -> List[Assessment]:
        items: List[Assessment] = []
        if not self.assessments_dir.exists():
            return []
        for directory in sorted(self.assessments_dir.iterdir(), reverse=True):
            if not directory.is_dir():
                continue
            path = directory / "assessment.json"
            if not path.exists():
                continue
            try:
                items.append(Assessment.from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError, KeyError) as exc:
                log.warning("skipping corrupt store file %s: %s", path, exc)
                continue
        items.sort(key=lambda item: item.created_at, reverse=True)
        return items

    def latest_assessment(self) -> Optional[Assessment]:
        items = self.list_assessments()
        return items[0] if items else None

    def set_status(self, assessment: Assessment, status: str) -> None:
        assessment.status = status
        self.save_assessment(assessment)

    # -- tasks ---------------------------------------------------------
    def save_task(self, task: TaskSpec) -> Path:
        path = self._dir(task.assessment_id, "tasks") / f"{_safe_id(task.task_id, 'task_id')}.json"
        _atomic_write(path, json.dumps(task.to_dict(), indent=2, ensure_ascii=False))
        return path

    def load_task(self, assessment_id: str, task_id: str) -> TaskSpec:
        path = self.assessment_dir(assessment_id) / "tasks" / f"{_safe_id(task_id, 'task_id')}.json"
        return TaskSpec.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def list_tasks(self, assessment_id: str) -> List[TaskSpec]:
        directory = self.assessment_dir(assessment_id) / "tasks"
        if not directory.exists():
            return []
        tasks: List[TaskSpec] = []
        for path in sorted(directory.glob("*.json")):
            try:
                tasks.append(TaskSpec.from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError, KeyError) as exc:
                log.warning("skipping corrupt store file %s: %s", path, exc)
                continue
        return tasks

    # -- executions ----------------------------------------------------
    def save_execution(self, execution: ExecutionRecord) -> Path:
        path = (
            self._dir(execution.assessment_id, "executions")
            / f"{_safe_id(execution.execution_id, 'execution_id')}.json"
        )
        _atomic_write(path, json.dumps(execution.to_dict(), indent=2, ensure_ascii=False))
        return path

    def list_executions(self, assessment_id: str) -> List[ExecutionRecord]:
        directory = self.assessment_dir(assessment_id) / "executions"
        if not directory.exists():
            return []
        items: List[ExecutionRecord] = []
        for path in sorted(directory.glob("*.json")):
            try:
                items.append(ExecutionRecord.from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError, KeyError) as exc:
                log.warning("skipping corrupt store file %s: %s", path, exc)
                continue
        return items

    # -- raw artifacts -------------------------------------------------
    def save_raw(
        self,
        assessment_id: str,
        specialist: str,
        name: str,
        content: str,
        *,
        suffix: str = "json",
    ) -> Path:
        suffix = str(suffix or "json").lower().lstrip(".")
        if not _SAFE_SUFFIX.match(suffix):
            raise ValueError(f"invalid raw suffix: {suffix!r}")
        directory = self._dir(assessment_id, "raw") / _safe_filename(specialist.lower(), 30)
        directory.mkdir(parents=True, exist_ok=True)
        stamp = utcnow().replace(":", "").replace("-", "").replace(".", "")[:18]
        path = directory / f"{stamp}_{_safe_filename(name)}_{uuid.uuid4().hex[:6]}.{suffix}"
        path.write_text(content if content is not None else "", encoding="utf-8", errors="replace")
        return path

    # -- evidence ------------------------------------------------------
    def add_evidence(
        self,
        *,
        assessment_id: str,
        task_id: str,
        specialist: str,
        tool: str,
        target: str,
        source_path: Path,
        media_type: str = "application/json",
        collection_method: str = "process-output",
        finding_ids: Optional[List[str]] = None,
    ) -> EvidenceRecord:
        source_path = Path(source_path)
        if not source_path.exists():
            raise FileNotFoundError(f"evidence source missing: {source_path}")
        evidence_id = f"evd_{uuid.uuid4().hex[:16]}"
        directory = self._dir(assessment_id, "evidence")
        destination = directory / f"{evidence_id}__{_safe_filename(source_path.name)}"
        if destination.exists():  # pragma: no cover - uuid collision safety
            destination = directory / f"{evidence_id}_{uuid.uuid4().hex[:4]}__{source_path.name}"
        shutil.copy2(source_path, destination)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            assessment_id=assessment_id,
            task_id=task_id,
            source_specialist=specialist.upper(),
            source_tool=tool,
            collected_at=utcnow(),
            target=target,
            path=str(destination.relative_to(self.assessment_dir(assessment_id))).replace("\\", "/"),
            sha256=sha256_file(destination),
            finding_ids=list(finding_ids or []),
            collection_method=collection_method,
            media_type=media_type,
        )
        with _APPEND_LOCK, open(self.assessment_dir(assessment_id) / "evidence.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
        return record

    def list_evidence(self, assessment_id: str) -> List[EvidenceRecord]:
        path = self.assessment_dir(assessment_id) / "evidence.jsonl"
        if not path.exists():
            return []
        records: List[EvidenceRecord] = []
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(EvidenceRecord.from_dict(json.loads(line)))
                except (ValueError, KeyError) as exc:
                    log.warning("skipping corrupt evidence line in %s: %s", path, exc)
                    continue
        return records

    # -- findings ------------------------------------------------------
    def record_finding(self, finding: Finding) -> Path:
        errors = finding.validate()
        if errors:
            raise ValueError("invalid finding: " + "; ".join(errors))
        directory = self._dir(finding.assessment_id, "findings")
        path = directory / f"{_safe_id(finding.finding_id, 'finding_id')}.json"
        if path.exists():
            raise FileExistsError(f"finding already exists: {finding.finding_id}")
        _atomic_write(path, json.dumps(finding.to_dict(), indent=2, ensure_ascii=False))
        return path

    def load_findings(self, assessment_id: str) -> List[Finding]:
        directory = self.assessment_dir(assessment_id) / "findings"
        if not directory.exists():
            return []
        items: List[Finding] = []
        for path in sorted(directory.glob("*.json")):
            try:
                items.append(Finding.from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError, KeyError) as exc:
                log.warning("skipping corrupt store file %s: %s", path, exc)
                continue
        return items

    def save_findings(self, assessment_id: str, findings: List[Finding]) -> Path:
        path = self.assessment_dir(assessment_id) / "findings.json"
        _atomic_write(path, json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False))
        return path

    def update_finding(self, finding: Finding) -> Path:
        directory = self._dir(finding.assessment_id, "findings")
        path = directory / f"{_safe_id(finding.finding_id, 'finding_id')}.json"
        _atomic_write(path, json.dumps(finding.to_dict(), indent=2, ensure_ascii=False))
        return path

    def get_finding(self, assessment_id: str, finding_id: str) -> Finding:
        path = self._dir(assessment_id, "findings") / f"{_safe_id(finding_id, 'finding_id')}.json"
        if not path.exists():
            raise FileNotFoundError(f"unknown finding: {finding_id}")
        return Finding.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def delete_assessment(self, assessment_id: str) -> Path:
        directory = self.assessment_dir(assessment_id)
        root = self.assessments_dir.resolve()
        target = directory.resolve()
        if root not in target.parents:  # pragma: no cover - defensive path guard
            raise ValueError(f"refusing to delete outside store: {directory}")
        shutil.rmtree(target)
        return target

    def prune_assessments(
        self, *, keep: int = 10, dry_run: bool = False
    ) -> List[Assessment]:
        """Delete finished assessments beyond the newest ``keep`` ones.

        Running/created assessments are never deleted.  Returns the pruned
        (or, with ``dry_run``, would-prune) assessments, oldest first.
        """
        items = self.list_assessments()  # newest first
        finished = [
            item
            for item in items
            if str(item.status).lower() not in {"running", "created", ""}
        ]
        excess = finished[max(0, keep):] if keep >= 0 else []
        excess.reverse()
        if not dry_run:
            for item in excess:
                self.delete_assessment(item.assessment_id)
        return excess

    # -- request / cancellation ---------------------------------------
    def save_request(self, assessment_id: str, request: Dict[str, Any]) -> Path:
        path = self.assessment_dir(assessment_id) / "request.json"
        _atomic_write(path, json.dumps(request, indent=2, ensure_ascii=False))
        return path

    def load_request(self, assessment_id: str) -> Dict[str, Any]:
        path = self.assessment_dir(assessment_id) / "request.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def request_cancel(self, assessment_id: str) -> Path:
        path = self.assessment_dir(assessment_id) / "cancel.requested"
        path.write_text(utcnow(), encoding="utf-8")
        self.audit(assessment_id).write("assessment.cancel_requested")
        return path

    def cancel_requested(self, assessment_id: str) -> bool:
        return (self.assessment_dir(assessment_id) / "cancel.requested").exists()

    # -- reports -------------------------------------------------------
    def save_report(self, assessment_id: str, markdown: str, payload: Dict[str, Any]) -> Dict[str, Path]:
        directory = self._dir(assessment_id, "reports")
        stamp = utcnow().replace(":", "").replace("-", "")[:15]
        md = directory / "report.md"
        md.write_text(markdown, encoding="utf-8")
        js = directory / f"report_{stamp}.json"
        _atomic_write(js, json.dumps(payload, indent=2, ensure_ascii=False))
        return {"markdown": md, "json": js}
