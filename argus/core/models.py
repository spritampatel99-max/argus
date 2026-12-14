#!/usr/bin/env python3
"""Strict data models shared by every Argus specialist integration.

The models intentionally use enums for values that drive security decisions
(severity, confidence, verification, risk, approval).  Free-form strings are
kept for descriptive fields only.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utcnow() -> str:
    """Timezone-aware UTC timestamp with a trailing Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def string_list(value: Any) -> List[str]:
    """Normalize a config value into a list of non-empty strings.

    A bare string is one entry, never an iterable of characters: hand-written
    YAML such as ``allow: example.com`` must not turn into ``["e", "x", ...]``.
    """
    if value is None:
        return []
    if isinstance(value, str):
        items: List[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    for item in items:
        text = str(item).strip()
        if text:
            out.append(text)
    return out


class _StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - convenience only
        return self.value


class Severity(_StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(_StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class VerificationStatus(_StrEnum):
    UNVERIFIED = "unverified"
    REQUIRES_MANUAL_VALIDATION = "requires_manual_validation"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    ACCEPTED_RISK = "accepted_risk"


class FalsePositiveStatus(_StrEnum):
    NOT_REVIEWED = "not_reviewed"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    CONFIRMED_FALSE_POSITIVE = "confirmed_false_positive"
    REVIEWED = "reviewed"


class RiskLevel(_StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"
    DESTRUCTIVE = "destructive"


class ApprovalStatus(_StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


class TaskStatus(_StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


class TargetType(_StrEnum):
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    URL = "url"
    IP = "ip"
    CIDR = "cidr"
    ASN = "asn"
    EMAIL = "email"
    USERNAME = "username"
    REPO = "repo"
    PATH = "path"


class ValidationError(ValueError):
    """Raised when a task, finding or assessment fails strict validation."""

    def __init__(self, errors: List[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def _enum(enum_cls, value: Any, default: Any) -> Any:
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(str(value).strip().lower())
    except (ValueError, AttributeError):
        return default


def _primitive(value: Any) -> Any:
    """Recursively convert dataclasses / enums / tuples into JSON-safe values."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, dict):
        return {str(k): _primitive(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_primitive(v) for v in value]
    return value


def _safe_timeout(value: Any, default: int = 600) -> int:
    try:
        parsed = int(float(value)) if isinstance(value, str) and value.strip() else int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return default
    return parsed if 1 <= parsed <= 86400 else default


def _uuid(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


# ---------------------------------------------------------------------------
# Target / scope / task
# ---------------------------------------------------------------------------

@dataclass
class Target:
    type: TargetType
    value: str
    label: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"type": self.type.value, "value": self.value, "label": self.label}

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Target":
        return Target(
            type=_enum(TargetType, data.get("type"), TargetType.DOMAIN),
            value=str(data.get("value", "")).strip(),
            label=str(data.get("label", "")),
        )


@dataclass
class Scope:
    authorization_id: str = ""
    authorization_note: str = ""
    allowed_targets: List[str] = field(default_factory=list)
    excluded_targets: List[str] = field(default_factory=list)
    permitted_operations: List[str] = field(default_factory=list)
    window_start: str = ""
    window_end: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "authorization_note": self.authorization_note,
            "allowed_targets": list(self.allowed_targets),
            "excluded_targets": list(self.excluded_targets),
            "permitted_operations": list(self.permitted_operations),
            "window_start": self.window_start,
            "window_end": self.window_end,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Scope":
        return Scope(
            authorization_id=str(data.get("authorization_id", "")).strip(),
            authorization_note=str(data.get("authorization_note", "")),
            allowed_targets=string_list(data.get("allowed_targets", [])),
            excluded_targets=string_list(data.get("excluded_targets", [])),
            permitted_operations=string_list(data.get("permitted_operations", [])),
            window_start=str(data.get("window_start", "")),
            window_end=str(data.get("window_end", "")),
        )


@dataclass
class Approval:
    required: bool = True
    status: ApprovalStatus = ApprovalStatus.PENDING
    approved_by: str = ""
    approved_at: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "required": self.required,
            "status": self.status.value,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "note": self.note,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Approval":
        return Approval(
            required=bool(data.get("required", True)),
            status=_enum(ApprovalStatus, data.get("status"), ApprovalStatus.PENDING),
            approved_by=str(data.get("approved_by", "")),
            approved_at=str(data.get("approved_at", "")),
            note=str(data.get("note", "")),
        )


@dataclass
class TaskSpec:
    task_id: str
    assessment_id: str
    specialist: str
    operation: str
    target: Target
    scope: Scope
    risk: RiskLevel = RiskLevel.PASSIVE
    approval: Approval = field(default_factory=Approval)
    settings: Dict[str, Any] = field(default_factory=dict)
    requested_by: str = "opencode"
    created_at: str = field(default_factory=utcnow)
    timeout_seconds: int = 600
    status: TaskStatus = TaskStatus.PENDING
    result_ref: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "assessment_id": self.assessment_id,
            "specialist": self.specialist,
            "operation": self.operation,
            "target": self.target.to_dict(),
            "scope": self.scope.to_dict(),
            "risk": self.risk.value,
            "approval": self.approval.to_dict(),
            "settings": _primitive(self.settings),
            "requested_by": self.requested_by,
            "created_at": self.created_at,
            "timeout_seconds": self.timeout_seconds,
            "status": self.status.value,
            "result_ref": self.result_ref,
            "error": self.error,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "TaskSpec":
        return TaskSpec(
            task_id=str(data.get("task_id", "")),
            assessment_id=str(data.get("assessment_id", "")),
            specialist=str(data.get("specialist", "")).upper(),
            operation=str(data.get("operation", "")),
            target=Target.from_dict(data.get("target", {})),
            scope=Scope.from_dict(data.get("scope", {})),
            # Unknown/corrupt risk must fail MOST restrictive, never downgrade to PASSIVE.
            risk=_enum(RiskLevel, data.get("risk"), RiskLevel.DESTRUCTIVE),
            approval=Approval.from_dict(data.get("approval", {})),
            settings=dict(data.get("settings", {})),
            requested_by=str(data.get("requested_by", "opencode")),
            created_at=str(data.get("created_at", utcnow())),
            timeout_seconds=_safe_timeout(data.get("timeout_seconds")),
            status=_enum(TaskStatus, data.get("status"), TaskStatus.PENDING),
            result_ref=str(data.get("result_ref", "")),
            error=str(data.get("error", "")),
        )

    def validate(
        self,
        *,
        allowed_specialists: Optional[List[str]] = None,
        max_timeout_seconds: int = 3600,
    ) -> List[str]:
        errors: List[str] = []
        if not self.task_id:
            errors.append("task_id is required")
        if not self.assessment_id:
            errors.append("assessment_id is required")
        if not self.specialist:
            errors.append("specialist is required")
        elif allowed_specialists and self.specialist not in allowed_specialists:
            errors.append(f"unknown specialist: {self.specialist}")
        if not self.operation:
            errors.append("operation is required")
        if not self.target.value:
            errors.append("target.value is required")
        if not self.scope.authorization_id:
            errors.append("scope.authorization_id is required")
        if not self.scope.allowed_targets:
            errors.append("scope.allowed_targets must not be empty")
        upper = max(5, int(max_timeout_seconds))
        if not isinstance(self.timeout_seconds, int) or not (
            5 <= self.timeout_seconds <= upper
        ):
            errors.append(f"timeout_seconds must be between 5 and {upper}")
        if not isinstance(self.settings, dict):
            errors.append("settings must be an object")
        return errors


# ---------------------------------------------------------------------------
# Findings / evidence / executions
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    finding_id: str
    assessment_id: str
    source_specialist: str
    source_tool: str
    title: str
    description: str = ""
    category: str = "general"
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.LOW
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    target: str = ""
    affected_asset: str = ""
    evidence: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    remediation: List[str] = field(default_factory=list)
    first_seen: str = field(default_factory=utcnow)
    last_seen: str = field(default_factory=utcnow)
    raw_result_reference: str = ""
    false_positive_status: FalsePositiveStatus = FalsePositiveStatus.NOT_REVIEWED
    task_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    related_finding_ids: List[str] = field(default_factory=list)
    correlation_group: str = ""
    correlation_reason: str = ""
    triage_note: str = ""
    triaged_by: str = ""
    triaged_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "assessment_id": self.assessment_id,
            "source_specialist": self.source_specialist,
            "source_tool": self.source_tool,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "verification_status": self.verification_status.value,
            "target": self.target,
            "affected_asset": self.affected_asset,
            "evidence": list(self.evidence),
            "references": list(self.references),
            "remediation": list(self.remediation),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "raw_result_reference": self.raw_result_reference,
            "false_positive_status": self.false_positive_status.value,
            "task_id": self.task_id,
            "metadata": _primitive(self.metadata),
            "related_finding_ids": list(self.related_finding_ids),
            "correlation_group": self.correlation_group,
            "correlation_reason": self.correlation_reason,
            "triage_note": self.triage_note,
            "triaged_by": self.triaged_by,
            "triaged_at": self.triaged_at,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Finding":
        return Finding(
            finding_id=str(data.get("finding_id", "")),
            assessment_id=str(data.get("assessment_id", "")),
            source_specialist=str(data.get("source_specialist", "")).upper(),
            source_tool=str(data.get("source_tool", "")),
            title=str(data.get("title", "")).strip(),
            description=str(data.get("description", "")),
            category=str(data.get("category", "general")),
            severity=_enum(Severity, data.get("severity"), Severity.INFO),
            confidence=_enum(Confidence, data.get("confidence"), Confidence.LOW),
            verification_status=_enum(
                VerificationStatus, data.get("verification_status"), VerificationStatus.UNVERIFIED
            ),
            target=str(data.get("target", "")),
            affected_asset=str(data.get("affected_asset", "")),
            evidence=string_list(data.get("evidence", [])),
            references=string_list(data.get("references", [])),
            remediation=string_list(data.get("remediation", [])),
            first_seen=str(data.get("first_seen", utcnow())),
            last_seen=str(data.get("last_seen", utcnow())),
            raw_result_reference=str(data.get("raw_result_reference", "")),
            false_positive_status=_enum(
                FalsePositiveStatus, data.get("false_positive_status"), FalsePositiveStatus.NOT_REVIEWED
            ),
            task_id=str(data.get("task_id", "")),
            metadata=dict(data.get("metadata", {})),
            related_finding_ids=string_list(data.get("related_finding_ids", [])),
            correlation_group=str(data.get("correlation_group", "")),
            correlation_reason=str(data.get("correlation_reason", "")),
            triage_note=str(data.get("triage_note", "")),
            triaged_by=str(data.get("triaged_by", "")),
            triaged_at=str(data.get("triaged_at", "")),
        )

    @staticmethod
    def create(
        *,
        assessment_id: str,
        source_specialist: str,
        source_tool: str,
        title: str,
        **kwargs: Any,
    ) -> "Finding":
        return Finding(
            finding_id=kwargs.pop("finding_id", _uuid("fnd")),
            assessment_id=assessment_id,
            source_specialist=source_specialist.upper(),
            source_tool=source_tool,
            title=title.strip() or "Untitled finding",
            **kwargs,
        )

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not self.finding_id:
            errors.append("finding_id is required")
        if not self.assessment_id:
            errors.append("assessment_id is required")
        if not self.source_specialist:
            errors.append("source_specialist is required")
        if not self.source_tool:
            errors.append("source_tool is required")
        if not self.title:
            errors.append("title is required")
        if not isinstance(self.severity, Severity):
            errors.append("severity must be a Severity enum")
        if not isinstance(self.verification_status, VerificationStatus):
            errors.append("verification_status must be a VerificationStatus enum")
        return errors

    def dedupe_key(self) -> str:
        """Stable key used by the correlation engine (never deletes findings)."""
        asset = self.affected_asset.lower().strip()
        title = re.sub(r"[^a-z0-9]+", " ", self.title.lower()).strip()
        return f"{asset}|{title}"

    def fingerprint(self) -> str:
        return hashlib.sha256(self.dedupe_key().encode("utf-8")).hexdigest()[:16]


@dataclass
class EvidenceRecord:
    evidence_id: str
    assessment_id: str
    task_id: str
    source_specialist: str
    source_tool: str
    collected_at: str
    target: str
    path: str
    sha256: str
    finding_ids: List[str] = field(default_factory=list)
    collection_method: str = "process-output"
    verification_state: VerificationStatus = VerificationStatus.UNVERIFIED
    media_type: str = "application/json"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "assessment_id": self.assessment_id,
            "task_id": self.task_id,
            "source_specialist": self.source_specialist,
            "source_tool": self.source_tool,
            "collected_at": self.collected_at,
            "target": self.target,
            "path": self.path,
            "sha256": self.sha256,
            "finding_ids": list(self.finding_ids),
            "collection_method": self.collection_method,
            "verification_state": self.verification_state.value,
            "media_type": self.media_type,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "EvidenceRecord":
        return EvidenceRecord(
            evidence_id=str(data.get("evidence_id", "")),
            assessment_id=str(data.get("assessment_id", "")),
            task_id=str(data.get("task_id", "")),
            source_specialist=str(data.get("source_specialist", "")),
            source_tool=str(data.get("source_tool", "")),
            collected_at=str(data.get("collected_at", utcnow())),
            target=str(data.get("target", "")),
            path=str(data.get("path", "")),
            sha256=str(data.get("sha256", "")),
            finding_ids=[str(v) for v in data.get("finding_ids", [])],
            collection_method=str(data.get("collection_method", "process-output")),
            verification_state=_enum(
                VerificationStatus, data.get("verification_state"), VerificationStatus.UNVERIFIED
            ),
            media_type=str(data.get("media_type", "application/json")),
        )


@dataclass
class ExecutionRecord:
    execution_id: str
    assessment_id: str
    task_id: str
    specialist: str
    operation: str
    status: TaskStatus
    started_at: str = field(default_factory=utcnow)
    finished_at: str = ""
    exit_code: Optional[int] = None
    command: List[str] = field(default_factory=list)
    stdout_ref: str = ""
    stderr_ref: str = ""
    error: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "assessment_id": self.assessment_id,
            "task_id": self.task_id,
            "specialist": self.specialist,
            "operation": self.operation,
            "status": self.status.value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "command": list(self.command),
            "stdout_ref": self.stdout_ref,
            "stderr_ref": self.stderr_ref,
            "error": self.error,
            "metadata": _primitive(self.metadata),
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "ExecutionRecord":
        return ExecutionRecord(
            execution_id=str(data.get("execution_id", "")),
            assessment_id=str(data.get("assessment_id", "")),
            task_id=str(data.get("task_id", "")),
            specialist=str(data.get("specialist", "")),
            operation=str(data.get("operation", "")),
            status=_enum(TaskStatus, data.get("status"), TaskStatus.PENDING),
            started_at=str(data.get("started_at", utcnow())),
            finished_at=str(data.get("finished_at", "")),
            exit_code=data.get("exit_code"),
            command=[str(v) for v in data.get("command", [])],
            stdout_ref=str(data.get("stdout_ref", "")),
            stderr_ref=str(data.get("stderr_ref", "")),
            error=str(data.get("error", "")),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass
class Assessment:
    assessment_id: str
    name: str
    created_at: str
    target: Target
    scope: Scope
    profile: str = "custom"
    status: str = "created"
    requested_by: str = "opencode"
    task_ids: List[str] = field(default_factory=list)
    finding_ids: List[str] = field(default_factory=list)
    specialists: List[str] = field(default_factory=list)
    created_by: str = "argus"
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "name": self.name,
            "created_at": self.created_at,
            "target": self.target.to_dict(),
            "scope": self.scope.to_dict(),
            "profile": self.profile,
            "status": self.status,
            "requested_by": self.requested_by,
            "task_ids": list(self.task_ids),
            "finding_ids": list(self.finding_ids),
            "specialists": list(self.specialists),
            "created_by": self.created_by,
            "notes": self.notes,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "Assessment":
        return Assessment(
            assessment_id=str(data.get("assessment_id", "")),
            name=str(data.get("name", "")),
            created_at=str(data.get("created_at", utcnow())),
            target=Target.from_dict(data.get("target", {})),
            scope=Scope.from_dict(data.get("scope", {})),
            profile=str(data.get("profile", "custom")),
            status=str(data.get("status", "created")),
            requested_by=str(data.get("requested_by", "opencode")),
            task_ids=[str(v) for v in data.get("task_ids", [])],
            finding_ids=[str(v) for v in data.get("finding_ids", [])],
            specialists=[str(v) for v in data.get("specialists", [])],
            created_by=str(data.get("created_by", "argus")),
            notes=str(data.get("notes", "")),
        )

    @staticmethod
    def create(
        *, target: Target, scope: Scope, profile: str, name: str = "", requested_by: str = "opencode"
    ) -> "Assessment":
        assessment_id = _uuid("asm")
        return Assessment(
            assessment_id=assessment_id,
            name=name or f"{target.type.value}:{target.value}",
            created_at=utcnow(),
            target=target,
            scope=scope,
            profile=profile,
            requested_by=requested_by,
        )
