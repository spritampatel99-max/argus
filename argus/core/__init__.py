"""Core orchestration primitives for the Argus multi-specialist platform.

This package is deliberately independent of any upstream tool.  It owns the
assessment lifecycle, scope/approval enforcement, the common finding model,
evidence hashing, correlation and reporting.
"""

from .models import (
    Approval,
    ApprovalStatus,
    Assessment,
    Confidence,
    EvidenceRecord,
    ExecutionRecord,
    Finding,
    RiskLevel,
    Scope,
    Severity,
    Target,
    TargetType,
    TaskSpec,
    TaskStatus,
    VerificationStatus,
    utcnow,
)
from .scope import ScopeError, ScopePolicy, validate_target
from .store import AssessmentStore

__all__ = [
    "Approval",
    "ApprovalStatus",
    "Assessment",
    "AssessmentStore",
    "Confidence",
    "EvidenceRecord",
    "ExecutionRecord",
    "Finding",
    "RiskLevel",
    "Scope",
    "ScopeError",
    "ScopePolicy",
    "Severity",
    "Target",
    "TargetType",
    "TaskSpec",
    "TaskStatus",
    "VerificationStatus",
    "utcnow",
    "validate_target",
]
