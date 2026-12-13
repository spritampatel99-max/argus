#!/usr/bin/env python3
"""Argus specialist integrations.

Each specialist is an adapter around an upstream tool.  Adapters never own
scope, approvals, evidence or reporting: :mod:`argus.core` owns those.  This
keeps every integration independently enable/disable-able and testable.
"""
from __future__ import annotations

from .base import (
    BaseIntegration,
    IntegrationBlocked,
    IntegrationError,
    IntegrationExecutionFailed,
    IntegrationNotAvailable,
    IntegrationResult,
    ProcessOutcome,
    RawArtifact,
)

__all__ = [
    "BaseIntegration",
    "IntegrationBlocked",
    "IntegrationError",
    "IntegrationExecutionFailed",
    "IntegrationNotAvailable",
    "IntegrationResult",
    "ProcessOutcome",
    "RawArtifact",
]
