#!/usr/bin/env python3
"""Cross-tool finding correlation.

Correlation never deletes anything.  Every finding keeps its source provenance;
grouping is recorded on the finding and repeated in the report.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Tuple
from urllib.parse import urlparse

from .models import Finding, Severity, VerificationStatus

_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

_STOPWORDS = {
    "the", "and", "for", "with", "from", "this", "that", "possible", "potential",
    "detected", "found", "exposed", "exposure", "issue", "vulnerability", "security",
    "server", "service", "using", "test", "scan", "result", "open", "port",
}


def _tokens(*values: str) -> set:
    text = " ".join(v or "" for v in values).lower()
    words = re.findall(r"[a-z0-9]+", text)
    return {w for w in words if len(w) > 2 and w not in _STOPWORDS}


def normalize_asset(value: str) -> str:
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        host = urlparse(value).hostname or value
    elif "/" in value and not value.replace("/", "").isdigit():
        host = value.split("/", 1)[0]
    else:
        host = value
    if host.startswith("["):  # bracketed IPv6, optionally with a port
        host = host[1 : host.index("]")] if "]" in host else host
    else:
        try:
            ipaddress.ip_address(host)  # bare IPv4/IPv6 has no port suffix
        except ValueError:
            if host.count(":") == 1:  # host:port
                host = host.split(":", 1)[0]
    host = host.strip().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _jaccard(left: set, right: set) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


@dataclass
class CorrelationGroup:
    group_id: str
    reason: str
    member_ids: List[str] = field(default_factory=list)
    asset: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "group_id": self.group_id,
            "reason": self.reason,
            "asset": self.asset,
            "member_ids": list(self.member_ids),
        }


def _asset_of(finding: Finding) -> str:
    candidate = finding.affected_asset or finding.target
    asset = normalize_asset(candidate)
    if not asset:
        asset = normalize_asset(finding.target)
    return asset


def correlate(findings: Iterable[Finding]) -> Tuple[List[Finding], List[CorrelationGroup]]:
    """Annotate findings with correlation metadata and return groups.

    Two findings are grouped when they share an asset and one of:
    * identical normalised title,
    * title/description token Jaccard >= 0.6,
    * one is an OSINT asset discovery and the other references the asset or a
      subdomain of it.
    """
    items = list(findings)
    groups: List[CorrelationGroup] = []
    grouped: set = set()

    # 1. Same-asset similarity (including cross-tool duplicates).
    for index, left in enumerate(items):
        if left.finding_id in grouped:
            continue
        left_asset = _asset_of(left)
        left_tokens = _tokens(left.title, left.description, left.category)
        members = [left]
        reason = ""
        for right in items[index + 1:]:
            if right.finding_id in grouped or right.finding_id == left.finding_id:
                continue
            right_asset = _asset_of(right)
            if not left_asset or left_asset != right_asset:
                continue
            right_tokens = _tokens(right.title, right.description, right.category)
            same_title = (
                re.sub(r"[^a-z0-9]+", " ", left.title.lower()).strip()
                == re.sub(r"[^a-z0-9]+", " ", right.title.lower()).strip()
            )
            similarity = _jaccard(left_tokens, right_tokens)
            if same_title:
                members.append(right)
                reason = reason or "same normalised title on the same asset"
            elif similarity >= 0.6:
                members.append(right)
                reason = reason or f"similar title/description (Jaccard {similarity:.2f}) on the same asset"

        if len(members) > 1:
            group = CorrelationGroup(
                group_id=f"cor_{uuid.uuid4().hex[:10]}",
                reason=reason,
                member_ids=[member.finding_id for member in members],
                asset=left_asset,
            )
            for member in members:
                grouped.add(member.finding_id)
                member.correlation_group = group.group_id
                member.correlation_reason = reason
                member.related_finding_ids = sorted(
                    set(member.related_finding_ids)
                    | {other.finding_id for other in members if other.finding_id != member.finding_id}
                )
                if member.verification_status not in {
                    VerificationStatus.CONFIRMED,
                    VerificationStatus.ACCEPTED_RISK,
                }:
                    member.metadata.setdefault("possible_duplicate", True)
            groups.append(group)

    # 2. OSINT asset discovery -> application finding relationship.
    osint = [f for f in items if f.source_specialist in {"HERMES", "ECHO"}]
    app = [f for f in items if f.source_specialist not in {"HERMES", "ECHO"}]
    for discovery in osint:
        asset = _asset_of(discovery)
        if not asset:
            continue
        related: List[str] = []
        for finding in app:
            host = _asset_of(finding)
            if not host:
                continue
            if host == asset or host.endswith("." + asset) or asset.endswith("." + host):
                related.append(finding.finding_id)
                finding.metadata.setdefault("osint_asset_sources", [])
                if discovery.finding_id not in finding.metadata["osint_asset_sources"]:
                    finding.metadata["osint_asset_sources"].append(discovery.finding_id)
        if related:
            discovery.related_finding_ids = sorted(set(discovery.related_finding_ids) | set(related))
            discovery.metadata.setdefault("related_application_findings", related)

    return items, groups


def asset_inventory(findings: Iterable[Finding]) -> Dict[str, Dict[str, object]]:
    """Group findings by asset for the report's asset view."""
    inventory: Dict[str, Dict[str, object]] = {}
    for finding in findings:
        asset = _asset_of(finding) or "(unknown)"
        entry = inventory.setdefault(
            asset, {"asset": asset, "findings": 0, "specialists": set(), "max_severity": "info"}
        )
        current = entry["findings"]
        entry["findings"] = (current if isinstance(current, int) else 0) + 1
        specialists = entry["specialists"]
        if isinstance(specialists, set):
            specialists.add(finding.source_specialist)
        if _SEVERITY_RANK.get(finding.severity, 0) > _SEVERITY_RANK.get(
            Severity(str(entry["max_severity"])), 0
        ):
            entry["max_severity"] = finding.severity.value
    for entry in inventory.values():
        specialists = entry.get("specialists")
        if isinstance(specialists, set):
            entry["specialists"] = sorted(specialists)
    return dict(sorted(inventory.items()))


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -_SEVERITY_RANK.get(f.severity, 0),
            0 if f.verification_status == VerificationStatus.CONFIRMED else 1,
            f.title.lower(),
        ),
    )
