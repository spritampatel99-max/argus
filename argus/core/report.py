#!/usr/bin/env python3
"""Unified security report generation."""
from __future__ import annotations

import html as _html
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from .audit import audit_summary
from .correlation import asset_inventory, sort_findings
from .models import (
    Assessment,
    EvidenceRecord,
    ExecutionRecord,
    Finding,
    TaskSpec,
    VerificationStatus,
    utcnow,
)

_VERIFIED = {VerificationStatus.CONFIRMED, VerificationStatus.ACCEPTED_RISK}


def _md(value: Any, limit: int = 500) -> str:
    """Single-line, table-safe Markdown cell text.

    Escapes backslash before ``|`` (order matters), drops control chars so
    target-controlled text cannot inject headings/links into the report,
    collapses whitespace and caps length so one huge field cannot blow up
    the report.
    """
    text = str(value if value is not None else "")
    text = "".join(ch if (ch >= " " or ch in "\t") else " " for ch in text)
    text = " ".join(text.split())
    text = text.replace("\\", "\\\\").replace("|", "\\|")
    return text[:limit]


def _finding_table(findings: List[Finding]) -> List[str]:
    lines = [
        "| Severity | Confidence | Verification | Specialist | Finding | Asset |",
        "|---|---|---|---|---|---|",
    ]
    for finding in sort_findings(findings):
        lines.append(
            "| {sev} | {conf} | {ver} | {spec} | {title} | {asset} |".format(
                sev=finding.severity.value,
                conf=finding.confidence.value,
                ver=finding.verification_status.value,
                spec=finding.source_specialist,
                title=_md(finding.title),
                asset=_md(finding.affected_asset or finding.target),
            )
        )
    return lines


def _methodology_block(methodology: Optional[Dict[str, Any]]) -> List[str]:
    if not methodology:
        return ["_No methodology pack was requested for this assessment._"]
    lines: List[str] = []
    source = methodology.get("source", "ATHENA")
    lines.append(f"Source: **{source}**")
    skills = methodology.get("skills") or methodology.get("matched_skills") or []
    if skills:
        lines.append("")
        lines.append("| Skill | Why it applies |")
        lines.append("|---|---|")
        for skill in skills[:20]:
            if isinstance(skill, dict):
                lines.append(
                    f"| {_md(skill.get('name', ''))} | {_md(skill.get('reason', skill.get('description', '')))} |"
                )
    checklists = methodology.get("checklists") or []
    for checklist in checklists[:10]:
        if isinstance(checklist, dict):
            lines.append("")
            lines.append(f"**{_md(checklist.get('category', 'Checklist'))}**")
            for item in checklist.get("steps", [])[:12]:
                lines.append(f"- {_md(item)}")
    notes = methodology.get("attribution") or methodology.get("notes")
    if notes:
        lines.append("")
        lines.append(f"> {_md(notes)}")
    return lines or ["_Methodology pack was empty._"]


def build_payload(
    *,
    assessment: Assessment,
    findings: List[Finding],
    tasks: List[TaskSpec],
    executions: List[ExecutionRecord],
    evidence: List[EvidenceRecord],
    methodology: Optional[Dict[str, Any]],
    correlation_groups: List[Dict[str, Any]],
    audit_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    severity_counts = Counter(f.severity.value for f in findings)
    verification_counts = Counter(f.verification_status.value for f in findings)
    return {
        "generated_at": utcnow(),
        "assessment": assessment.to_dict(),
        "summary": {
            "findings": len(findings),
            "by_severity": dict(severity_counts),
            "by_verification": dict(verification_counts),
            "confirmed": sum(1 for f in findings if f.verification_status in _VERIFIED),
            "unverified": sum(
                1
                for f in findings
                if f.verification_status
                in {
                    VerificationStatus.UNVERIFIED,
                    VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                }
            ),
        },
        "tasks": [t.to_dict() for t in tasks],
        "executions": [e.to_dict() for e in executions],
        "findings": [f.to_dict() for f in sort_findings(findings)],
        "evidence": [e.to_dict() for e in evidence],
        "methodology": methodology or {},
        "correlation_groups": correlation_groups,
        "assets": asset_inventory(findings),
        "audit": {"counts": audit_summary(audit_records), "records": audit_records[-200:]},
    }


def build_markdown(
    *,
    assessment: Assessment,
    findings: List[Finding],
    tasks: List[TaskSpec],
    executions: List[ExecutionRecord],
    evidence: List[EvidenceRecord],
    methodology: Optional[Dict[str, Any]],
    correlation_groups: List[Dict[str, Any]],
    audit_records: List[Dict[str, Any]],
) -> str:
    severity_counts = Counter(f.severity.value for f in findings)
    confirmed = [f for f in findings if f.verification_status in _VERIFIED]
    unverified = [
        f
        for f in findings
        if f.verification_status
        in {VerificationStatus.UNVERIFIED, VerificationStatus.REQUIRES_MANUAL_VALIDATION}
    ]
    lines: List[str] = []
    lines.append(f"# Argus assessment report — {_md(assessment.name, limit=200)}")
    lines.append("")
    lines.append(f"- **Assessment ID:** `{assessment.assessment_id}`")
    lines.append(f"- **Generated:** {utcnow()}")
    lines.append(f"- **Profile:** {assessment.profile}")
    lines.append(f"- **Status:** {assessment.status}")
    lines.append(f"- **Target:** `{assessment.target.type.value}` `{assessment.target.value}`")
    lines.append(f"- **Authorization:** `{assessment.scope.authorization_id}`")
    lines.append(f"- **Allowed targets:** {', '.join(assessment.scope.allowed_targets) or '(none)'}")
    if assessment.scope.excluded_targets:
        lines.append(f"- **Excluded targets:** {', '.join(assessment.scope.excluded_targets)}")
    if assessment.scope.authorization_note:
        lines.append(f"- **Authorization note:** {_md(assessment.scope.authorization_note)}")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(
        f"{len(findings)} finding(s): "
        + ", ".join(f"{severity}: {severity_counts.get(severity, 0)}" for severity in ("critical", "high", "medium", "low", "info"))
        + f". {len(confirmed)} confirmed, {len(unverified)} unverified or awaiting manual validation."
    )
    lines.append("")
    lines.append("> Tool output is **not** proof. Only findings marked `confirmed` have been")
    lines.append("> manually validated. Everything else requires review before it is reported.")
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    lines.append("Testing was limited to the authorized allow-list above. Out-of-scope and")
    lines.append("excluded hosts are rejected by Argus before any specialist executes.")
    lines.append("")
    lines.append("## Specialist execution")
    lines.append("")
    if tasks:
        lines.append("| Specialist | Operation | Risk | Status | Exit | Error |")
        lines.append("|---|---|---|---|---|---|")
        exit_by_task = {}
        for execution in executions:
            exit_by_task[execution.task_id] = execution.exit_code
        for task in tasks:
            lines.append(
                f"| {task.specialist} | {task.operation} | {task.risk.value} | "
                f"{task.status.value} | {exit_by_task.get(task.task_id, '')} | {_md(task.error[:160])} |"
            )
    else:
        lines.append("_No specialist tasks were created._")
    lines.append("")
    lines.append("## Methodology (ATHENA)")
    lines.append("")
    lines.extend(_methodology_block(methodology))
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if findings:
        lines.extend(_finding_table(findings))
        lines.append("")
        for finding in sort_findings(findings):
            lines.append(f"### {finding.severity.value.upper()} — {_md(finding.title, limit=200)}")
            lines.append("")
            lines.append(f"- **Finding ID:** `{finding.finding_id}`")
            lines.append(f"- **Specialist / tool:** {finding.source_specialist} / {finding.source_tool}")
            lines.append(
                f"- **Confidence:** {finding.confidence.value} · **Verification:** {finding.verification_status.value}"
            )
            lines.append(f"- **Category:** {finding.category}")
            lines.append(f"- **Asset:** `{finding.affected_asset or finding.target}`")
            if finding.description:
                lines.append("")
                # Target-controlled prose must not inject fake report sections.
                desc = finding.description.strip()[:2000].replace("\n#", "\n\\#")
                if desc.startswith("#"):
                    desc = "\\" + desc
                lines.append(desc)
            if finding.remediation:
                lines.append("")
                lines.append("**Remediation**")
                for item in finding.remediation:
                    lines.append(f"- {_md(item, limit=300)}")
            if finding.references:
                lines.append("")
                lines.append("**References**")
                for item in finding.references[:20]:
                    lines.append(f"- {_md(item, limit=300)}")
            if finding.evidence:
                lines.append("")
                lines.append(f"**Evidence:** {', '.join('`' + _md(item, limit=120).replace('`', '') + '`' for item in finding.evidence)}")
            if finding.correlation_reason:
                lines.append("")
                lines.append(f"**Correlation:** {finding.correlation_reason}")
            lines.append("")
    else:
        lines.append("_No findings were produced._")
        lines.append("")

    if correlation_groups:
        lines.append("## Correlated findings")
        lines.append("")
        for group in correlation_groups:
            lines.append(
                f"- `{_md(group.get('group_id'), limit=80)}` ({_md(group.get('asset'), limit=120)}): {_md(group.get('reason'), limit=200)} — "
                + ", ".join(f"`{_md(item, limit=80)}`" for item in group.get("member_ids", []))
            )
        lines.append("")

    inventory = asset_inventory(findings)
    if inventory:
        lines.append("## Asset inventory")
        lines.append("")
        lines.append("| Asset | Findings | Specialists | Max severity |")
        lines.append("|---|---|---|---|")
        for asset, entry in inventory.items():
            raw_specialists = entry.get("specialists")
            specialists = (
                raw_specialists
                if isinstance(raw_specialists, (list, tuple, set))
                else []
            )
            specialists_text = ", ".join(str(item) for item in specialists)
            lines.append(
                f"| {_md(asset)} | {entry['findings']} | {_md(specialists_text, limit=120)} | {entry['max_severity']} |"
            )
        lines.append("")

    lines.append("## Evidence")
    lines.append("")
    if evidence:
        lines.append("| Evidence | Specialist | SHA-256 | Findings |")
        lines.append("|---|---|---|---|")
        for record in evidence:
            lines.append(
                f"| `{record.evidence_id}`<br>`{record.path}` | {record.source_specialist} | "
                f"`{record.sha256[:16]}…` | {', '.join(record.finding_ids) or '-'} |"
            )
    else:
        lines.append("_No evidence was captured._")
    lines.append("")

    lines.append("## Audit summary")
    lines.append("")
    counts = audit_summary(audit_records)
    if counts:
        for event, count in counts.items():
            lines.append(f"- `{event}`: {count}")
    else:
        lines.append("_No audit records._")
    lines.append("")

    lines.append("## Limitations")
    lines.append("")
    lines.append("- Nuclei template matches are unverified until manually reproduced.")
    lines.append("- Username presence from Sherlock is not proof of a person's identity;")
    lines.append("  matches can be stale, ambiguous, or belong to someone else.")
    lines.append("- OSINT results depend on third-party data and may be incomplete.")
    lines.append("- AI-assisted (Strix) results require human review before use.")
    lines.append("- Missing specialists are reported above; they were not simulated.")
    lines.append("")

    payload = build_payload(
        assessment=assessment,
        findings=findings,
        tasks=tasks,
        executions=executions,
        evidence=evidence,
        methodology=methodology,
        correlation_groups=correlation_groups,
        audit_records=audit_records,
    )
    payload_note = payload["summary"]
    lines.append(
        f"_Report generated by Argus. Machine-readable summary: {payload_note['findings']} findings, "
        f"{payload_note['confirmed']} confirmed._"
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# SARIF / HTML export and cross-assessment comparison
# ---------------------------------------------------------------------------

_SEVERITY_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SECURITY_SEVERITY = {"critical": "9.0", "high": "7.5", "medium": "5.0", "low": "2.5", "info": "0.0"}


def _finding_dict(finding: Any) -> Dict[str, Any]:
    return finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)


def build_sarif(
    *,
    assessment: Assessment,
    findings: List[Finding],
) -> Dict[str, Any]:
    """SARIF 2.1.0 export of normalized findings for CI/code-scanning tools."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for finding in findings:
        data = _finding_dict(finding)
        rule_id = re.sub(
            r"[^A-Za-z0-9_.-]+", "-",
            f"{data.get('source_specialist', 'ARGUS')}-{data.get('category', 'general')}",
        ).strip("-") or "ARGUS-general"
        severity = str(data.get("severity", "info")).lower()
        properties: Dict[str, Any] = {
            "security-severity": _SECURITY_SEVERITY.get(severity, "0.0"),
            "verificationStatus": data.get("verification_status", ""),
            "confidence": data.get("confidence", ""),
            "findingId": data.get("finding_id", ""),
            "specialist": data.get("source_specialist", ""),
            "tool": data.get("source_tool", ""),
        }
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"{data.get('source_specialist', '')} {data.get('category', '')}".strip()},
                "fullDescription": {"text": str(data.get("description", "") or data.get("title", ""))[:500]},
                "defaultConfiguration": {"level": _SEVERITY_LEVEL.get(severity, "note")},
                "properties": {"security-severity": _SECURITY_SEVERITY.get(severity, "0.0")},
            }
        asset = str(data.get("affected_asset") or data.get("target") or "")
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEVERITY_LEVEL.get(severity, "note"),
            "kind": "fail",
            "message": {"text": str(data.get("title", "Untitled finding"))[:2000]},
            "properties": properties,
        }
        if asset:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": asset[:500], "index": -1}}}
            ]
        if data.get("references"):
            result["properties"]["references"] = [str(r) for r in data["references"]][:20]
        results.append(result)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Argus",
                        "informationUri": "https://github.com/spritampatel99-max/argus",
                        "version": "4.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "assessmentId": assessment.assessment_id,
                    "target": assessment.target.to_dict(),
                    "authorizationId": assessment.scope.authorization_id,
                },
            }
        ],
    }


def compare_findings(
    old: Iterable[Finding], new: Iterable[Finding]
) -> Dict[str, Any]:
    """Diff two finding sets by stable dedupe key (asset + normalised title)."""

    def keyed(findings: Iterable[Finding]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for finding in findings:
            data = _finding_dict(finding)
            asset = str(data.get("affected_asset") or data.get("target") or "").lower().strip()
            title = re.sub(r"[^a-z0-9]+", " ", str(data.get("title", "")).lower()).strip()
            out[f"{asset}|{title}"] = data
        return out

    old_map, new_map = keyed(old), keyed(new)
    added = [new_map[k] for k in sorted(new_map.keys() - old_map.keys())]
    resolved = [old_map[k] for k in sorted(old_map.keys() - new_map.keys())]
    persistent = [new_map[k] for k in sorted(old_map.keys() & new_map.keys())]
    return {
        "added": added,
        "resolved": resolved,
        "still_present": persistent,
        "counts": {
            "added": len(added),
            "resolved": len(resolved),
            "still_present": len(persistent),
        },
    }


def _esc(value: Any) -> str:
    return _html.escape(str(value if value is not None else ""), quote=True)


_SEVERITY_STYLE = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}


def build_html(payload: Dict[str, Any]) -> str:
    """Standalone styled HTML report built from a report payload dict."""
    assessment = payload.get("assessment", {}) or {}
    summary = payload.get("summary", {}) or {}
    findings = payload.get("findings", []) or []
    tasks = payload.get("tasks", []) or []
    evidence = payload.get("evidence", []) or []
    target = assessment.get("target", {}) or {}
    scope = assessment.get("scope", {}) or {}

    def badge(severity: str) -> str:
        color = _SEVERITY_STYLE.get(str(severity).lower(), "#64748b")
        return (
            f'<span class="badge" style="background:{color}">{_esc(severity)}</span>'
        )

    rows = "".join(
        "<tr>"
        f"<td>{badge(f.get('severity', 'info'))}</td>"
        f"<td>{_esc(f.get('verification_status', ''))}</td>"
        f"<td>{_esc(f.get('source_specialist', ''))}</td>"
        f"<td>{_esc(f.get('title', ''))}</td>"
        f"<td>{_esc(f.get('affected_asset') or f.get('target', ''))}</td>"
        "</tr>"
        for f in findings
    ) or '<tr><td colspan="5">No findings were produced.</td></tr>'

    task_rows = "".join(
        "<tr>"
        f"<td>{_esc(t.get('specialist', ''))}</td>"
        f"<td>{_esc(t.get('operation', ''))}</td>"
        f"<td>{_esc(t.get('risk', ''))}</td>"
        f"<td>{_esc(t.get('status', ''))}</td>"
        f"<td>{_esc(t.get('error', ''))}</td>"
        "</tr>"
        for t in tasks
    ) or '<tr><td colspan="5">No specialist tasks were created.</td></tr>'

    evidence_rows = "".join(
        "<tr>"
        f"<td>{_esc(e.get('evidence_id', ''))}</td>"
        f"<td>{_esc(e.get('source_specialist', ''))}</td>"
        f"<td><code>{_esc(str(e.get('sha256', ''))[:16])}…</code></td>"
        f"<td>{_esc(e.get('path', ''))}</td>"
        "</tr>"
        for e in evidence
    ) or '<tr><td colspan="4">No evidence was captured.</td></tr>'

    detail = []
    for f in findings:
        parts = [
            f"<h3>{badge(f.get('severity', 'info'))} {_esc(f.get('title', ''))}</h3>",
            "<ul>"
            f"<li><strong>Finding ID:</strong> <code>{_esc(f.get('finding_id', ''))}</code></li>"
            f"<li><strong>Specialist / tool:</strong> {_esc(f.get('source_specialist', ''))} / {_esc(f.get('source_tool', ''))}</li>"
            f"<li><strong>Confidence:</strong> {_esc(f.get('confidence', ''))} · "
            f"<strong>Verification:</strong> {_esc(f.get('verification_status', ''))}</li>"
            f"<li><strong>Asset:</strong> <code>{_esc(f.get('affected_asset') or f.get('target', ''))}</code></li>"
            "</ul>",
        ]
        if f.get("description"):
            parts.append(f"<p>{_esc(f['description'])}</p>")
        if f.get("remediation"):
            items = "".join(f"<li>{_esc(r)}</li>" for r in f["remediation"])
            parts.append(f"<h4>Remediation</h4><ul>{items}</ul>")
        if f.get("evidence"):
            items = ", ".join(f"<code>{_esc(e)}</code>" for e in f["evidence"])
            parts.append(f"<p><strong>Evidence:</strong> {items}</p>")
        detail.append("\n".join(parts))

    counts = summary.get("by_severity", {}) or {}
    count_text = ", ".join(
        f"{sev}: {counts.get(sev, 0)}"
        for sev in ("critical", "high", "medium", "low", "info")
    )
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>Argus report {_esc(assessment.get('assessment_id', ''))}</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1100px;margin:2rem auto;"
        "padding:0 1rem;color:#0f172a;line-height:1.5}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}"
        "th,td{border:1px solid #cbd5e1;padding:.45rem .6rem;text-align:left;vertical-align:top}"
        "th{background:#f1f5f9}.badge{color:#fff;padding:.1rem .45rem;border-radius:999px;"
        "font-size:.8rem;font-weight:600;text-transform:uppercase}"
        "code{background:#f1f5f9;padding:.1rem .3rem;border-radius:4px}"
        ".callout{border-left:4px solid #ca8a04;background:#fffbeb;padding:.75rem 1rem}"
        "</style></head><body>"
        f"<h1>Argus assessment report — {_esc(assessment.get('name', ''))}</h1>"
        "<ul>"
        f"<li><strong>Assessment ID:</strong> <code>{_esc(assessment.get('assessment_id', ''))}</code></li>"
        f"<li><strong>Generated:</strong> {_esc(payload.get('generated_at', ''))}</li>"
        f"<li><strong>Profile:</strong> {_esc(assessment.get('profile', ''))}</li>"
        f"<li><strong>Status:</strong> {_esc(assessment.get('status', ''))}</li>"
        f"<li><strong>Target:</strong> <code>{_esc(target.get('type', ''))}</code> "
        f"<code>{_esc(target.get('value', ''))}</code></li>"
        f"<li><strong>Authorization:</strong> <code>{_esc(scope.get('authorization_id', ''))}</code></li>"
        "</ul>"
        "<h2>Executive summary</h2>"
        f"<p>{_esc(summary.get('findings', 0))} finding(s): {_esc(count_text)}. "
        f"{_esc(summary.get('confirmed', 0))} confirmed, "
        f"{_esc(summary.get('unverified', 0))} unverified or awaiting manual validation.</p>"
        '<p class="callout">Tool output is <strong>not</strong> proof. Only findings marked '
        "<code>confirmed</code> have been manually validated.</p>"
        "<h2>Specialist execution</h2>"
        "<table><thead><tr><th>Specialist</th><th>Operation</th><th>Risk</th>"
        f"<th>Status</th><th>Error</th></tr></thead><tbody>{task_rows}</tbody></table>"
        "<h2>Findings</h2>"
        "<table><thead><tr><th>Severity</th><th>Verification</th><th>Specialist</th>"
        f"<th>Finding</th><th>Asset</th></tr></thead><tbody>{rows}</tbody></table>"
        + "\n".join(detail)
        + "<h2>Evidence</h2>"
        "<table><thead><tr><th>Evidence</th><th>Specialist</th><th>SHA-256</th>"
        f"<th>Path</th></tr></thead><tbody>{evidence_rows}</tbody></table>"
        "<p><em>Generated by Argus. See report.md / report JSON for the full record.</em></p>"
        "</body></html>\n"
    )
