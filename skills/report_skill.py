"""Report skill wrapper (topic 29)."""
from __future__ import annotations

from argus.evidence import EvidenceStore


def run(target: str = "", action: str = "summarize"):
    store = EvidenceStore()
    evidence = store.list_evidence()
    lines = [
        "# Argus Report Summary",
        "",
        f"- Target context: {target or 'n/a'}",
        f"- Evidence files: {len(evidence)}",
        "",
        "## Evidence",
    ]
    lines.extend([f"- {p}" for p in evidence] or ["- none"])
    report = "\n".join(lines) + "\n"
    out = store.base_dir / "report_summary.md"
    out.write_text(report, encoding="utf-8")
    store.add_finding("Report generated", f"Saved summary to {out}")
    return {"status": "success", "summary": f"Report written: {out}", "report_file": str(out)}