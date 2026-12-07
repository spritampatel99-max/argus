"""Privilege escalation skill wrapper (topics 27-28)."""
from __future__ import annotations

from argus.evidence import EvidenceStore


def run(target: str, action: str = "notes"):
    store = EvidenceStore()
    msg = (
        "Privesc automation is approval-gated in Argus MVP. "
        "Use manual linpeas/winpeas execution and record outputs in evidence/logs."
    )
    store.add_finding(f"Privesc note {target}", msg)
    return {"status": "needs_approval", "summary": msg, "action": action}