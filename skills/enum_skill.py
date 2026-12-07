"""Enumeration skill wrapper (topics 7-13)."""
from __future__ import annotations

from argus.brain import Brain
from argus.evidence import EvidenceStore


def run(target: str, action: str = "curl"):
    store = EvidenceStore()
    brain = Brain(store)
    if action == "curl":
        url = target if target.startswith("http") else f"http://{target}"
        res = brain.curl_url(url)
    else:
        return {"status": "failed", "summary": f"Unsupported enum action: {action}"}
    store.add_finding(f"Enum {action} {target}", res.summary)
    return res.to_dict()