"""Recon skill wrapper (topics 3-6)."""
from __future__ import annotations

from argus.brain import Brain
from argus.evidence import EvidenceStore


def run(target: str, action: str = "nmap"):
    store = EvidenceStore()
    brain = Brain(store)
    if action == "nmap":
        res = brain.nmap(target)
    elif action == "curl":
        res = brain.curl_url(target if target.startswith("http") else f"http://{target}")
    else:
        return {"status": "failed", "summary": f"Unsupported recon action: {action}"}
    store.add_finding(f"Recon {action} {target}", res.summary)
    return res.to_dict()