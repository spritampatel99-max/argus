"""Web skill wrapper (topics 14-26)."""
from __future__ import annotations

from argus.brain import Brain
from argus.evidence import EvidenceStore


def run(target: str, action: str = "ffuf"):
    store = EvidenceStore()
    brain = Brain(store)
    if action == "ffuf":
        url = target if target.startswith("http") else f"http://{target}/FUZZ"
        res = brain.ffuf(url)
    elif action == "curl":
        url = target if target.startswith("http") else f"http://{target}"
        res = brain.curl_url(url)
    else:
        return {"status": "failed", "summary": f"Unsupported web action: {action}"}
    store.add_finding(f"Web {action} {target}", res.summary)
    return res.to_dict()