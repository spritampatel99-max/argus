#!/usr/bin/env python3
"""Assessment profiles.

A profile is a list of (specialist, operation, settings) steps.  Steps are
filtered by the adapter's declared target types, so a profile is a *plan*, not a
promise that every specialist will run.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

Step = Tuple[str, str, Dict[str, Any]]

DEFAULT_OPERATION: Dict[str, str] = {
    "ATHENA": "methodology",
    "HERMES": "passive_intel",
    "ECHO": "username_lookup",
    "VIGIL": "template_scan",
    "VANGUARD": "app_assessment",
}

PROFILES: Dict[str, List[Step]] = {
    "methodology": [
        ("ATHENA", "methodology", {}),
    ],
    "osint": [
        ("ATHENA", "methodology", {}),
        ("HERMES", "passive_intel", {}),
        ("ECHO", "username_lookup", {}),
    ],
    "recon": [
        ("ATHENA", "methodology", {}),
        ("HERMES", "passive_intel", {}),
        ("VIGIL", "tech_scan", {}),
    ],
    "web": [
        ("ATHENA", "methodology", {}),
        ("HERMES", "passive_intel", {}),
        ("VIGIL", "template_scan", {"profile": "exposure"}),
        ("VANGUARD", "app_assessment", {}),
    ],
    "external": [
        ("ATHENA", "methodology", {}),
        ("HERMES", "active_intel", {}),
        ("VIGIL", "template_scan", {"profile": "exposure"}),
        ("VANGUARD", "app_assessment", {}),
    ],
    "full": [
        ("ATHENA", "methodology", {}),
        ("HERMES", "passive_intel", {}),
        ("ECHO", "username_lookup", {}),
        ("VIGIL", "template_scan", {"profile": "tech"}),
        ("VIGIL", "template_scan", {"profile": "exposure"}),
        ("VANGUARD", "app_assessment", {}),
    ],
    "validate": [
        ("ATHENA", "triage_guidance", {}),
        ("VIGIL", "template_scan", {"profile": "exposure"}),
        ("VANGUARD", "exploit_validation", {}),
    ],
    "custom": [],
}

PROFILE_DESCRIPTIONS = {
    "methodology": "ATHENA methodology and checklists only; no target traffic.",
    "osint": "Passive OSINT (HERMES) plus username enumeration (ECHO).",
    "recon": "Passive OSINT, methodology, and Nuclei technology detection.",
    "web": "Web-focused: passive OSINT, exposure templates, and Strix app review.",
    "external": "Active external assessment: active SpiderFoot modules, templates, Strix.",
    "full": "All applicable specialists. Active steps still need approval.",
    "validate": "Triage guidance, focused templates, and Strix exploit validation.",
    "custom": "Explicit --specialists list; no implicit steps.",
}


def build_steps(
    profile: str,
    *,
    specialists: Optional[List[str]] = None,
    settings_by_specialist: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Step]:
    """Return the configured steps for a profile or explicit specialist list."""
    # Normalize keys so API callers using 'hermes' are not silently ignored
    # (the CLI already upper-cases; programmatic callers may not).
    settings_by_specialist = {
        str(k).strip().upper(): dict(v or {}) for k, v in (settings_by_specialist or {}).items()
    }
    if specialists:
        steps: List[Step] = []
        for raw in specialists:
            name = str(raw or "").strip().upper()
            if not name:
                continue
            overrides = dict(settings_by_specialist.get(name, {}))
            operation = str(overrides.pop("operation", "") or DEFAULT_OPERATION.get(name, ""))
            if not operation:
                raise ValueError(f"no default operation for specialist {name}; pass settings")
            steps.append((name, operation, overrides))
        return steps
    key = str(profile or "").strip().lower()
    if key not in PROFILES:
        raise ValueError(
            f"unknown profile '{profile}'; available: {', '.join(sorted(PROFILES))}"
        )
    steps = []
    for name, operation, settings in PROFILES[key]:
        merged = dict(settings)
        merged.update(settings_by_specialist.get(name, {}))
        operation = str(merged.pop("operation", operation) or operation)
        steps.append((name, operation, merged))
    return steps
