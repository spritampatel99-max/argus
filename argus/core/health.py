#!/usr/bin/env python3
"""Unified health reports for the platform, toolkit, providers and ARGUS."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

from . import providers, tool_detect, toolkit, usb_guard
from .platform_info import detect_platform


def platform_report() -> Dict[str, Any]:
    return detect_platform()


def _family() -> str:
    return "windows" if os.name == "nt" else "kali"


def toolkit_report(explicit: Optional[str] = None) -> Dict[str, Any]:
    status = toolkit.toolkit_status(explicit)
    root = status.get("root") or None
    definitions = tool_detect.load_definitions(root, _family())
    results = tool_detect.detect_all(definitions)
    status["tools"] = results
    status["tool_summary"] = tool_detect.summary(results)
    return status


def providers_report() -> Dict[str, Any]:
    return providers.check_providers()


def _specialists_report() -> Dict[str, Any]:
    try:
        from ..integrations.registry import IntegrationRegistry

        registry = IntegrationRegistry()
        detections = registry.detect_all()
        return {
            "ok": True,
            "specialists": detections,
            "ready": [item.get("name") for item in detections if item.get("ready")],
        }
    except Exception as exc:  # noqa: BLE001 - health must never crash the CLI
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "specialists": []}


def doctor_report(explicit: Optional[str] = None) -> Dict[str, Any]:
    platform = platform_report()
    toolkit_info = toolkit_report(explicit)
    provider_info = providers_report()
    specialists = _specialists_report()

    store_root = Path(os.environ.get("ARGUS_DATA_DIR") or Path.home())
    evidence = store_root / "evidence"
    write_safe = True
    write_error = ""
    try:
        store_root = usb_guard.host_data_root()
        evidence = store_root / "evidence"
        usb_guard.assert_host_write(evidence)
    except usb_guard.USBWriteBlocked as exc:
        write_safe = False
        write_error = str(exc)

    problems: list[str] = []
    if not platform.get("supported"):
        problems.append("Host profile is not Windows 10/11 or Kali.")
    if not toolkit_info.get("found"):
        problems.append("Cyber AI Toolkit USB not detected (last approved config will be used if present).")
    elif not toolkit_info.get("valid"):
        problems.append("Toolkit configuration failed validation.")
    elif not toolkit_info.get("trusted"):
        problems.append("Toolkit device identity is uncertain; writes are blocked.")
    if not provider_info.get("any_available"):
        problems.append("No AI provider is reachable; offline/deterministic mode only.")
    if not write_safe:
        problems.append(f"Host write validation failed: {write_error}")
    missing_required = [
        item["name"] for item in toolkit_info.get("tools", [])
        if item.get("required") and item.get("status") != tool_detect.READY
    ]
    if missing_required:
        problems.append(f"Required tools missing/not ready: {', '.join(missing_required)}")

    return {
        "ok": not problems,
        "platform": platform,
        "toolkit": toolkit_info,
        "providers": provider_info,
        "specialists": specialists,
        "storage": {
            "host_data_root": str(store_root),
            "evidence_root": str(evidence),
            "write_safe": write_safe,
            "error": write_error,
        },
        "problems": problems,
    }
