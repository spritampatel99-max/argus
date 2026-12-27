#!/usr/bin/env python3
"""Configuration loading with sane defaults.

Configuration is optional: Argus must start even when ``config/`` is absent.
Environment variables override the two main file locations:

* ``ARGUS_CONFIG_DIR`` – directory containing ``integrations.yaml``/``policies.yaml``
* ``ARGUS_INTEGRATIONS_CONFIG`` / ``ARGUS_POLICIES_CONFIG`` – exact file paths
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any, Dict

try:  # PyYAML is already an Argus dependency, but keep startup non-fatal.
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_DIR = REPO_ROOT / "config"

DEFAULT_POLICIES: Dict[str, Any] = {
    "version": 1,
    "required_authorization": True,
    "risk": {
        "passive": {"requires_approval": False, "requires_destructive_approval": False},
        "active": {"requires_approval": True, "requires_destructive_approval": False},
        "destructive": {"requires_approval": True, "requires_destructive_approval": True},
    },
    "limits": {
        "default_timeout_seconds": 600,
        "max_timeout_seconds": 3600,
        "max_concurrency": 3,
        "max_findings_per_specialist": 500,
        "max_tasks": 25,
    },
    "operations": {
        "ATHENA": ["methodology", "triage_guidance", "report_guidance"],
        "HERMES": ["passive_intel", "active_intel"],
        "ECHO": ["username_lookup"],
        "VIGIL": ["template_scan"],
        "VANGUARD": ["app_assessment", "exploit_validation"],
    },
    "risk_by_operation": {
        "ATHENA.methodology": "passive",
        "ATHENA.triage_guidance": "passive",
        "ATHENA.report_guidance": "passive",
        "HERMES.passive_intel": "passive",
        "HERMES.active_intel": "active",
        "ECHO.username_lookup": "passive",
        "VIGIL.template_scan": "active",
        "VANGUARD.app_assessment": "active",
        "VANGUARD.exploit_validation": "destructive",
    },
}

DEFAULT_INTEGRATIONS: Dict[str, Any] = {
    "version": 1,
    "settings": {
        "default_timeout_seconds": 600,
        "max_findings_per_specialist": 500,
    },
    "integrations": {
        "athena": {
            "enabled": True,
            "skills_path": "",
            "max_skill_bytes": 12000,
            "methodology_categories": [],
        },
        "hermes": {
            "enabled": True,
            "home": "",
            "python": "",
            "sf_script": "sf.py",
            "timeout_seconds": 900,
            "max_threads": 3,
            "passive_modules": [
                "sfp_dnsresolve",
                "sfp_dnsraw",
                "sfp_dnscommonsrv",
                "sfp_whois",
                "sfp_sslcert",
                "sfp_crt",
                "sfp_certspotter",
                "sfp_spider",
                "sfp_robots",
                "sfp_sitemap",
                "sfp_pageinfo",
                "sfp_webframework",
                "sfp_webserver",
                "sfp_cookie",
                "sfp_errors",
                "sfp_strangeheaders",
                "sfp_webanalytics",
                "sfp_google_tag_manager",
                "sfp_archiveorg",
                "sfp_commoncrawl",
            ],
            "active_modules": [
                "sfp_dnsbrute",
                "sfp_dnszonexfer",
                "sfp_portscan_tcp",
                "sfp_tool_nmap",
                "sfp_tool_whatweb",
                "sfp_tool_wafw00f",
                "sfp_tool_testsslsh",
            ],
            "third_party_modules": [],
        },
        "echo": {
            "enabled": True,
            "binary": "sherlock",
            "timeout_seconds": 300,
            "request_timeout_seconds": 20,
            "local_site_data": True,
            "max_sites": 0,
            "no_txt": True,
        },
        "vigil": {
            "enabled": True,
            "binary": "nuclei",
            "timeout_seconds": 900,
            "rate_limit": 25,
            "concurrency": 10,
            "request_timeout": 10,
            "require_signed_templates": True,
            "severities": ["low", "medium", "high", "critical"],
            "profiles": {
                "exposure": {"tags": ["exposure", "misconfig", "tech"]},
                "tech": {"tags": ["tech", "detect"]},
                "misconfig": {"tags": ["misconfig", "exposure"], "severities": ["low", "medium", "high", "critical"]},
                "cves": {"tags": ["cve"], "severities": ["medium", "high", "critical"]},
                "network": {"tags": ["dns", "ssl", "tcp"], "severities": ["info", "low", "medium", "high", "critical"]},
                "tls": {"tags": ["ssl", "tls"], "severities": ["info", "low", "medium", "high"]},
                "custom": {"templates": []},
            },
            "templates_dir": "",
        },
        "vanguard": {
            "enabled": True,
            "binary": "strix",
            "timeout_seconds": 3600,
            "scan_mode": "standard",
            "use_instruction_file": True,
            "instruction_file_categories": ["web_security"],
            "max_turns": 60,
            "require_docker": True,
            "require_llm_env": True,
            "llm_env_vars": ["STRIX_LLM"],
            "api_key_env_vars": ["LLM_API_KEY"],
            "runs_dir": "strix_runs",
            "artifact_candidates": [
                "report.json",
                "findings.json",
                "vulnerabilities.json",
                "results.json",
                "findings/findings.json",
            ],
        },
    },
}


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _load(path: Path) -> Dict[str, Any]:
    if yaml is None or not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def config_dir() -> Path:
    return Path(os.environ.get("ARGUS_CONFIG_DIR", str(DEFAULT_CONFIG_DIR))).expanduser()


def integrations_path() -> Path:
    return Path(
        os.environ.get("ARGUS_INTEGRATIONS_CONFIG", str(config_dir() / "integrations.yaml"))
    ).expanduser()


def policies_path() -> Path:
    return Path(
        os.environ.get("ARGUS_POLICIES_CONFIG", str(config_dir() / "policies.yaml"))
    ).expanduser()


def load_integrations() -> Dict[str, Any]:
    return _merge(DEFAULT_INTEGRATIONS, _load(integrations_path()))


def load_policies() -> Dict[str, Any]:
    return _merge(DEFAULT_POLICIES, _load(policies_path()))


def risk_for_operation(specialist: str, operation: str, policies: Dict[str, Any]) -> str:
    key = f"{specialist.upper()}.{operation}"
    mapping = policies.get("risk_by_operation", {})
    value = mapping.get(key, "active")
    return str(value).lower()
