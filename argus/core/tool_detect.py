#!/usr/bin/env python3
"""Cross-platform tool detection.

Detection only: never installs, downloads, or changes system settings. Reads
rules from the toolkit profile when present, otherwise uses built-in defaults.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

READY = "installed-and-ready"
UNCONFIGURED = "installed-but-not-configured"
MISSING = "missing"
INCOMPATIBLE = "incompatible-version"
DEPENDENCY_MISSING = "dependency-missing"
RUNTIME_UNAVAILABLE = "runtime-unavailable"
NEEDS_USER = "requires-user-configuration"
UNKNOWN = "unknown"

DEFAULT_TOOLS: List[Dict[str, Any]] = [
    {"name": "python", "display": "Python 3", "kind": "executable", "required": True,
     "commands": ["python3", "python", "py"], "version_args": ["--version"],
     "version_regex": r"(?i)Python\s+(\d+\.\d+\.\d+)", "capabilities": ["runtime"]},
    {"name": "git", "display": "Git", "kind": "executable", "required": False,
     "commands": ["git"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["source-control"]},
    {"name": "node", "display": "Node.js", "kind": "executable", "required": False,
     "commands": ["node"], "version_args": ["--version"], "version_regex": r"v?(\d+\.\d+\.\d+)",
     "capabilities": ["runtime"]},
    {"name": "npm", "display": "npm", "kind": "executable", "required": False,
     "commands": ["npm"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["packages"]},
    {"name": "docker", "display": "Docker", "kind": "executable", "required": False,
     "commands": ["docker"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["containers"]},
    {"name": "docker-compose", "display": "Docker Compose", "kind": "executable", "required": False,
     "commands": ["docker"], "version_args": ["compose", "version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["containers"], "requires": ["docker"]},
    {"name": "opencode", "display": "OpenCode", "kind": "executable", "required": True,
     "commands": ["opencode"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["ui", "model-selection"]},
    {"name": "ollama", "display": "Ollama", "kind": "executable", "required": False,
     "commands": ["ollama"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["local-llm"]},
    {"name": "freellmapi", "display": "FreeLLMAPI gateway", "kind": "http", "required": False,
     "health_url": "http://127.0.0.1:3001/v1/models", "capabilities": ["online-llm-gateway"]},
    {"name": "argus", "display": "ARGUS", "kind": "path", "required": True,
     "paths": ["$HOME/Projects/argus/main.py", "$HOME/argus/main.py", "/opt/argus/main.py"],
     "capabilities": ["orchestration"]},
    {"name": "nmap", "display": "Nmap", "kind": "executable", "required": False,
     "commands": ["nmap"], "version_args": ["--version"], "version_regex": r"(?i)nmap\s+(\d+\.\d+)",
     "capabilities": ["network-scan"]},
    {"name": "wireshark", "display": "Wireshark / tshark", "kind": "executable", "required": False,
     "commands": ["tshark", "wireshark"], "version_args": ["--version"],
     "version_regex": r"(\d+\.\d+\.\d+)", "capabilities": ["packet-analysis"]},
    {"name": "burpsuite", "display": "Burp Suite", "kind": "executable", "required": False,
     "commands": ["burpsuite"], "capabilities": ["web-proxy"]},
    {"name": "metasploit", "display": "Metasploit", "kind": "executable", "required": False,
     "commands": ["msfconsole"], "version_args": ["--version"],
     "version_regex": r"(\d+\.\d+\.\d+)", "capabilities": ["exploitation"]},
    {"name": "nuclei", "display": "Nuclei (VIGIL)", "kind": "executable", "required": False,
     "commands": ["nuclei"], "version_args": ["-version"], "version_regex": r"v(\d+\.\d+\.\d+)",
     "capabilities": ["template-scan"]},
    {"name": "spiderfoot", "display": "SpiderFoot (HERMES)", "kind": "executable", "required": False,
     "commands": ["spiderfoot"], "fallback_paths": ["/usr/share/spiderfoot/sf.py"],
     "version_args": ["-V"], "version_regex": r"SpiderFoot\s+(\d+\.\d+\.\d+)",
     "capabilities": ["osint"]},
    {"name": "sherlock", "display": "Sherlock (ECHO)", "kind": "executable", "required": False,
     "commands": ["sherlock"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["username-osint"]},
    {"name": "strix", "display": "Strix (VANGUARD)", "kind": "executable", "required": False,
     "commands": ["strix"], "version_args": ["--version"], "version_regex": r"(\d+\.\d+\.\d+)",
     "capabilities": ["ai-app-testing"], "requires": ["docker"]},
]


def _expand(value: Any) -> str:
    text = os.path.expanduser(os.path.expandvars(str(value)))
    text = re.sub(r"%([A-Za-z_][A-Za-z0-9_]*)%", lambda m: os.environ.get(m.group(1), m.group(0)), text)
    return text


def _which(command: str) -> Optional[str]:
    expanded = _expand(command)
    if os.path.sep in expanded or (os.altsep and os.altsep in expanded):
        return expanded if os.path.isfile(expanded) else None
    return shutil.which(expanded)


def _run_version(path: str, args: List[str], regex: Optional[str]) -> tuple[Optional[str], str]:
    try:
        proc = subprocess.run([path, *args], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if regex:
        match = re.search(regex, output)
        if match:
            return (match.group(1) if match.groups() else match.group(0)), output.strip()[:400]
    return (output.strip().splitlines()[0][:200] if output.strip() else None), output.strip()[:400]


def _http_ok(url: str) -> bool:
    try:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=3) as response:  # noqa: S310 - fixed local URLs
            return 200 <= response.status < 300
    except Exception:
        return False


def load_definitions(toolkit_root: Optional[str | Path] = None, family: Optional[str] = None) -> List[Dict[str, Any]]:
    if toolkit_root and family and yaml is not None:
        path = Path(toolkit_root) / "profiles" / family / "tool-detection.yaml"
        if path.is_file():
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                data = None
            if isinstance(data, dict) and isinstance(data.get("tools"), list):
                return data["tools"]
    return DEFAULT_TOOLS


def detect_tool(definition: Dict[str, Any], detected: Dict[str, Any]) -> Dict[str, Any]:
    name = str(definition.get("name") or "")
    result: Dict[str, Any] = {
        "name": name,
        "display": definition.get("display") or name,
        "kind": definition.get("kind", "executable"),
        "required": bool(definition.get("required", False)),
        "capabilities": list(definition.get("capabilities") or []),
        "status": MISSING,
        "path": "",
        "version": None,
        "install": definition.get("install") or {},
    }

    requires = list(definition.get("requires") or [])
    missing_dep = [dep for dep in requires if detected.get(dep, {}).get("status") != READY]
    if missing_dep:
        result["status"] = DEPENDENCY_MISSING
        result["missing_dependencies"] = missing_dep
        return result

    kind = result["kind"]
    if kind == "http":
        url = _expand(definition.get("health_url") or "")
        result["path"] = url
        result["status"] = READY if _http_ok(url) else RUNTIME_UNAVAILABLE
        return result

    if kind == "path":
        for candidate in definition.get("paths") or []:
            expanded = _expand(candidate)
            if os.path.isfile(expanded):
                result["path"] = expanded
                result["status"] = READY
                return result
        return result

    path = None
    for command in definition.get("commands") or []:
        path = _which(command)
        if path:
            break
    if not path:
        for candidate in definition.get("fallback_paths") or []:
            candidate = _expand(candidate)
            if os.path.isfile(candidate):
                path = candidate
                break
    if not path:
        return result

    result["path"] = path
    version, raw = _run_version(path, list(definition.get("version_args") or []), definition.get("version_regex"))
    result["version"] = version
    result["raw_version"] = raw
    result["status"] = READY if version else UNCONFIGURED
    return result


def detect_all(definitions: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    defs = definitions or DEFAULT_TOOLS
    detected: Dict[str, Dict[str, Any]] = {}
    # Two passes so `requires` can resolve regardless of order.
    for definition in defs:
        name = str(definition.get("name") or "")
        detected[name] = {"status": UNKNOWN}
    for definition in defs:
        name = str(definition.get("name") or "")
        detected[name] = detect_tool(definition, detected)
    return [detected[str(d.get("name") or "")] for d in defs]


def summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for item in results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "total": len(results),
        "ready": counts.get(READY, 0),
        "missing": counts.get(MISSING, 0) + counts.get(DEPENDENCY_MISSING, 0) + counts.get(RUNTIME_UNAVAILABLE, 0),
        "counts": counts,
    }
