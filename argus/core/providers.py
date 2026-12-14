#!/usr/bin/env python3
"""AI provider detection (detect-only).

Supports the local Ollama runtime and the user-managed FreeLLMAPI gateway.
Never installs, starts, or downloads anything. Model selection stays with
OpenCode; ARGUS only reports availability.
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict, List

DEFAULT_OLLAMA = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
DEFAULT_FREELLMAPI = os.environ.get("FREELLMAPI_BASE_URL", "http://127.0.0.1:3001")

CANDIDATE_MODELS = ["qwen2.5-coder:14b", "qwen3:8b"]


_MAX_BODY = 1_000_000
_MAX_MODELS = 500


def _get_json(url: str, timeout: float = 3.0) -> Any:
    timeout = max(0.1, min(float(timeout or 3.0), 10.0))
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - configured local endpoints
        # Cap the read: a hostile/broken endpoint must not OOM the detect path.
        raw = response.read(_MAX_BODY + 1)
        if len(raw) > _MAX_BODY:
            raise ValueError(f"provider response exceeds {_MAX_BODY} bytes")
        return json.loads(raw.decode("utf-8", errors="replace"))


def check_ollama(base_url: str = DEFAULT_OLLAMA) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    result: Dict[str, Any] = {
        "provider": "ollama",
        "base_url": base,
        "available": False,
        "endpoint": f"{base}/api/tags",
        "models": [],
        "candidate_models": [],
        "error": "",
    }
    try:
        data = _get_json(f"{base}/api/tags")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    names: List[str] = []
    if isinstance(data, dict):
        for item in data.get("models") or []:
            if isinstance(item, dict) and item.get("name"):
                if len(names) < _MAX_MODELS:
                    names.append(str(item["name"]))
    result["available"] = True
    result["models"] = sorted(names)
    result["candidate_models"] = [
        {"id": model, "present": model in names} for model in CANDIDATE_MODELS
    ]
    return result


def check_freellmapi(base_url: str = DEFAULT_FREELLMAPI) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    result: Dict[str, Any] = {
        "provider": "freellmapi",
        "base_url": base,
        "available": False,
        "endpoint": f"{base}/v1/models",
        "models": [],
        "error": "",
    }
    try:
        data = _get_json(f"{base}/v1/models")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    names: List[str] = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if isinstance(item, dict) and item.get("id"):
                if len(names) < _MAX_MODELS:
                    names.append(str(item["id"]))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("id"):
                if len(names) < _MAX_MODELS:
                    names.append(str(item["id"]))
    result["available"] = True
    result["models"] = sorted(names)
    return result


def check_providers(
    ollama_url: str = DEFAULT_OLLAMA,
    freellmapi_url: str = DEFAULT_FREELLMAPI,
) -> Dict[str, Any]:
    ollama = check_ollama(ollama_url)
    freellmapi = check_freellmapi(freellmapi_url)
    return {
        "policy": {
            "budget": "zero",
            "free_only": True,
            "model_selection_owner": "opencode",
            "argus_override_model_selection": False,
            "auto_download": False,
            "store_weights_on_usb": False,
        },
        "ollama": ollama,
        "freellmapi": freellmapi,
        "any_available": bool(ollama["available"] or freellmapi["available"]),
        "message": _message(ollama, freellmapi),
    }


def _message(ollama: Dict[str, Any], freellmapi: Dict[str, Any]) -> str:
    if not ollama["available"] and not freellmapi["available"]:
        return "No AI provider is reachable. Offline/deterministic operation remains available."
    parts = []
    if ollama["available"]:
        present = [c["id"] for c in ollama["candidate_models"] if c["present"]]
        parts.append(f"Ollama reachable ({len(ollama['models'])} models; candidates present: {present or 'none'})")
    if freellmapi["available"]:
        parts.append(f"FreeLLMAPI reachable ({len(freellmapi['models'])} models)")
    return "; ".join(parts) + ". Model choice belongs to OpenCode."
