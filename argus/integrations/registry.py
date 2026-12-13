#!/usr/bin/env python3
"""Specialist registry and capability discovery."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Type

from ..core.config import load_integrations
from .athena.adapter import AthenaIntegration
from .base import BaseIntegration
from .echo.adapter import EchoIntegration
from .hermes.adapter import HermesIntegration
from .vanguard.adapter import VanguardIntegration
from .vigil.adapter import VigilIntegration

ADAPTERS: Dict[str, Type[BaseIntegration]] = {
    "ATHENA": AthenaIntegration,
    "HERMES": HermesIntegration,
    "ECHO": EchoIntegration,
    "VIGIL": VigilIntegration,
    "VANGUARD": VanguardIntegration,
}

SPECIALIST_ORDER = ["ATHENA", "HERMES", "ECHO", "VIGIL", "VANGUARD"]

SPECIALIST_INFO: Dict[str, Dict[str, str]] = {
    "ATHENA": {
        "name": "ATHENA",
        "upstream": "https://github.com/elementalsouls/Claude-BugHunter",
        "license": "MIT (code) / CC-BY-4.0 (skill content)",
        "role": "Methodology, triage and reporting guidance from Agent Skills",
        "component": "Claude-BugHunter",
    },
    "HERMES": {
        "name": "HERMES",
        "upstream": "https://github.com/smicallef/spiderfoot",
        "license": "MIT",
        "role": "OSINT and external attack-surface intelligence",
        "component": "SpiderFoot",
    },
    "ECHO": {
        "name": "ECHO",
        "upstream": "https://github.com/sherlock-project/sherlock",
        "license": "MIT",
        "role": "Username and public-profile discovery",
        "component": "Sherlock",
    },
    "VIGIL": {
        "name": "VIGIL",
        "upstream": "https://github.com/projectdiscovery/nuclei",
        "license": "MIT",
        "role": "Template-driven vulnerability and exposure scanning",
        "component": "Nuclei",
    },
    "VANGUARD": {
        "name": "VANGUARD",
        "upstream": "https://github.com/usestrix/strix",
        "license": "Apache-2.0",
        "role": "AI-assisted application assessment and exploit validation",
        "component": "Strix",
    },
}


class IntegrationRegistry:
    """Owns one adapter instance per specialist."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        *,
        store: Optional[Any] = None,
        runner: Optional[Any] = None,
        adapters: Optional[Dict[str, BaseIntegration]] = None,
    ):
        self._document = config if config is not None else load_integrations()
        self._entries = dict(self._document.get("integrations") or {})
        self._settings = dict(self._document.get("settings") or {})
        self.store = store
        self.runner = runner
        self._adapters: Dict[str, BaseIntegration] = dict(adapters or {})
        self._detections: Dict[str, Dict[str, Any]] = {}
        if not self._adapters:
            self._build()

    def _build(self) -> None:
        for name in SPECIALIST_ORDER:
            entry = self._entries.get(name.lower(), {})
            if not isinstance(entry, dict):
                entry = {}
            instance = dict(entry)
            # Global settings act as adapter defaults: an explicit per-adapter
            # value always wins.
            if self._settings.get("default_timeout_seconds") and "timeout_seconds" not in instance:
                instance["timeout_seconds"] = self._settings["default_timeout_seconds"]
            if (
                self._settings.get("max_findings_per_specialist")
                and "max_findings" not in instance
            ):
                instance["max_findings"] = self._settings["max_findings_per_specialist"]
            instance.setdefault("settings", self._settings)
            adapter_cls = ADAPTERS[name]
            self._adapters[name] = adapter_cls(instance, store=self.store, runner=self.runner)

    # -- access --------------------------------------------------------
    def names(self) -> List[str]:
        return [name for name in SPECIALIST_ORDER if name in self._adapters]

    def get(self, name: str) -> BaseIntegration:
        key = str(name or "").strip().upper()
        if key not in self._adapters:
            raise KeyError(f"unknown specialist: {name}")
        return self._adapters[key]

    def enabled(self, name: str) -> bool:
        key = str(name or "").strip().upper()
        entry = self._entries.get(key.lower(), {})
        if not isinstance(entry, dict):
            return True
        return bool(entry.get("enabled", True))

    def available(self) -> List[str]:
        return [name for name in self.names() if self.enabled(name)]

    def list(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        for name in self.names():
            info: Dict[str, Any] = dict(SPECIALIST_INFO.get(name, {}))
            info.update(
                {
                    "enabled": self.enabled(name),
                    "role": self._adapters[name].role,
                    "tool": self._adapters[name].tool,
                }
            )
            items.append(info)
        return items

    # -- detection / capabilities -------------------------------------
    def detect(self, name: str, *, refresh: bool = False) -> Dict[str, Any]:
        key = str(name or "").strip().upper()
        adapter = self.get(key)
        if refresh or key not in self._detections:
            try:
                self._detections[key] = adapter.detect()
            except Exception as exc:  # detection must never crash the CLI
                self._detections[key] = {
                    "name": key,
                    "installed": False,
                    "ready": False,
                    "message": f"detection failed: {exc}",
                }
        result = dict(self._detections[key])
        result["enabled"] = self.enabled(key)
        return result

    def detect_all(self, *, refresh: bool = False) -> List[Dict[str, Any]]:
        return [self.detect(name, refresh=refresh) for name in self.names()]

    def capabilities(self, name: Optional[str] = None) -> Any:
        if name:
            adapter = self.get(name)
            caps = dict(adapter.capabilities())
            caps["enabled"] = self.enabled(name)
            return caps
        return {
            "specialists": {
                key: {**self.capabilities(key)} for key in self.names()
            },
            "settings": dict(self._settings),
        }

    def health(self, name: str) -> Dict[str, Any]:
        adapter = self.get(name)
        result = adapter.health_check()
        result["enabled"] = self.enabled(name)
        result["specialist"] = dict(SPECIALIST_INFO.get(str(name).upper(), {}))
        return result

    def settings(self) -> Dict[str, Any]:
        return dict(self._settings)

    def entry(self, name: str) -> Dict[str, Any]:
        entry = self._entries.get(str(name).lower(), {})
        return dict(entry) if isinstance(entry, dict) else {}

    def describe_enabled(self) -> Iterable[str]:
        return self.available()
