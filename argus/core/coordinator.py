#!/usr/bin/env python3
"""ARGUS as head coordinator for its five specialist agents.

The coordinator is configuration-driven (``config/coordinator.yaml``) and is
the single place that decides:

* which agents exist and what each is allowed to do (role + operations),
* the default ``scope.permitted_operations`` for an assessment (fail-closed:
  every operation name a planned specialist may run, nothing else),
* the execution order in which work is distributed to agents
  (passive -> active -> destructive; stable within a tier), and
* per-agent limits (concurrency, tier gating, timeout ceilings).

It never executes tools itself and never grants approvals: scope,
authorization windows and risk approvals stay in
:mod:`argus.core.scope` / the orchestrator.  The coordinator only *plans*
the distribution; the orchestrator still enforces every gate per task.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # PyYAML is a core dependency; degrade to built-in defaults if absent.
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

SPECIALISTS: Tuple[str, ...] = ("ATHENA", "HERMES", "ECHO", "VIGIL", "VANGUARD")

# Built-in role map (mirrors config/coordinator.yaml; kept in code so the
# coordinator works even without a config directory).
_DEFAULT_ROLES: Dict[str, Dict[str, Any]] = {
    "ATHENA": {"role": "methodology", "tier": "passive", "operations": ["methodology", "triage_guidance", "report_guidance"]},
    "HERMES": {"role": "osint", "tier": "passive", "operations": ["passive_intel", "active_intel"]},
    "ECHO": {"role": "username_osint", "tier": "passive", "operations": ["username_lookup"]},
    "VIGIL": {"role": "template_vulnerability_scan", "tier": "active", "operations": ["template_scan", "tech_scan", "exposure_scan", "misconfig_scan", "cve_scan", "tls_scan", "network_scan"]},
    "VANGUARD": {"role": "app_assessment_and_validation", "tier": "active", "operations": ["app_assessment", "exploit_validation"]},
}

_TIER_ORDER = {"passive": 0, "active": 1, "destructive": 2}


def _load_yaml(path: Path) -> Dict[str, Any]:
    if yaml is None or not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


class ArgusCoordinator:
    """Head/coordinator: plans and distributes work to the five agents."""

    def __init__(
        self,
        *,
        policies: Optional[Dict[str, Any]] = None,
        config: Optional[Dict[str, Any]] = None,
        config_path: Optional[Path] = None,
    ):
        self.policies = policies or {}
        if config is None and config_path is not None:
            config = _load_yaml(Path(config_path))
        self.config = config or {}
        agents_cfg = self.config.get("agents") if isinstance(self.config, dict) else None
        self.agents: Dict[str, Dict[str, Any]] = {}
        for name in SPECIALISTS:
            merged = dict(_DEFAULT_ROLES[name])
            extra = (agents_cfg or {}).get(name.lower()) or (agents_cfg or {}).get(name) or {}
            if isinstance(extra, dict):
                merged.update(extra)
            self.agents[name] = merged
        coord_cfg = self.config.get("coordinator") if isinstance(self.config, dict) else None
        self.settings: Dict[str, Any] = coord_cfg if isinstance(coord_cfg, dict) else {}

    # -- roles ---------------------------------------------------------
    def specialist_names(self) -> List[str]:
        return list(SPECIALISTS)

    def describe(self) -> List[Dict[str, Any]]:
        return [{"name": name, **self.agents[name]} for name in SPECIALISTS]

    def operations_for(self, specialist: str) -> List[str]:
        name = str(specialist or "").strip().upper()
        policy_ops = (self.policies.get("operations") or {}).get(name) if self.policies else None
        if policy_ops:
            return list(policy_ops)
        return list(self.agents.get(name, {}).get("operations", []))

    def default_permitted_operations(self, specialists: Iterable[str]) -> List[str]:
        """Ordered union of operations for *specialists* (coordinator default).

        Used to populate ``scope.permitted_operations`` when the operator did
        not specify it, so ScopePolicy.check_operation fails closed on any
        operation outside the plan.
        """
        out: List[str] = []
        for name in specialists:
            for op in self.operations_for(str(name)):
                if op not in out:
                    out.append(op)
        return out

    # -- distribution --------------------------------------------------
    def _risk_tier(self, specialist: str, operation: str) -> str:
        risk_by_op = (self.policies.get("risk_by_operation") or {}) if self.policies else {}
        risk = str(risk_by_op.get(f"{specialist}.{operation}", "")).lower()
        if risk in _TIER_ORDER:
            return risk
        if operation == "exploit_validation":
            return "destructive"
        if specialist in self.agents:
            return str(self.agents[specialist].get("tier", "active"))
        return "active"

    def distribute(
        self,
        steps: Sequence[Tuple[str, str, Dict[str, Any]]],
        *,
        ready: Optional[Dict[str, bool]] = None,
    ) -> List[Tuple[str, str, Dict[str, Any]]]:
        """Order planned steps for execution: passive, then active, then destructive.

        Stable within each tier (profile order is preserved).  Steps for an
        agent reported not-ready are moved after ready agents in the same
        tier, not dropped — the orchestrator still decides blocked/failed.
        """
        ready = ready or {}

        def key(indexed: Tuple[int, Tuple[str, str, Dict[str, Any]]]) -> Tuple[int, int, int]:
            idx, (specialist, operation, _settings) = indexed
            tier = _TIER_ORDER.get(self._risk_tier(specialist, operation), 1)
            not_ready = 0 if ready.get(str(specialist).upper(), True) else 1
            return (tier, not_ready, idx)

        return [step for _idx, step in sorted(enumerate(steps), key=key)]

    def plan(self, steps: Sequence[Tuple[str, str, Dict[str, Any]]]) -> Dict[str, Any]:
        """Human/audit-readable distribution plan (no execution, no approvals)."""
        return {
            "coordinator": "argus",
            "agents": self.describe(),
            "steps": [
                {
                    "order": i + 1,
                    "specialist": specialist,
                    "operation": operation,
                    "risk_tier": self._risk_tier(specialist, operation),
                    "settings": dict(settings or {}),
                }
                for i, (specialist, operation, settings) in enumerate(self.distribute(steps))
            ],
            "permitted_operations": self.default_permitted_operations(
                [name for name, _op, _s in steps]
            ),
        }


def normalize_settings_by_specialist(
    settings: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, Dict[str, Any]]:
    """Upper-case specialist keys so API callers may use 'hermes' or 'HERMES'."""
    out: Dict[str, Dict[str, Any]] = {}
    for key, value in (settings or {}).items():
        out[str(key).strip().upper()] = dict(value or {})
    return out
