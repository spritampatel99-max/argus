#!/usr/bin/env python3
"""ATHENA — security methodology and triage knowledge specialist.

ATHENA is a knowledge layer, not a command executor.  It discovers Agent Skills
from an operator-provided Claude-BugHunter install, maps assessment categories
to relevant methodologies, and returns checklists and attribution.  It never
runs upstream scripts or slash commands.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from ...core.models import TaskSpec
from ..base import BaseIntegration, IntegrationResult, RawArtifact
from .skill_loader import SkillIndex, env_skill_roots

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

DEFAULT_ROOTS = ["~/.claude/skills", "~/.agents/skills", "~/.config/agent-skills"]


class AthenaIntegration(BaseIntegration):
    name = "ATHENA"
    display_name = "ATHENA"
    role = "Security research methodology and triage guidance"
    upstream = "https://github.com/elementalsouls/Claude-BugHunter"
    license = "MIT (code) / CC-BY-4.0 (skill content)"
    tool = "claude-bughunter-skills"

    def __init__(self, config=None, *, store=None, runner=None):
        super().__init__(config, store=store, runner=runner)
        self._index: SkillIndex | None = None
        self._map: Dict[str, Any] | None = None

    # -- discovery -----------------------------------------------------
    def skill_roots(self) -> List[str]:
        configured = self.config.get("skills_path") or self.config.get("skills_paths") or []
        if isinstance(configured, str):
            configured = [configured] if configured else []
        roots = [str(item) for item in configured if str(item).strip()]
        roots.extend(env_skill_roots())
        for fallback in DEFAULT_ROOTS:
            path = Path(fallback).expanduser()
            if path.is_dir():
                roots.append(str(path))
        # De-duplicate while preserving order.
        seen: set = set()
        unique: List[str] = []
        for root in roots:
            key = str(Path(root).expanduser())
            if key not in seen:
                seen.add(key)
                unique.append(root)
        return unique

    def index(self, *, refresh: bool = False) -> SkillIndex:
        if self._index is None or refresh:
            self._index = SkillIndex.discover(
                self.skill_roots(),
                max_skill_bytes=int(self.config.get("max_skill_bytes", 12000) or 12000),
            )
        return self._index

    def capability_map(self) -> Dict[str, Any]:
        if self._map is None:
            path = Path(__file__).resolve().parent / "capability_map.yaml"
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) if yaml else {}
            except (OSError, ValueError):
                data = {}
            self._map = data if isinstance(data, dict) else {}
        return self._map or {}

    # -- contract ------------------------------------------------------
    def detect(self) -> Dict[str, Any]:
        index = self.index(refresh=True)
        roots = [str(root) for root in index.roots]
        installed = len(index.skills) > 0
        return {
            "name": self.name,
            "installed": installed,
            "ready": installed,
            "type": "security knowledge and methodology",
            "version": f"skills={len(index.skills)}",
            "path": roots[0] if roots else "",
            "skills_roots": roots,
            "skills_found": len(index.skills),
            "dependencies": [],
            "config": "valid" if installed else "skills path not found",
            "message": (
                f"Loaded metadata for {len(index.skills)} skill(s)."
                if installed
                else "No Claude-BugHunter skills found. Set ARGUS_ATHENA_SKILLS or install the skill bundle."
            ),
            "licenses": ["MIT", "CC-BY-4.0"],
            "upstream": self.upstream,
        }

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "operations": ["methodology", "triage_guidance", "report_guidance"],
            "target_types": ["domain", "hostname", "url", "ip", "cidr", "asn", "email", "username", "repo", "path"],
            "risk_by_operation": {
                "methodology": "passive",
                "triage_guidance": "passive",
                "report_guidance": "passive",
            },
            "requires_authorization": True,
            "executes_commands": False,
            "limitations": [
                "Provides knowledge only; does not run Claude Code slash commands.",
                "Skill content is read from the operator's install and is not redistributed.",
                "A methodology recommendation is not evidence that a target is vulnerable.",
            ],
        }

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        roots = self.skill_roots()
        if not roots:
            warnings.append("no skills root configured or discovered")
        for root in roots:
            if not Path(root).expanduser().is_dir():
                warnings.append(f"skills root does not exist: {root}")
        if yaml is None:
            warnings.append("PyYAML is unavailable; frontmatter parsing is limited")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    def prepare_task(self, task: TaskSpec) -> TaskSpec:
        task = super().prepare_task(task)
        if task.operation == "methodology" and not (
            task.settings.get("category") or task.settings.get("categories") or task.settings.get("terms")
        ):
            # The adapter can still infer from the target; nothing to reject.
            pass
        return task

    def _categories_for(self, task: TaskSpec) -> List[str]:
        requested = task.settings.get("categories") or task.settings.get("category")
        mapping = self.capability_map().get("categories", {})
        if isinstance(requested, str):
            requested = [requested]
        if not requested:
            configured = self.config.get("methodology_categories") or []
            if isinstance(configured, str):
                configured = [configured]
            requested = [item for item in configured if str(item) in mapping]
        if requested:
            return [str(item) for item in requested if str(item) in mapping]
        target_type = task.target.type.value
        inferred = {
            "username": "identity",
            "email": "identity",
            "domain": "osint",
            "hostname": "osint",
            "ip": "infrastructure",
            "cidr": "infrastructure",
            "url": "web_security",
            "repo": "web_security",
            "path": "web_security",
            "asn": "osint",
        }.get(target_type, "web_security")
        return [inferred]

    def _pack_for(self, task: TaskSpec) -> Dict[str, Any]:
        mapping = self.capability_map().get("categories", {})
        categories = self._categories_for(task)
        index = self.index()
        skills: List[Dict[str, Any]] = []
        seen_skills: set = set()
        checklists: List[Dict[str, Any]] = []
        for category in categories:
            entry = mapping.get(category)
            if not isinstance(entry, dict):
                continue
            for meta in index.match(entry.get("skills", [])):
                key = meta.name.lower()
                if key in seen_skills:
                    continue
                seen_skills.add(key)
                skills.append(
                    {
                        **meta.to_dict(),
                        "category": category,
                        "reason": f"recommended for {category}",
                    }
                )
            checklists.append(
                {
                    "category": category,
                    "steps": list(entry.get("checklist", [])),
                }
            )
        # If the upstream install has extra skills whose names match the task,
        # surface them as read-only suggestions (never execute them).
        terms = [task.settings.get("query", ""), task.target.type.value, *categories]
        for meta in index.search([t for t in terms if t], limit=5):
            key = meta.name.lower()
            if key in seen_skills:
                continue
            seen_skills.add(key)
            skills.append({**meta.to_dict(), "category": "search", "reason": "name/description match"})
        return {
            "source": "ATHENA / Claude-BugHunter",
            "upstream": self.upstream,
            "license": self.license,
            "categories": categories,
            "skills": skills,
            "matched_skills": skills,
            "checklists": checklists,
            "attribution": (
                "Skill metadata is read from the operator's Claude-BugHunter install. "
                "Upstream: https://github.com/elementalsouls/Claude-BugHunter "
                "(MIT code, CC-BY-4.0 content). Argus does not redistribute skill content."
            ),
            "notes": "Use these checklists to guide testing and triage; they are not proof of a finding.",
        }

    def execute(self, task: TaskSpec) -> IntegrationResult:
        self.prepare_task(task)
        index = self.index()
        if task.operation in {"methodology", "triage_guidance", "report_guidance"}:
            pack = self._pack_for(task)
            if not index.skills:
                # Still return Argus-authored checklists; be explicit that the
                # upstream skills are unavailable.
                pack["notes"] = (
                    "Claude-BugHunter skills were not found on this host; only Argus-authored "
                    "checklists are available. Install the bundle and set ARGUS_ATHENA_SKILLS."
                )
                pack["skills_available"] = False
            else:
                pack["skills_available"] = True
            if task.operation == "triage_guidance":
                pack["triage"] = {
                    "states": ["unverified", "requires_manual_validation", "confirmed", "false_positive", "duplicate", "accepted_risk"],
                    "rules": [
                        "A tool result starts as unverified.",
                        "Confirm reproduction before marking a finding confirmed.",
                        "Use two accounts for authorization-impact claims.",
                        "Preserve the raw result even if the finding is later rejected.",
                    ],
                }
            if task.operation == "report_guidance":
                pack["reporting"] = {
                    "structure": ["summary", "scope", "reproduction", "impact", "evidence", "remediation", "references"],
                    "rules": [
                        "State what is confirmed and what is suspected.",
                        "Redact secrets and third-party personal data.",
                        "Do not claim a username match identifies a person.",
                    ],
                }
            artifact = RawArtifact(
                name=f"athena_{task.operation}",
                content=__import__("json").dumps(pack, indent=2, ensure_ascii=False),
                media_type="application/json",
                suffix="json",
                source=self.upstream,
            )
            summary = (
                f"{len(pack.get('skills', []))} skill reference(s), "
                f"{len(pack.get('checklists', []))} checklist(s) for {', '.join(pack.get('categories', []))}"
            )
            return IntegrationResult(
                status="completed",
                summary=summary,
                findings=[],
                raw=[artifact],
                metadata={"methodology": pack},
            )
        return IntegrationResult(status="failed", summary=f"unsupported operation: {task.operation}")
