#!/usr/bin/env python3
"""Read-only loader for Agent Skills (ATHENA methodology).

The upstream Claude-BugHunter repository ships ``skills/<name>/SKILL.md`` files
with YAML frontmatter.  Argus never copies those files into the repository and
never executes them.  It discovers them from an operator-provided location
(config or ``ARGUS_ATHENA_SKILLS``) and exposes metadata to the orchestrator.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


@dataclass
class SkillMeta:
    name: str
    description: str
    path: str
    root: str
    source: str = "Claude-BugHunter"
    bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "path": self.path,
            "root": self.root,
            "source": self.source,
            "bytes": self.bytes,
        }


@dataclass
class SkillIndex:
    roots: List[Path] = field(default_factory=list)
    skills: Dict[str, SkillMeta] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    max_skill_bytes: int = 12000

    @classmethod
    def discover(
        cls, roots: Iterable[str], *, max_skill_bytes: int = 12000
    ) -> "SkillIndex":
        index = cls(max_skill_bytes=max_skill_bytes)
        seen_roots: set = set()
        for raw in roots:
            if not raw:
                continue
            root = Path(str(raw)).expanduser()
            try:
                resolved = root.resolve()
            except OSError:
                index.errors.append(f"unreadable skills root: {raw}")
                continue
            if str(resolved) in seen_roots or not resolved.is_dir():
                continue
            seen_roots.add(str(resolved))
            index.roots.append(resolved)
            for skill_file in sorted(resolved.glob("*/SKILL.md")):
                try:
                    real = skill_file.resolve()
                except OSError:
                    continue
                if resolved not in real.parents:
                    index.errors.append(f"refusing symlink outside skills root: {skill_file}")
                    continue
                meta = _read_skill(real, resolved, max_skill_bytes)
                if meta is None:
                    continue
                # First root wins; later duplicates are recorded but ignored.
                index.skills.setdefault(meta.name.lower(), meta)
        return index

    def match(self, names: Iterable[str]) -> List[SkillMeta]:
        found: List[SkillMeta] = []
        for name in names:
            meta = self.skills.get(str(name).strip().lower())
            if meta is not None and meta not in found:
                found.append(meta)
        return found

    def search(self, terms: Iterable[str], *, limit: int = 10) -> List[SkillMeta]:
        needles = [str(t).lower() for t in terms if str(t).strip()]
        if not needles:
            return []
        scored: List[tuple] = []
        for meta in self.skills.values():
            haystack = f"{meta.name} {meta.description}".lower()
            score = sum(1 for needle in needles if needle in haystack)
            if score:
                scored.append((score, meta.name, meta))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored[:limit]]

    def stats(self) -> Dict[str, Any]:
        return {
            "roots": [str(root) for root in self.roots],
            "skills": len(self.skills),
            "errors": list(self.errors),
            "names": sorted(meta.name for meta in self.skills.values()),
        }


def _read_skill(path: Path, root: Path, max_bytes: int) -> Optional[SkillMeta]:
    try:
        size = path.stat().st_size
        if size > max_bytes * 8:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")[:max_bytes]
    except OSError:
        return None
    match = _FRONTMATTER.match(text)
    name = path.parent.name
    description = ""
    if match and yaml is not None:
        try:
            data = yaml.safe_load(match.group(1)) or {}
        except Exception:
            data = {}
        if isinstance(data, dict):
            name = str(data.get("name") or name).strip() or name
            description = str(data.get("description") or "").strip()
    if not _SAFE_NAME.match(name):
        return None
    # Keep reports readable; the full upstream description stays in SKILL.md.
    if len(description) > 400:
        description = description[:397].rstrip() + "..."
    return SkillMeta(
        name=name,
        description=description,
        path=str(path),
        root=str(root),
        bytes=size,
    )


def env_skill_roots() -> List[str]:
    raw = os.environ.get("ARGUS_ATHENA_SKILLS", "")
    if not raw:
        return []
    return [part for part in raw.split(os.pathsep) if part.strip()]
