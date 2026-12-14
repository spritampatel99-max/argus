#!/usr/bin/env python3
"""
Shell skill runner for Argus.

Lets the Argus planner execute declarative shell skills (bash) the same way it
executes Python skills. Every shell skill prints lines like:

    <skill>.<sub>	<status>	<detail>	<evidence>

This runner parses those lines into validator entries and facts so shell-based
findings count the same as Python-skill findings in reports and memory.
"""
from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional

from argus.planner import Context, Skill
from argus.protocol import Result

FLAG_RE = re.compile(
    r"\b(?:ICSS|THM|FLAG|CTF|OWASP|PICOCTF|HACK|CYBER|SEC)\{[^}\r\n]{2,200}\}",
    re.IGNORECASE,
)

PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _substitute(template: str, ctx: Context) -> str:
    mapping = {
        "target": ctx.target,
        "base_url": str(ctx.fact("base_url") or f"http://{ctx.target}").rstrip("/"),
        "wordlist": str(ctx.fact("wordlist") or "/usr/share/wordlists/dirb/common.txt"),
        "lhost": str(ctx.fact("lhost") or ""),
        "lport": str(ctx.fact("lport") or "4444"),
        # No guessed credentials (facts merge below supplies real ones;
        # propose() refuses to run when a placeholder stays unresolved).
    }
    for key, value in ctx.facts.items():
        if isinstance(value, (str, int, float)) and key not in mapping:
            mapping[key] = str(value)

    def repl(m: re.Match[str]) -> str:
        return mapping.get(m.group(1), m.group(0))

    return PLACEHOLDER_RE.sub(repl, template)


class ShellSkill(Skill):
    """Run a single shell skill script and parse its TSV output."""

    name = "shell_skill"
    description = "Execute a bash-based Argus skill script."
    max_steps = 1
    timeout = 120

    def __init__(self, script: str, args: List[str] | None = None,
                 label: str | None = None, requires_approval: bool = False):
        self.script = str(script)
        self.args = args or []
        self.label = label or Path(script).stem
        self.name = f"shell_{self.label}"
        self.description = f"Shell skill: {self.label}"
        self.requires_approval = requires_approval
        self._ran = False

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if self._ran:
            return None
        script_path = Path(self.script)
        if not script_path.exists():
            # Try relative to argus/shell-skills/
            alt = Path(__file__).resolve().parent / "shell-skills" / self.script
            if alt.exists():
                script_path = alt
            else:
                return None
        if not os_access_x(script_path):
            return None
        self._ran = True
        # Substitute {target}, {base_url}, etc. into args; ensure target is passed.
        args = [_substitute(a, ctx) for a in self.args]
        if any(re.search(r"\{[a-z_]+\}", a) for a in args):
            return None  # unresolved placeholder (e.g. missing credential): fail closed
        if "{target}" not in " ".join(self.args) and ctx.target:
            args.insert(0, ctx.target)
        cmd = [str(script_path)] + args
        return {
            "tool": "local_shell",
            "target": ctx.target,
            "params": {
                "command": " ".join(shlex.quote(c) for c in cmd),
                "label": self.label,
                "timeout": self.timeout,
            },
        }

    def observe(self, ctx: Context, result: Result) -> None:
        if result.status != "success":
            return
        text = result.data.get("text", "") or ""
        log_file = result.data.get("log_file")
        if log_file and Path(log_file).exists():
            try:
                text = Path(log_file).read_text(errors="replace") + "\n" + text
            except OSError:
                pass

        _flags = FLAG_RE.findall(text)
        for line in text.splitlines():
            if "\t" not in line:
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            skill, status, detail = parts[0], parts[1], parts[2]
            evidence = parts[3] if len(parts) > 3 else ""

            if skill.startswith("flag.") or status == "found" or "flag" in detail.lower():
                flags = _flags
                if flags and not ctx.fact("flag"):
                    existing = list(ctx.fact("flags") or [])
                    merged = sorted(set(existing) | set(flags))
                    ctx.set_fact("flags", merged, source=self.name)
                    ctx.set_fact("flag", merged[0], source=self.name)
                    ctx.validator.add(
                        title=f"shell: flag via {self.label}",
                        evidence=evidence[:1500],
                        proof_level=3,
                    )

            if status in ("confirmed", "ok", "found"):
                ctx.validator.add(
                    title=f"shell: {skill} -> {status}",
                    evidence=f"{detail}\n{evidence}"[:1200],
                    proof_level=2 if status in ("confirmed", "ok") else 3,
                )

    def done(self, ctx: Context) -> bool:
        return self._ran


def os_access_x(path: Path) -> bool:
    return os.access(path, os.X_OK)


def load_shell_skills(
    scripts_dir: Optional[str] = None,
    names: Optional[List[str]] = None,
) -> List[ShellSkill]:
    """Discover executable .sh files in argus/shell-skills/ and wrap them."""
    base = Path(scripts_dir) if scripts_dir else Path(__file__).resolve().parent / "shell-skills"
    if not base.exists():
        return []
    wanted = {n.strip() for n in names} if names else None
    skills: List[ShellSkill] = []
    for script in sorted(base.glob("*.sh")):
        if wanted and script.name not in wanted and script.stem not in wanted:
            continue
        skills.append(ShellSkill(str(script), label=script.stem))
    return skills
