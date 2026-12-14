#!/usr/bin/env python3
"""
Declarative skill packs and agent profiles.

Argus core skills are Python state machines.  This module adds a second,
data-driven layer: a YAML pack describes many small skills (CLI tools, HTTP
probes, SSH checks) and an agent profile selects which packs an autonomous run
should load.  The same safety rules apply because every action is dispatched
through the ToolRegistry.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

from .planner import Context, Skill
from .protocol import Result

PACKS_DIR = Path(__file__).resolve().parent / "packs"
AGENTS_DIR = Path(__file__).resolve().parent / "agents"

FLAG_RE = re.compile(
    r"\b(?:ICSS|THM|HTB|CTF|OWASP|FLAG|PICOCTF|DUCTF|HACK|CYBER|SEC)\{[^}\r\n]{2,200}\}",
    re.IGNORECASE,
)
GENERIC_FLAG_RE = re.compile(r"\b[A-Z][A-Z0-9_]{2,15}\{[A-Za-z0-9_!@#$%^&*()\-+=:;,.?/ ]{4,200}\}")
B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")

PACK_BIN_ALLOWLIST = {
    "nmap", "ping", "whois", "dig", "host", "traceroute", "whatweb", "nikto", "subfinder",
    "ffuf", "gobuster", "nuclei", "curl", "sqlmap", "wpscan", "hydra",
    "ssh-keyscan", "sshpass", "smbclient", "ldapsearch", "rpcclient",
    "enum4linux", "bloodhound-python", "certipy", "kerbrute", "nxc", "mysql",
    "masscan", "arp-scan", "netdiscover", "tcpdump", "nc", "snmpwalk",
    "onesixtyone", "nbtscan", "rpcinfo", "showmount", "msfvenom", "aws",
    "gcloud", "az", "kubectl", "iwconfig", "nmcli", "airmon-ng", "airodump-ng",
    "wash", "bettercap", "hcitool", "rfkill", "ssh-audit", "lynis",
    "chkrootkit", "searchsploit", "impacket-psexec", "impacket-wmiexec",
    "impacket-secretsdump", "impacket-GetUserSPNs", "impacket-GetNPUsers",
}


def validate_pack_argv(argv: Any) -> Optional[str]:
    """Return an error string when an argv is not safe to execute."""
    if not isinstance(argv, list) or not argv:
        return "empty argv"
    if len(argv) > 32:
        return "argv too long"
    for token in argv:
        if not isinstance(token, str) or not token:
            return "argv tokens must be non-empty strings"
        if "\x00" in token or len(token) > 600:
            return "argv token rejected"
    binary = str(argv[0])
    if "/" in binary or "\\" in binary:
        return f"binary must be a bare name resolved via PATH, not a path: {binary}"
    if binary not in PACK_BIN_ALLOWLIST:
        return f"binary not allowed: {binary}"
    # Per-binary dangerous options (option injection / arbitrary exec/write):
    _DANGEROUS = {
        "nc": {"-e", "--exec", "-c", "--command"},
        "curl": {"-o", "--output", "-K", "--config", "--output-dir", "-D", "--dump-header"},
        "sshpass": {"-p"},  # password must not sit in argv/ps; use key auth
        "wget": {"-O", "--output-document"},
    }
    bad = _DANGEROUS.get(binary, set())
    for token in argv[1:]:
        flag = str(token).split("=", 1)[0]
        if flag in bad:
            return f"option not allowed for {binary}: {flag}"
    return None


_FLAG_PREFIX_BLOCKLIST = {
    "ENV", "PERL", "PHP", "HTTP", "HTTPS", "JSON", "XML", "HTML", "CSS", "JS",
    "SQL", "REGEX", "UUID", "MD5", "SHA", "BASE64", "URL", "PATH", "HOME",
    "USER", "SHELL", "LANG", "TERM", "ARGUS", "DVWA", "MYSQL", "APACHE",
}


def _printable(text: str, threshold: float = 0.85) -> bool:
    if not text:
        return False
    good = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return good / len(text) >= threshold


def _dedupe(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def extract_flags(text: str, decode: bool = True) -> List[str]:
    """Find flag-shaped strings, optionally peeling base64/hex/url layers."""
    if not text:
        return []
    found: List[str] = []
    for match in FLAG_RE.findall(text):
        found.append(match)
    for match in GENERIC_FLAG_RE.findall(text):
        prefix = match.split("{", 1)[0].upper()
        if prefix not in _FLAG_PREFIX_BLOCKLIST:
            found.append(match)
    if decode:
        for token in B64_RE.findall(text):
            try:
                raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
                decoded = raw.decode("utf-8", "strict")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if _printable(decoded) and decoded != token:
                found.extend(extract_flags(decoded, decode=False))
    return _dedupe(found)


def _expand(template: str, mapping: Dict[str, str]) -> Optional[str]:
    """Substitute {placeholders}; return None when one is unknown."""
    missing = False

    def repl(match: re.Match[str]) -> str:
        nonlocal missing
        key = match.group(1)
        if key not in mapping:
            missing = True
            return match.group(0)
        return mapping[key]

    value = PLACEHOLDER_RE.sub(repl, str(template))
    return None if missing else value


def _mapping(ctx: Context) -> Dict[str, str]:
    mapping: Dict[str, str] = {
        "target": ctx.target,
        "base_url": str(ctx.fact("base_url") or f"http://{ctx.target}").rstrip("/"),
        "wordlist": str(ctx.fact("wordlist") or "/usr/share/wordlists/dirb/common.txt"),
        "lhost": str(ctx.fact("lhost") or ""),
        "lport": str(ctx.fact("lport") or "4444"),
        # No guessed credentials: username/password fall through to the
        # ctx.facts merge below, and _expand fails closed (returns None)
        # when a pack template needs a credential that was never supplied.
        "domain": str(ctx.fact("domain") or ""),
        "dc_ip": str(ctx.fact("dc_ip") or ctx.target),
        "ssh_target": str(ctx.fact("ssh_target") or ""),
        "win_target": str(ctx.fact("win_target") or ""),
        "webshell_url": str(ctx.fact("webshell_url") or ""),
    }
    for key, value in ctx.facts.items():
        if isinstance(value, (str, int, float)) and key not in mapping:
            mapping[key] = str(value)
    return mapping


def _shell_mapping(ctx: Context) -> Dict[str, str]:
    """Quote every substituted value so shell skills cannot be injected into."""
    return {key: shlex.quote(value) for key, value in _mapping(ctx).items()}


def _result_text(result: Result) -> str:
    data = result.data or {}
    text = data.get("text")
    if text:
        return str(text)
    log_file = data.get("log_file")
    if log_file:
        path = Path(str(log_file))
        if path.exists():
            try:
                return path.read_text(errors="replace")
            except OSError:
                return ""
    return ""


@dataclass
class SkillSpec:
    id: str
    name: str
    description: str = ""
    tool: str = "cli"          # cli | http | ssh
    argv: List[str] = field(default_factory=list)
    url: str = ""
    method: str = "GET"
    data: Dict[str, str] = field(default_factory=dict)
    cmd: str = ""
    tags: List[str] = field(default_factory=list)
    pack: str = ""
    requires: List[str] = field(default_factory=list)
    produces: str = ""
    parser: str = "text"       # text | lines | regex | flag
    pattern: str = ""
    approval: bool = False
    max_steps: int = 1
    timeout: int = 120

    @classmethod
    def from_dict(cls, data: Dict[str, Any], pack: str = "") -> "SkillSpec":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        values = {k: v for k, v in data.items() if k in known}
        values.setdefault("id", values.get("name", "skill"))
        values.setdefault("name", values["id"])
        if not values.get("description"):
            values["description"] = values["name"]
        values["pack"] = pack
        return cls(**values)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "tool": self.tool,
            "tags": self.tags,
            "pack": self.pack,
            "requires": self.requires,
            "produces": self.produces,
            "parser": self.parser,
            "approval": self.approval,
            "max_steps": self.max_steps,
        }


class SpecSkill(Skill):
    """A Skill driven by a SkillSpec instead of hand-written Python."""

    def __init__(self, spec: SkillSpec):
        self.spec = spec
        self.name = re.sub(r"[^a-zA-Z0-9_]+", "_", spec.id).strip("_") or "pack_skill"
        self.description = spec.name
        self.max_steps = max(1, int(spec.max_steps))
        self._steps = 0
        self._done = False
        self._pending: Optional[Dict[str, Any]] = None

    # ------------------------------------------------------------------ hooks
    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if self._done or self._steps >= self.max_steps:
            return None
        if any(req not in ctx.facts for req in self.spec.requires):
            return None
        mapping = _mapping(ctx)

        if self.spec.tool == "cli":
            argv = [_expand(token, mapping) for token in self.spec.argv]
            if not argv or any(token is None for token in argv):
                return None
            real = [str(token) for token in argv]
            self._pending = {"kind": "cli", "argv": real}
            return {
                "tool": "pack_exec_exploit" if self.spec.approval else "pack_exec",
                "target": ctx.target,
                "params": {"argv": real, "label": self.spec.id, "timeout": self.spec.timeout},
            }

        if self.spec.tool == "http":
            url = _expand(self.spec.url, mapping)
            if not url:
                return None
            if self.spec.method.upper() == "POST":
                data = {key: _expand(val, mapping) for key, val in self.spec.data.items()}
                if any(val is None for val in data.values()):
                    return None
                payload = {str(k): str(v) for k, v in data.items()}
                self._pending = {"kind": "http", "url": url, "data": payload}
                return {
                    "tool": "http_post",
                    "target": url,
                    "params": {"url": url, "data": payload},
                }
            self._pending = {"kind": "http", "url": url}
            return {"tool": "http_get", "target": url, "params": {"url": url}}

        if self.spec.tool in ("shell", "webshell"):
            command = _expand(self.spec.cmd, _shell_mapping(ctx))
            if not command:
                return None
            if self.spec.tool == "webshell":
                if not ctx.fact("webshell_url"):
                    return None
                self._pending = {"kind": "webshell", "cmd": command}
                return {
                    "tool": "webshell_exec",
                    "target": ctx.target,
                    "params": {"url": str(ctx.fact("webshell_url")), "command": command},
                }
            self._pending = {"kind": "shell", "cmd": command}
            return {
                "tool": "local_shell",
                "target": ctx.target,
                "params": {"command": command, "label": self.spec.id, "timeout": self.spec.timeout},
            }

        if self.spec.tool == "ssh":
            if not ctx.fact("ssh_target"):
                return None
            # Same quoting as shell/webshell (was raw-unquoted: fact values
            # such as a password containing ';' injected remote commands),
            # and approval-gated via ssh_exec in DESTRUCTIVE_ACTIONS.
            command = _expand(self.spec.cmd, _shell_mapping(ctx))
            if not command:
                return None
            self._pending = {"kind": "ssh", "cmd": command}
            return {"tool": "ssh_exec", "target": ctx.target,
                    "params": {"cmd": command, "timeout": self.spec.timeout}}

        return None

    def observe(self, ctx: Context, result: Result) -> None:
        self._steps += 1
        try:
            if result.status == "success":
                self._parse(ctx, _result_text(result))
        finally:
            self._pending = None

    def done(self, ctx: Context) -> bool:
        if self._done or self._steps >= self.max_steps:
            return True
        return bool(self.spec.produces and ctx.fact(self.spec.produces) is not None)

    # ---------------------------------------------------------------- parsing
    def _parse(self, ctx: Context, output: str) -> None:
        if not output:
            return
        spec = self.spec
        fact_key = spec.produces or spec.id

        if spec.parser == "flag":
            flags = extract_flags(output)
            if flags:
                existing = list(ctx.fact("flags") or [])
                merged = _dedupe(existing + flags)
                ctx.set_fact("flags", merged, source=self.name)
                ctx.set_fact("flag", merged[0], source=self.name)
                ctx.validator.add(
                    title=f"flag: captured by {spec.id}",
                    evidence=output[-2000:],
                    proof_level=3,
                )
                self._done = True
            return

        if spec.parser == "regex":
            if not spec.pattern:
                return
            try:
                matches = re.findall(spec.pattern, output, re.MULTILINE)
            except re.error:
                return
            if matches:
                flat = [m if isinstance(m, str) else " | ".join(m) for m in matches]
                ctx.set_fact(fact_key, flat[:50], source=self.name)
                ctx.validator.add(
                    title=f"pack: {spec.name}",
                    evidence="\n".join(flat[:20])[:1500],
                    proof_level=2,
                )
            return

        if spec.parser == "lines":
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            ctx.set_fact(fact_key, {"count": len(lines), "sample": lines[:20]}, source=self.name)
            return

        # default: text
        ctx.set_fact(fact_key, output[:4000], source=self.name)


# ------------------------------------------------------------------ catalog
def _read_yaml(path: Path) -> Dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def pack_files() -> List[Path]:
    return sorted(PACKS_DIR.glob("*.yaml")) + sorted(PACKS_DIR.glob("*.yml"))


def load_packs(names: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    wanted = {str(n).strip().lower() for n in names} if names else None
    packs: List[Dict[str, Any]] = []
    for path in pack_files():
        data = _read_yaml(path)
        name = str(data.get("pack") or path.stem).lower()
        if wanted is not None and name not in wanted:
            continue
        data["_file"] = str(path)
        data["pack"] = name
        packs.append(data)
    return packs


def load_skills(
    packs: Optional[Iterable[str]] = None,
    tags: Optional[Iterable[str]] = None,
    ids: Optional[Iterable[str]] = None,
) -> List[SkillSpec]:
    wanted_tags = {str(t).lower() for t in tags} if tags else None
    wanted_ids = {str(i) for i in ids} if ids else None
    specs: List[SkillSpec] = []
    for pack in load_packs(packs):
        pack_name = str(pack.get("pack", ""))
        for entry in pack.get("skills") or []:
            if not isinstance(entry, dict) or not entry.get("id"):
                continue
            spec = SkillSpec.from_dict(entry, pack=pack_name)
            if wanted_ids is not None and spec.id not in wanted_ids:
                continue
            if wanted_tags is not None and not (wanted_tags & {t.lower() for t in spec.tags}):
                continue
            specs.append(spec)
    return specs


def load_spec_skills(
    packs: Optional[Iterable[str]] = None,
    tags: Optional[Iterable[str]] = None,
) -> List[Skill]:
    return [SpecSkill(spec) for spec in load_skills(packs=packs, tags=tags)]


@dataclass
class AgentProfile:
    name: str
    description: str = ""
    packs: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    goal: str = ""
    max_steps: int = 60


def load_agents() -> List[AgentProfile]:
    profiles: List[AgentProfile] = []
    for path in sorted(AGENTS_DIR.glob("*.yaml")) + sorted(AGENTS_DIR.glob("*.yml")):
        data = _read_yaml(path)
        entries = data.get("agents") if isinstance(data.get("agents"), list) else [data]
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            profiles.append(
                AgentProfile(
                    name=str(entry["name"]),
                    description=str(entry.get("description") or ""),
                    packs=[str(p) for p in (entry.get("packs") or [])],
                    tags=[str(t) for t in (entry.get("tags") or [])],
                    goal=str(entry.get("goal") or ""),
                    max_steps=int(entry.get("max_steps") or 60),
                )
            )
    return profiles


def load_agent(name: str) -> Optional[AgentProfile]:
    key = name.strip().lower()
    for profile in load_agents():
        if profile.name.lower() == key:
            return profile
    return None


def catalog_stats() -> Dict[str, Any]:
    skills = load_skills()
    packs = load_packs()
    agents = load_agents()
    by_pack: Dict[str, int] = {}
    for spec in skills:
        by_pack[spec.pack] = by_pack.get(spec.pack, 0) + 1
    return {
        "skills": len(skills),
        "packs": len(packs),
        "agents": len(agents),
        "by_pack": by_pack,
    }


def catalog_json() -> str:
    return json.dumps(
        {
            "stats": catalog_stats(),
            "packs": [
                {"name": p.get("pack"), "description": p.get("description", "")}
                for p in load_packs()
            ],
            "agents": [a.__dict__ for a in load_agents()],
        },
        indent=2,
    )
