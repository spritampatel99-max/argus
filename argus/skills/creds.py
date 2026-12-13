#!/usr/bin/env python3
"""
Credential skills: harvest users/secrets from the blackboard and crack hashes.

- CredsHarvestSkill: folds users, config creds and hashes into one inventory.
- HashCrackSkill: writes the hashes to evidence and cracks them with John.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..planner import Context, Skill
from ..protocol import Result

HASH_RE = re.compile(r"^(\$[0-9a-z]+\$[^ ]+|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.IGNORECASE)


class CredsHarvestSkill(Skill):
    name = "creds_harvest"
    description = "Collect users, config credentials and hashes into one inventory."
    max_steps = 1

    def __init__(self):
        self._done = False

    def _inventory(self, ctx: Context) -> Dict[str, Any]:
        inv: Dict[str, Any] = {"users": [], "hashes": [], "creds": []}
        for key, value in ctx.facts.items():
            if key.startswith("sqli_dump") and isinstance(value, list):
                for row in value:
                    if isinstance(row, dict):
                        user = row.get("first", "")
                        h = row.get("surname", "")
                        if user and user != "admin":
                            inv["users"].append(user)
                        if h and HASH_RE.match(h):
                            inv["hashes"].append(h)
            if key.startswith("interactive_accounts") and isinstance(value, list):
                inv["users"] += [ln.split()[0] for ln in value if ln.strip()][:15]
            if key == "auth_success" and isinstance(value, dict):
                inv["creds"].append(value)
            if isinstance(value, str) and HASH_RE.match(value):
                inv["hashes"].append(value)
        inv["users"] = sorted(set(inv["users"]))
        inv["hashes"] = sorted(set(inv["hashes"]))
        return inv

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if self._done:
            return None
        inv = self._inventory(ctx)
        if not (inv["users"] or inv["hashes"] or inv["creds"]):
            self._done = True
            return None
        ctx.set_fact("cred_inventory", inv, source=self.name)
        if inv["hashes"]:
            ctx.set_fact("password_hashes", sorted(set((ctx.facts.get("password_hashes") or []) + inv["hashes"])), source=self.name)
        # one evidence-gathering step so the inventory is recorded
        return {"tool": "http_cookies", "target": "", "params": {}}

    def observe(self, ctx: Context, result: Result) -> None:
        self._done = True

    def done(self, ctx: Context) -> bool:
        return self._done


class HashCrackSkill(Skill):
    name = "hash_crack"
    description = "Crack collected password hashes with John the Ripper."
    max_steps = 2

    def __init__(self, wordlist: str = "/usr/share/wordlists/rockyou.txt"):
        self.wordlist = wordlist
        self._attempted = False

    def _hashes(self, ctx: Context) -> List[str]:
        out: List[str] = []
        for h in ctx.fact("password_hashes") or []:
            if isinstance(h, str) and HASH_RE.match(h):
                out.append(h)
        return sorted(set(out))

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        hashes = self._hashes(ctx)
        if self._attempted or not hashes:
            return None
        self._attempted = True
        return {"tool": "hash_crack", "target": ctx.target, "params": {"hashes": hashes, "wordlist": self.wordlist}}

    def observe(self, ctx: Context, result: Result) -> None:
        cracked = result.data.get("cracked") or {}
        if cracked:
            ctx.set_fact("cracked_passwords", cracked, source=self.name)
            for h, pw in list(cracked.items())[:10]:
                ctx.validator.add(title=f"credential cracked: {pw}", evidence=f"{h} -> {pw}", proof_level=3)

    def done(self, ctx: Context) -> bool:
        return self._attempted
