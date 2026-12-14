#!/usr/bin/env python3
"""
Auth skills: default-credential probing and JWT weakness analysis.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .. import jwt_tools
from ..planner import Context, Skill
from ..protocol import Result

CREDS: List[Tuple[str, str]] = [
    ("admin", "password"),
    ("admin", "admin"),
    ("admin", "123456"),
    ("user", "password"),
]

USER_FIELDS = ("username", "user", "login", "email", "uname")
PASS_FIELDS = ("password", "pass", "pwd", "passwd")
HIDDEN_RE = re.compile(r"<input[^>]+type=['\"]hidden['\"][^>]*>", re.IGNORECASE)
NAME_RE = re.compile(r"name=['\"]([^'\"]+)['\"]", re.IGNORECASE)
VALUE_RE = re.compile(r"value=['\"]([^'\"]*)['\"]", re.IGNORECASE)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


class AuthProbeSkill(Skill):
    name = "auth_probe"
    description = "Try default credentials on discovered login forms."
    max_steps = 8

    def __init__(self):
        self._login: Optional[Dict[str, Any]] = None
        self._hidden: Dict[str, str] = {}
        self._i = 0
        self._fetched = False
        self._posted = False

    def _find_login(self, ctx: Context) -> Optional[Dict[str, Any]]:
        for ep in ctx.fact("surface") or []:
            if ep.get("method") != "POST":
                continue
            names = [n.lower() for n in ep.get("params", [])]
            if any(any(u in n for u in USER_FIELDS) for n in names) and any(any(p in n for p in PASS_FIELDS) for n in names):
                return ep
        return None

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if ctx.fact("auth_success") or self._i >= len(CREDS):
            return None
        if self._login is None:
            self._login = self._find_login(ctx)
            if self._login is None:
                self._i = len(CREDS)
                return None
        if not self._fetched:
            self._fetched = True
            return {"tool": "http_get", "target": self._login["url"], "params": {"url": self._login["url"]}}
        self._posted = True
        user, passwd = CREDS[self._i]
        names = self._login.get("params", [])
        data: Dict[str, str] = dict(self._hidden)
        for n in names:
            low = n.lower()
            if any(u in low for u in USER_FIELDS):
                data[n] = user
            elif any(p in low for p in PASS_FIELDS):
                data[n] = passwd
            elif n not in data:
                data[n] = "Login"
        return {
            "tool": "http_post",
            "target": self._login["url"],
            "params": {"url": self._login["url"], "data": data},
        }

    def observe(self, ctx: Context, result: Result) -> None:
        text = result.data.get("text", "") or ""
        url = result.data.get("url", "") or ""
        if not self._fetched or (self._hidden and not text):
            return
        if not self._hidden and "<input" in text:
            for tag in HIDDEN_RE.findall(text):
                nm = NAME_RE.search(tag)
                val = VALUE_RE.search(tag)
                if nm:
                    self._hidden[nm.group(1)] = val.group(1) if val else ""
            if self._posted:
                # POST response with no hidden fields: this credential pair
                # was TRIED (previously _i never advanced -> same pair until
                # max_steps, risking account lockout). Advance and refetch.
                self._i += 1
                self._posted = False
                self._hidden = {}
                self._fetched = False
            return
        low = text.lower()
        fail = any(w in low for w in ("login failed", "incorrect", "invalid", "try again"))
        success = (not fail) and (any(w in low for w in ("welcome", "logout", "dashboard")) or "index.php" in url)
        user, passwd = CREDS[self._i]
        if success:
            ctx.set_fact("auth_success", {"user": user, "url": url, "password_redacted": True}, source=self.name)
            ctx.validator.add(
                title="auth: default credentials accepted",
                evidence=f"default credentials for user '{user}' accepted at {url} (value redacted)",
                proof_level=3,
            )
        self._i += 1
        self._posted = False
        self._hidden = {}
        self._fetched = False  # refetch login form: CSRF tokens are often single-use

    def done(self, ctx: Context) -> bool:
        return bool(ctx.fact("auth_success")) or self._i >= len(CREDS)


class JwtSkill(Skill):
    name = "jwt_analysis"
    description = "Find JWTs in traffic, decode them, forge alg=none and crack weak HS256 secrets."
    max_steps = 3

    def __init__(self):
        self._token: Optional[str] = None
        self._analyzed = False

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if self._analyzed:
            return None
        if self._token is None:
            for res in reversed(ctx.history):
                blob = str(res.data.get("text", "")) + str(res.data.get("cookies", ""))
                m = JWT_RE.search(blob)
                if m:
                    self._token = m.group(0)
                    break
        if self._token is None:
            self._analyzed = True
            return None
        # Analysis is local; run it as a no-op evidence step.
        return {"tool": "http_cookies", "target": "", "params": {}}

    def observe(self, ctx: Context, result: Result) -> None:
        if self._token is None or self._analyzed:
            return
        self._analyzed = True
        try:
            header, payload = jwt_tools.decode(self._token)
        except Exception as e:
            ctx.set_fact("jwt_error", str(e)[:200], source=self.name)
            return
        forged = jwt_tools.forge_none(self._token, {"role": "admin"})
        secret = jwt_tools.crack(self._token)
        analysis = {
            "token": self._token[:120],
            "header": header,
            "payload": payload,
            "alg_none_forged": forged[:160],
            "weak_secret": secret,
        }
        ctx.set_fact("jwt_analysis", analysis, source=self.name)
        if secret:
            ctx.validator.add(
                title="jwt: weak HS256 secret cracked",
                evidence=f"weak HS256 secret cracked (value redacted) for token {self._token[:80]}",
                proof_level=2,
            )
        elif str(header.get("alg", "")).lower() in ("none", "null"):
            ctx.validator.add(
                title="jwt: alg=none token observed (acceptance unverified)",
                evidence=self._token[:120],
                proof_level=1,
            )
