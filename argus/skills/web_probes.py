#!/usr/bin/env python3
"""
Web probe skills: surface mapping plus per-class probes.

Every probe records evidence and only promotes a candidate to the validator
when the response actually demonstrates the condition (reflection, file leak,
callback hit, ...). Probes are bounded so a run cannot loop forever.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..oast import OastServer
from ..planner import Context, Skill
from ..protocol import Result

MARKER = "ARGUSXSS7Q2"
TRAVERSAL = "../../../../../../etc/passwd"
PASSWD_SIG = re.compile(r"root:[x*]?:\d+:\d+:")


def _text(result: Result) -> str:
    return result.data.get("text", "") or ""


def _split_url(url: str) -> Tuple[str, List[Tuple[str, str]]]:
    parts = urlparse(url)
    return urlunparse(parts._replace(query="")), parse_qsl(parts.query, keep_blank_values=True)


def _with_param(url: str, param: str, value: str) -> str:
    base, pairs = _split_url(url)
    replaced = [(k, value if k == param else v) for k, v in pairs]
    return base + "?" + urlencode(replaced)


def _endpoints(ctx: Context) -> List[Dict[str, Any]]:
    return [e for e in (ctx.fact("surface") or []) if e.get("params")]


class SurfaceSkill(Skill):
    name = "surface"
    description = "Map links and forms into an endpoint/parameter inventory."
    max_steps = 2

    def __init__(self):
        self._attempts = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if "surface" in ctx.facts or "base_url" not in ctx.facts or self._attempts >= 1:
            return None
        self._attempts += 1
        base = (ctx.fact("base_url") or f"http://{ctx.target}").rstrip("/") + "/"
        return {"tool": "http_get", "target": base, "params": {"url": base}}

    def observe(self, ctx: Context, result: Result) -> None:
        if result.status != "success":
            return
        text = _text(result)
        current = result.data.get("url") or ctx.fact("base_url") or ""
        endpoints: List[Dict[str, Any]] = []
        seen = set()

        from bs4 import BeautifulSoup

        soup = BeautifulSoup(text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if "?" not in href:
                continue
            abs_url = href if href.startswith("http") else current.rstrip("/") + "/" + href.lstrip("/")
            base, pairs = _split_url(abs_url)
            if not pairs or (base, tuple(k for k, _ in pairs)) in seen:
                continue
            seen.add((base, tuple(k for k, _ in pairs)))
            endpoints.append({"url": abs_url, "method": "GET", "params": [k for k, _ in pairs], "source": "link"})
        for f in soup.find_all("form"):
            action = f.get("action") or current
            abs_url = action if action.startswith("http") else current.rstrip("/") + "/" + action.lstrip("/")
            inputs = [i.get("name") for i in f.find_all(["input", "select", "textarea"]) if i.get("name")]
            file_fields = [i.get("name") for i in f.find_all("input", attrs={"type": "file"}) if i.get("name")]
            if not inputs:
                continue
            endpoints.append(
                {
                    "url": abs_url,
                    "method": (f.get("method") or "GET").upper(),
                    "params": inputs,
                    "file_fields": file_fields,
                    "source": "form",
                }
            )
            seen.add((abs_url, tuple(inputs)))

        endpoints = endpoints[:40]
        ctx.set_fact("surface", endpoints, source=self.name)
        ctx.set_fact("surface_count", len(endpoints), source=self.name)

    def done(self, ctx: Context) -> bool:
        return "surface" in ctx.facts or self._attempts >= 1


class _QueueProbe(Skill):
    """Shared driver: walks (endpoint, param) pairs one request at a time."""

    tool_name = "http_get"

    def __init__(self, max_pairs: int = 8):
        self.max_pairs = max_pairs
        self._queue: List[Tuple[str, str]] = []
        self._built = False
        self._sent = 0
        self._pending: Optional[Tuple[str, str, str]] = None

    def extra_params(self, ctx: Context) -> Dict[str, Any]:
        return {}

    def _build_queue(self, ctx: Context) -> List[Tuple[str, str]]:
        pairs: List[Tuple[str, str]] = []
        for ep in _endpoints(ctx):
            if ep.get("method") != "GET":
                continue
            for p in ep.get("params", []):
                pairs.append((ep["url"], p))
                if len(pairs) >= self.max_pairs:
                    return pairs
        return pairs

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if not self._built:
            self._queue = self._build_queue(ctx)
            self._built = True
        if not self._queue or self._sent >= self.max_pairs:
            return None
        url, param = self._queue[0]
        payload = self.payload(ctx)
        if payload is None:
            return None
        injected = _with_param(url, param, payload)
        self._pending = (url, param, payload)
        params: Dict[str, Any] = {"url": injected}
        params.update(self.extra_params(ctx))
        return {"tool": self.tool_name, "target": injected, "params": params}

    def payload(self, ctx: Context) -> Optional[str]:
        raise NotImplementedError

    def handle(self, ctx: Context, result: Result) -> None:
        raise NotImplementedError

    def observe(self, ctx: Context, result: Result) -> None:
        self._sent += 1
        try:
            self.handle(ctx, result)
        finally:
            if self._queue:
                self._queue.pop(0)
            self._pending = None

    def done(self, ctx: Context) -> bool:
        return self._sent >= self.max_pairs or (self._built and not self._queue)


class XssSkill(_QueueProbe):
    name = "xss_probe"
    description = "Reflect a canary payload in GET parameters to find XSS."
    max_steps = 8

    def payload(self, ctx: Context) -> Optional[str]:
        return f"{MARKER}<b>x</b>"

    def handle(self, ctx: Context, result: Result) -> None:
        text = _text(result)
        if MARKER not in text:
            return
        url, param, payload = self._pending or ("", "", "")
        raw = f"{MARKER}<b>x</b>" in text
        ctx.validator.add(
            title=f"xss: reflected in '{param}'",
            evidence=f"GET {url}\npayload={payload}\nraw_markup={raw}",
            proof_level=2 if raw else 1,
            answers={"reproducible": True, "security_impact": raw, "actionable": raw, "root_cause_known": True},
        )
        ctx.set_fact(f"xss:{param}", {"url": url, "raw": raw}, source=self.name)


class LfiSkill(_QueueProbe):
    name = "lfi_probe"
    description = "Inject path traversal into parameters and detect /etc/passwd leaks."
    max_steps = 6

    def payload(self, ctx: Context) -> Optional[str]:
        return TRAVERSAL

    def handle(self, ctx: Context, result: Result) -> None:
        text = _text(result)
        if PASSWD_SIG.search(text):
            url, param, payload = self._pending or ("", "", "")
            ctx.validator.add(
                title=f"lfi: /etc/passwd disclosed via '{param}'",
                evidence=f"GET {url}\npayload={payload}\n" + text[:800],
                proof_level=3,
            )
            ctx.set_fact(f"lfi:{param}", {"url": url}, source=self.name)


class IdorSkill(_QueueProbe):
    name = "idor_probe"
    description = "Compare neighbouring numeric ids to spot missing object authorization."
    max_steps = 8

    def __init__(self, max_pairs: int = 4):
        super().__init__(max_pairs)
        self._baselines: Dict[str, str] = {}

    def _build_queue(self, ctx: Context) -> List[Tuple[str, str]]:
        pairs: List[Tuple[str, str]] = []
        for ep in _endpoints(ctx):
            base, qs = _split_url(ep["url"])
            for k, v in qs:
                if v.isdigit():
                    pairs.append((ep["url"], k))
        return pairs[: self.max_pairs]

    def payload(self, ctx: Context) -> Optional[str]:
        url, param = self._queue[0]
        _, pairs = _split_url(url)
        original = dict(pairs).get(param, "1")
        return str(int(original) + 1)

    def handle(self, ctx: Context, result: Result) -> None:
        if result.status != "success":
            return
        url, param, _ = self._pending or ("", "", "")
        text = _text(result)
        if not text:
            return
        # No baseline was ever fetched, so require a strong identity signal
        # on the neighbouring id (email AND a person's name) and keep this
        # at proof L1 "possible" — never a validated IDOR on a year/@ alone.
        _email = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
        _name = re.search(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b", text)
        if _email and _name:
            ctx.validator.add(
                title=f"idor: neighbouring id returned data for '{param}'",
                evidence=f"GET {url} (id+1)\n" + text[:800],
                proof_level=1,
                answers={"reproducible": True, "security_impact": False, "actionable": False, "root_cause_known": True},
            )
            ctx.set_fact(f"idor:{param}", {"url": url}, source=self.name)


class SsrfSkill(_QueueProbe):
    name = "ssrf_probe"
    description = "Inject OAST callback URLs into URL-like parameters (blind SSRF)."
    max_steps = 6

    def __init__(self, max_pairs: int = 4, port: int = 8888):
        super().__init__(max_pairs)
        self.oast = OastServer(port=port)
        self._started = False
        self._token = ""

    def payload(self, ctx: Context) -> Optional[str]:
        if not self._started:
            if not self.oast.start():
                return None
            self._started = True
        self._token = self.oast.token()
        return self.oast.url(self._token)

    def handle(self, ctx: Context, result: Result) -> None:
        if not self._started:
            return
        hit = self.oast.poll(self._token, timeout=3)
        if hit:
            url, param, payload = self._pending or ("", "", "")
            ctx.validator.add(
                title=f"ssrf: out-of-band callback from '{param}'",
                evidence=f"GET {url}\npayload={payload}\ncallback from {hit['client']} path={hit['path']}",
                proof_level=3,
            )
            ctx.set_fact(f"ssrf:{param}", {"url": url, "callback": hit["path"]}, source=self.name)

    def done(self, ctx: Context) -> bool:
        finished = super().done(ctx)
        if finished and self._started:
            self.oast.stop()
        return finished


class CorsSkill(_QueueProbe):
    name = "cors_probe"
    description = "Check for permissive CORS with credential reflection."
    max_steps = 6
    tool_name = "http_get_ex"
    CANARY = "http://argus-cors.example"

    def payload(self, ctx: Context) -> Optional[str]:
        return "argus"

    def extra_params(self, ctx: Context) -> Dict[str, Any]:
        return {"headers": {"Origin": self.CANARY}}

    def handle(self, ctx: Context, result: Result) -> None:
        hdrs = {k.lower(): v for k, v in (result.data.get("headers") or {}).items()}
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "")
        if acao and (self.CANARY in acao or acao == "*"):
            url, param, _ = self._pending or ("", "", "")
            ctx.validator.add(
                title=f"cors: permissive origin on '{param}'",
                evidence=f"GET {url}\nACAO={acao}\nACAC={acac}",
                proof_level=2 if acac.lower() == "true" else 1,
            )
            ctx.set_fact(f"cors:{param}", {"acao": acao, "acac": acac}, source=self.name)


class OpenRedirectSkill(_QueueProbe):
    name = "open_redirect_probe"
    description = "Inject an external URL into parameters and look for a redirect."
    max_steps = 6
    tool_name = "http_get_ex"
    CANARY = "http://argus-canary.example"

    def payload(self, ctx: Context) -> Optional[str]:
        return self.CANARY

    def extra_params(self, ctx: Context) -> Dict[str, Any]:
        return {"no_redirect": True}

    def handle(self, ctx: Context, result: Result) -> None:
        hdrs = {k.lower(): v for k, v in (result.data.get("headers") or {}).items()}
        loc = hdrs.get("location", "")
        code = result.data.get("status_code", 0)
        if 300 <= int(code or 0) < 400 and "argus-canary.example" in loc:
            url, param, _ = self._pending or ("", "", "")
            ctx.validator.add(
                title=f"open_redirect: '{param}' redirects off-site",
                evidence=f"GET {url}\nHTTP {code} Location: {loc}",
                proof_level=3,
            )
            ctx.set_fact(f"open_redirect:{param}", {"location": loc}, source=self.name)


class SstiSkill(_QueueProbe):
    name = "ssti_probe"
    description = "Probe parameters for server-side template injection with a math canary."
    max_steps = 6

    CANARY = "ARGUSSSTI7Q"

    def payload(self, ctx: Context) -> Optional[str]:
        return "{{7*7}}" + self.CANARY

    def handle(self, ctx: Context, result: Result) -> None:
        text = _text(result)
        # 49 must be ADJACENT to the canary (7*7 evaluated next to marker)
        # and the literal payload must be gone — an unrelated "49" plus a
        # reflected canary is not SSTI.
        _adjacent = re.search(r"49\D{0,40}" + self.CANARY + "|" + self.CANARY + r"\D{0,40}49", text)
        if _adjacent and "{{7*7}}" not in text:
            url, param, payload = self._pending or ("", "", "")
            ctx.validator.add(
                title=f"ssti: template evaluated in '{param}'",
                evidence=f"GET {url}\npayload={payload}\nresponse contained 49 + canary",
                proof_level=3,
            )
            ctx.set_fact(f"ssti:{param}", {"url": url}, source=self.name)


class NucleiSkill(Skill):
    name = "nuclei"
    description = "Run Nuclei templates against the web root."
    max_steps = 2

    def __init__(self):
        self._attempts = 0

    def propose(self, ctx: Context) -> Optional[Dict[str, Any]]:
        if "nuclei" in ctx.facts or "base_url" not in ctx.facts or self._attempts >= 1:
            return None
        self._attempts += 1
        url = (ctx.fact("base_url") or f"http://{ctx.target}").rstrip("/")
        return {"tool": "nuclei", "target": url, "params": {"url": url}}

    def observe(self, ctx: Context, result: Result) -> None:
        hits: List[Dict[str, str]] = []
        log_file = result.data.get("log_file")
        if log_file:
            from pathlib import Path

            text = Path(log_file).read_text(errors="replace") if Path(log_file).exists() else ""
            for line in text.splitlines():
                m = re.match(r"\[(\S+)\]\s+\[(\S+)\]\s+\[(\S+)\]\s+(\S+)", line.strip())
                if m:
                    hits.append({"template": m.group(1), "severity": m.group(3), "url": m.group(4)})
        for h in hits[:20]:
            ctx.validator.add(
                title=f"nuclei: {h['template']}",
                evidence=f"{h['url']} ({h['severity']})",
                proof_level=1,
                answers={"reproducible": True, "security_impact": False, "actionable": False, "root_cause_known": True},
            )
        ctx.set_fact("nuclei_findings", hits[:20], source=self.name)
        ctx.set_fact("nuclei", f"{len(hits)} template hits", source=self.name)

    def done(self, ctx: Context) -> bool:
        return "nuclei" in ctx.facts or self._attempts >= 1
