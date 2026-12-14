#!/usr/bin/env python3
"""HERMES — SpiderFoot OSINT adapter.

Uses SpiderFoot's documented CLI (``sf.py -s ... -m ... -o json``).  Only
configured modules may run: task settings cannot inject arbitrary modules.
Passive and active module sets are separated, and third-party API modules are
never enabled implicitly.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ...core.models import (
    Confidence,
    Severity,
    TaskSpec,
    VerificationStatus,
)
from ..base import (
    BaseIntegration,
    IntegrationNotAvailable,
    IntegrationResult,
    RawArtifact,
    redact_argv,
)

# SpiderFoot's stdout JSON prints the *description* for ``type``, not the
# internal event code, so map descriptions back.  Keys are lower-cased
# descriptions from SpiderFoot's ``tbl_event_types`` seed data.
_EVENT_CODES = {
    "domain name": "DOMAIN_NAME",
    "domain name (parent)": "DOMAIN_NAME_PARENT",
    "internet name": "INTERNET_NAME",
    "internet name - unresolved": "INTERNET_NAME_UNRESOLVED",
    "ip address": "IP_ADDRESS",
    "ipv6 address": "IPV6_ADDRESS",
    "email address": "EMAILADDR",
    "hacked email address": "EMAILADDR_COMPROMISED",
    "open tcp port": "TCP_PORT_OPEN",
    "tcp port open": "TCP_PORT_OPEN",
    "open udp port": "UDP_PORT_OPEN",
    "udp port open": "UDP_PORT_OPEN",
    "open tcp port banner": "TCP_PORT_OPEN_BANNER",
    "web server": "WEBSERVER_BANNER",
    "web technology": "WEBSERVER_TECHNOLOGY",
    "ssl certificate - issued to": "SSL_CERTIFICATE_ISSUED",
    "ssl certificate - issued by": "SSL_CERTIFICATE_ISSUER",
    "ssl certificate - subject": "SSL_CERTIFICATE_ISSUED",
    "ssl certificate - issuer": "SSL_CERTIFICATE_ISSUER",
    "raw dns records": "RAW_DNS_RECORDS",
    "dns txt record": "DNS_TEXT",
    "domain whois": "DOMAIN_WHOIS",
    "netblock whois": "NETBLOCK_WHOIS",
    "username": "USERNAME",
    "account on external site": "ACCOUNT_EXTERNAL_OWNED",
    "hacked account on external site": "ACCOUNT_EXTERNAL_OWNED_COMPROMISED",
    "compromised password": "PASSWORD_COMPROMISED",
    "co-hosted site": "CO_HOSTED_SITE",
    "similar domain": "SIMILARDOMAIN",
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

_RISK_WORDS = {
    "vulnerability": Severity.HIGH,
    "malicious": Severity.HIGH,
    "blacklist": Severity.MEDIUM,
    "blacklisted": Severity.MEDIUM,
    "phishing": Severity.HIGH,
    "leak": Severity.HIGH,
    "compromised": Severity.CRITICAL,
    "credential": Severity.HIGH,
    "password": Severity.HIGH,
    "takeover": Severity.HIGH,
    "hijack": Severity.HIGH,
    "hacked": Severity.HIGH,
    "breach": Severity.HIGH,
    "deface": Severity.MEDIUM,
    "exposed": Severity.MEDIUM,
    "open port": Severity.LOW,
}


def _code_of(display: str, module: str) -> str:
    key = str(display or "").strip().lower()
    if key in _EVENT_CODES:
        return _EVENT_CODES[key]
    if "subdomain" in key or "internet name" in key:
        return "INTERNET_NAME"
    if "domain" in key:
        return "DOMAIN_NAME"
    if "email" in key:
        return "EMAILADDR"
    if "port" in key and "open" in key:
        return "UDP_PORT_OPEN" if "udp" in key else "TCP_PORT_OPEN"
    if "certificate" in key or "ssl" in key:
        return "SSL_CERTIFICATE_ISSUED"
    if "password" in key or "credential" in key:
        return "PASSWORD_COMPROMISED"
    if "username" in key or "account" in key:
        return "ACCOUNT_EXTERNAL_OWNED"
    return key.upper().replace(" ", "_") or "EVENT"


def _severity_for(code: str, text: str) -> Severity:
    lowered = f"{code} {text}".lower()
    for word, severity in _RISK_WORDS.items():
        if word in lowered:
            return severity
    if code in {"TCP_PORT_OPEN", "UDP_PORT_OPEN"}:
        if any(port in lowered for port in ("3389", "445", "1433", "3306", "5432", "6379", "27017", "9200")):
            return Severity.MEDIUM
        return Severity.LOW
    return Severity.INFO


class HermesIntegration(BaseIntegration):
    name = "HERMES"
    display_name = "HERMES"
    role = "OSINT and external attack-surface intelligence"
    upstream = "https://github.com/smicallef/spiderfoot"
    license = "MIT"
    tool = "spiderfoot"

    # -- paths / detection --------------------------------------------
    def home(self) -> Optional[Path]:
        configured = str(self.config.get("home") or os.environ.get("ARGUS_SPIDERFOOT_HOME", "")).strip()
        if not configured:
            return None
        return Path(configured).expanduser()

    def sf_script(self) -> Optional[Path]:
        home = self.home()
        if not home:
            return None
        script = home / str(self.config.get("sf_script", "sf.py") or "sf.py")
        return script if script.is_file() else None

    def cli(self) -> Optional[str]:
        """Locate a ``spiderfoot`` wrapper/binary (distro package, pipx, PATH)."""
        configured = str(
            self.config.get("binary") or os.environ.get("ARGUS_SPIDERFOOT_BIN", "")
        ).strip()
        if configured:
            found = self.which(configured)
            if found:
                return found
        return self.which("spiderfoot")

    def invocation(self) -> Optional[tuple[List[str], Optional[Path]]]:
        """Return ``(argv-prefix, cwd)`` for the best available interface.

        An explicitly configured SpiderFoot home always wins: we only fall back
        to the packaged ``spiderfoot`` wrapper when no home is configured. This
        keeps a misconfigured home honest instead of silently running a
        different SpiderFoot installation.
        """
        home = self.home()
        script = self.sf_script()
        if home:
            if script:
                python = self.python()
                if self.which(python):
                    return [python, str(script)], home
            configured = str(
                self.config.get("binary") or os.environ.get("ARGUS_SPIDERFOOT_BIN", "")
            ).strip()
            if configured:
                found = self.which(configured)
                if found:
                    return [found], home
            return None
        cli = self.cli()
        if cli:
            return [cli], None
        return None

    def python(self) -> str:
        configured = str(self.config.get("python") or os.environ.get("ARGUS_SPIDERFOOT_PYTHON", "")).strip()
        if configured:
            return configured
        home = self.home()
        if home:
            candidates = (
                home / ".venv" / "Scripts" / "python.exe",
                home / ".venv" / "bin" / "python",
                home / "venv" / "Scripts" / "python.exe",
                home / "venv" / "bin" / "python",
            )
            for candidate in candidates:
                if candidate.is_file():
                    return str(candidate)
        return self.python_binary()

    def detect(self) -> Dict[str, Any]:
        home = self.home()
        script = self.sf_script()
        cli = self.cli()
        python = self.python()
        python_path = self.which(python)
        result: Dict[str, Any] = {
            "name": self.name,
            "installed": bool(script or cli),
            "ready": False,
            "type": "OSINT",
            "version": "",
            "path": str(script) if script else (cli or ""),
            "home": str(home) if home else "",
            "python": python_path or python,
            "cli": cli or "",
            "dependencies": [],
            "message": "",
            "upstream": self.upstream,
            "license": self.license,
        }
        invocation = self.invocation()
        if invocation is None:
            if home and not script:
                result["message"] = f"sf.py not found under {home}"
                result["action"] = "Point integrations.hermes.home at a SpiderFoot clone or clear it to use the system spiderfoot CLI."
            elif home and script and not python_path:
                result["message"] = f"SpiderFoot Python interpreter not found: {python}"
                result["action"] = "Create the SpiderFoot virtualenv or set integrations.hermes.python."
            elif not home and not cli:
                result["message"] = (
                    "SpiderFoot not found. Install SpiderFoot or set "
                    "ARGUS_SPIDERFOOT_HOME (or integrations.hermes.home)."
                )
                result["action"] = (
                    "Install SpiderFoot on the host and point ARGUS at it; Argus never installs it silently."
                )
            else:
                result["message"] = (
                    "SpiderFoot sf.py is present but no usable Python interpreter was found."
                )
                result["action"] = "Set integrations.hermes.python to a working interpreter."
            return result

        argv_prefix, cwd = invocation
        outcome = self.run_process([*argv_prefix, "-V"], timeout=self.detect_timeout(), cwd=cwd)
        if outcome.timed_out and not outcome.cancelled:
            # The executable exists and started; a slow version query must not
            # make a working installation look unavailable on a busy host.
            result["ready"] = True
            result["degraded"] = True
            result["version_timed_out"] = True
            result["message"] = (
                "SpiderFoot CLI detected; version query timed out "
                "(raise ARGUS_DETECT_TIMEOUT if this persists)."
            )
        elif outcome.ok:
            text = (outcome.stdout or outcome.stderr).strip()
            result["version"] = text.splitlines()[-1][:160] if text else ""
            result["ready"] = True
            result["message"] = "SpiderFoot CLI detected and runnable."
        else:
            result["message"] = (
                "SpiderFoot could not start. Its Python dependencies may be missing "
                f"(exit={outcome.exit_code})."
            )
            result["action"] = (
                f"Install SpiderFoot requirements with {python} -m pip install -r "
                "requirements.txt (ask first)."
            )
            result["stderr_tail"] = (outcome.stderr or "")[-500:]
            return result

        if script:
            dep = self.run_process(
                [self.python(), "-c", "import cherrypy, netaddr, requests; print('deps-ok')"],
                timeout=self.detect_timeout(),
                cwd=home,
            )
            result["dependencies"] = [
                {"name": "cherrypy", "ok": dep.ok},
                {"name": "netaddr", "ok": dep.ok},
                {"name": "requests", "ok": dep.ok},
            ]
            if not dep.ok:
                result["ready"] = False
                result["message"] = "SpiderFoot Python dependencies are incomplete."
                result["action"] = "Install SpiderFoot's requirements in its virtualenv after review."
                return result
        else:
            result["dependencies"] = [{"name": "spiderfoot-cli", "ok": True}]
        return result

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "operations": ["passive_intel", "active_intel"],
            "target_types": ["domain", "hostname", "ip", "cidr", "asn", "email"],
            "risk_by_operation": {"passive_intel": "passive", "active_intel": "active"},
            "requires_authorization": True,
            "executes_commands": True,
            "interfaces": ["python sf.py -s TARGET -m MODULES -o json"],
            "limitations": [
                "Third-party API modules require separate API keys and are disabled by default.",
                "Active modules (port scanning, DNS brute force) require explicit active approval.",
                "The open-source edition is single-target; SpiderFoot HX features are not included.",
                "Output type display names are mapped back to event codes on a best-effort basis.",
            ],
            "module_counts": {
                "passive": len(self.config.get("passive_modules", [])),
                "active": len(self.config.get("active_modules", [])),
                "third_party": len(self.config.get("third_party_modules", [])),
            },
        }

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        passive = self.config.get("passive_modules")
        active = self.config.get("active_modules")
        if not isinstance(passive, list) or not passive:
            errors.append("hermes.passive_modules must be a non-empty list")
        if not isinstance(active, list):
            errors.append("hermes.active_modules must be a list")
        overlap = set(passive or []) & set(active or [])
        if overlap:
            warnings.append(f"modules listed as both passive and active: {sorted(overlap)}")
        if not self.home() and not self.cli():
            warnings.append("ARGUS_SPIDERFOOT_HOME is not configured and no spiderfoot CLI was found")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    def allowed_modules(self) -> set:
        return set(self.config.get("passive_modules", []) or []) | set(
            self.config.get("active_modules", []) or []
        ) | set(self.config.get("third_party_modules", []) or [])

    def _modules_for(self, operation: str, settings: Dict[str, Any]) -> List[str]:
        if operation == "active_intel":
            default = list(self.config.get("active_modules", []) or [])
        else:
            default = list(self.config.get("passive_modules", []) or [])
        requested = settings.get("modules")
        if isinstance(requested, str):
            requested = [item.strip() for item in requested.split(",") if item.strip()]
        if requested:
            # Tier separation is enforced here, not just by the operation's
            # risk label: passive_intel may only run passive modules, even
            # when settings name active ones (audit H3).
            passive = set(self.config.get("passive_modules", []) or [])
            active = set(self.config.get("active_modules", []) or [])
            third = set(self.config.get("third_party_modules", []) or [])
            if operation == "active_intel":
                allowed = passive | active
                if settings.get("allow_third_party_modules"):
                    allowed |= third
            else:
                allowed = passive
            rejected = [item for item in requested if item not in allowed]
            if rejected:
                raise IntegrationNotAvailable(
                    f"HERMES refused unconfigured modules: {', '.join(rejected)}"
                )
            default = [str(item) for item in requested]
        return default

    def _run_scan(self, task: TaskSpec) -> IntegrationResult:
        invocation = self.invocation()
        if invocation is None:
            raise IntegrationNotAvailable(
                "HERMES is not configured. Install SpiderFoot or set ARGUS_SPIDERFOOT_HOME "
                "to a SpiderFoot clone."
            )
        argv_prefix, cwd = invocation
        modules = self._modules_for(task.operation, task.settings)
        if not modules:
            raise IntegrationNotAvailable("HERMES has no modules configured for this operation")
        try:
            timeout = int(task.settings.get("timeout_seconds") or self.config.get("timeout_seconds") or task.timeout_seconds)
        except (TypeError, ValueError):
            timeout = task.timeout_seconds
        timeout = max(10, min(timeout, int(task.timeout_seconds or 3600), 3600))
        try:
            max_threads = int(task.settings.get("max_threads") or self.config.get("max_threads", 3) or 3)
        except (TypeError, ValueError):
            raise IntegrationNotAvailable("HERMES refused non-numeric max_threads")
        max_threads = max(1, min(max_threads, 5))
        scan_profile = str(
            task.settings.get("scan_profile") or self.config.get("scan_profile") or ""
        ).strip().lower()
        if scan_profile and scan_profile not in {"all", "footprint", "investigate", "passive"}:
            raise IntegrationNotAvailable(
                f"HERMES refused scan_profile: {scan_profile!r} "
                "(expected all, footprint, investigate or passive)"
            )
        argv = [
            *argv_prefix,
            "-s",
            task.target.value,
            "-m",
            ",".join(modules),
            "-o",
            "json",
            "-q",
            "-max-threads",
            str(max_threads),
        ]
        if scan_profile:
            argv.extend(["-u", scan_profile])
        self.prepare_task(task)
        outcome = self.run_process(argv, timeout=timeout, cwd=cwd, execution_id=task.task_id)
        raw_stdout = RawArtifact(
            name=f"hermes_{task.operation}_stdout",
            content=outcome.stdout or "",
            media_type="application/json",
            suffix="json",
            source=self.upstream,
        )
        raw_stderr = RawArtifact(
            name=f"hermes_{task.operation}_stderr",
            content=outcome.stderr or "",
            media_type="text/plain",
            suffix="log",
            source=self.upstream,
        )
        artifacts = [raw_stdout]
        if outcome.stderr:
            artifacts.append(raw_stderr)
        command_meta = {
            "command": redact_argv(outcome.argv),
            "modules": modules,
            "max_threads": max_threads,
            "scan_profile": scan_profile or None,
            "timeout_seconds": timeout,
        }
        if getattr(outcome, "cancelled", False):
            return IntegrationResult(
                status="cancelled",
                summary="SpiderFoot cancelled by operator",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )
        if outcome.timed_out:
            return IntegrationResult(
                status="timeout",
                summary=f"SpiderFoot timed out after {timeout}s",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )

        events: List[Dict[str, Any]] = []
        parse_error = ""
        if outcome.stdout.strip():
            try:
                parsed = self.parse_json(outcome.stdout)
                if isinstance(parsed, dict):
                    parsed = parsed.get("events", [])
                if isinstance(parsed, list):
                    events = [item for item in parsed if isinstance(item, dict)]
            except Exception as exc:
                parse_error = str(exc)

        if not events and not outcome.ok:
            return IntegrationResult(
                status="failed",
                summary=f"SpiderFoot failed (exit={outcome.exit_code})",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=(outcome.stderr or parse_error or "no events produced")[-1000:],
                metadata={"command": command_meta},
            )

        findings, metadata = self._normalize(task, events)
        metadata["command"] = command_meta
        metadata["events_total"] = len(events)
        metadata["parse_error"] = parse_error
        if parse_error and not events:
            return IntegrationResult(
                status="failed",
                summary="SpiderFoot produced unparseable output",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=parse_error,
                metadata=metadata,
            )
        return IntegrationResult(
            status="completed",
            summary=f"{len(events)} SpiderFoot event(s), {len(findings)} normalized finding(s)",
            findings=findings,
            raw=artifacts,
            exit_code=outcome.exit_code,
            metadata=metadata,
        )

    def execute(self, task: TaskSpec) -> IntegrationResult:
        try:
            return self._run_scan(task)
        except IntegrationNotAvailable as exc:
            return IntegrationResult(status="blocked", summary=str(exc), error=str(exc))

    # -- normalization -------------------------------------------------
    def _normalize(self, task: TaskSpec, events: Iterable[Dict[str, Any]]):
        try:
            limit = int(task.settings.get("max_findings") or self.config.get("max_findings") or 500)
        except (TypeError, ValueError):
            limit = 500
        limit = max(1, min(limit, 5000))
        findings = []
        assets: List[str] = []
        open_ports = []
        emails = []
        technologies = []
        risky = []

        for event in events:
            display = str(event.get("type", ""))
            module = str(event.get("module", ""))
            data = event.get("data", "")
            source = str(event.get("source", ""))
            code = _code_of(display, module)
            if code == "INTERNET_NAME" or code == "DOMAIN_NAME":
                if isinstance(data, str):
                    assets.append(data)
            elif code == "IP_ADDRESS" or code == "IPV6_ADDRESS":
                if isinstance(data, str):
                    assets.append(data)
            elif code in {"TCP_PORT_OPEN", "UDP_PORT_OPEN"}:
                open_ports.append((code, str(data), module, source))
            elif code == "EMAILADDR":
                emails.append((str(data), module))
            elif code in {"WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY"}:
                technologies.append((str(data), module))
            elif any(
                word in f"{display} {data}".lower()
                for word in (
                    "vulnerab",
                    "malicious",
                    "blacklist",
                    "leak",
                    "hacked",
                    "breach",
                    "compromised",
                    "takeover",
                    "exposed",
                    "phishing",
                    "deface",
                )
            ):
                risky.append((code, str(data), module, display))

        if assets:
            unique_assets = sorted({a for a in assets if a})
            findings.append(
                self.make_finding(
                    task,
                    title=f"OSINT asset discovery ({len(unique_assets)} asset(s))",
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    verification=VerificationStatus.UNVERIFIED,
                    category="osint_asset",
                    description=(
                        "SpiderFoot discovered external assets and identifiers. These are "
                        "intelligence leads, not vulnerabilities. Confirm scope before scanning them."
                    ),
                    metadata={"assets": unique_assets[:200], "asset_count": len(unique_assets)},
                )
            )

        for code, data, module, source in open_ports:
            if len(findings) >= limit:
                break
            findings.append(
                self.make_finding(
                    task,
                    title=f"Open service exposed: {data}",
                    severity=_severity_for(code, data),
                    confidence=Confidence.MEDIUM,
                    verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                    category="network_exposure",
                    description=f"SpiderFoot module {module} reported an open service ({data}).",
                    affected_asset=str(source or task.target.value),
                    metadata={"event": code, "source_module": module},
                )
            )

        if technologies:
            unique_tech = sorted({tech for tech, _ in technologies})
            findings.append(
                self.make_finding(
                    task,
                    title=f"Technology fingerprint ({len(unique_tech)} item(s))",
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    verification=VerificationStatus.UNVERIFIED,
                    category="technology",
                    description="Observed web server banners and technologies from passive collection.",
                    metadata={"technologies": unique_tech[:100]},
                )
            )

        if emails:
            unique_emails = sorted({email for email, _ in emails})
            findings.append(
                self.make_finding(
                    task,
                    title=f"Public email identifiers ({len(unique_emails)} found)",
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                    category="identity_osint",
                    description=(
                        "Public email addresses were observed. They are identifiers, not proof "
                        "of ownership or compromise; handle them as personal data."
                    ),
                    metadata={"emails": unique_emails[:100]},
                )
            )

        for code, data, module, display in risky[:limit]:
            if len(findings) >= limit:
                break
            findings.append(
                self.make_finding(
                    task,
                    title=f"OSINT risk signal: {display or code}",
                    severity=_severity_for(code, data),
                    confidence=Confidence.LOW,
                    verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                    category="osint_risk",
                    description=f"Module {module} reported: {data}",
                    metadata={"event": code, "source_module": module, "raw_data": data[:1000]},
                )
            )

        if len(findings) > limit:
            findings = findings[:limit]
        metadata = {
            "assets": sorted({a for a in assets if a})[:500],
            "open_ports": [item[0] for item in open_ports][:200],
            "emails_found": len(emails),
            "technology_items": len(technologies),
            "risk_signals": len(risky),
            "truncated": len(risky) > limit,
            "source_tool": self.tool,
            "source": self.upstream,
        }
        return findings, metadata
