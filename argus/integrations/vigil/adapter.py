#!/usr/bin/env python3
"""VIGIL — Nuclei template-scan adapter.

Runs Nuclei in JSONL mode and normalizes each template match into a finding.
Template matches are *signals*, not proof: every finding starts as
``requires_manual_validation``.  Only configured profiles/templates may run, so
task settings cannot point Nuclei at arbitrary local template paths.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ...core.models import (
    Confidence,
    Severity,
    TaskSpec,
    VerificationStatus,
)
from ...core.store import sha256_file
from ..base import (
    BaseIntegration,
    IntegrationExecutionFailed,
    IntegrationNotAvailable,
    IntegrationResult,
    RawArtifact,
    redact_argv,
    read_capped,)

_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,120}$")
_URL_HOST = re.compile(r"^[a-z]+://([^/:\s]+)", re.IGNORECASE)
# Nuclei >= 3.11 silently skips unsigned `javascript:` (and, since 3.0,
# unsigned `code:`) templates.  We scan template YAML for those protocol
# keys plus the signed-template digest marker.
_SIGNED_PROTOCOLS = {"javascript", "code"}
_PROTOCOL_KEY = re.compile(
    r"^\s*(javascript|code)\s*:\s*(?:[{}\[\]|&>!\"']|$)", re.MULTILINE
)
_DIGEST_MARKER = re.compile(r"^\s*#?\s*digest\s*:", re.MULTILINE)

_OPERATION_PROFILE = {
    "template_scan": None,
    "tech_scan": "tech",
    "exposure_scan": "exposure",
    "misconfig_scan": "misconfig",
    "cve_scan": "cves",
    "tls_scan": "tls",
    "network_scan": "network",
}

_CATEGORY_TAGS = [
    ("cve", "vulnerability"),
    ("rce", "remote_code_execution"),
    ("sqli", "sql_injection"),
    ("xss", "cross_site_scripting"),
    ("ssrf", "server_side_request_forgery"),
    ("lfi", "local_file_inclusion"),
    ("rfi", "remote_file_inclusion"),
    ("xxe", "xml_external_entity"),
    ("csrf", "csrf"),
    ("idor", "access_control"),
    ("traversal", "path_traversal"),
    ("exposure", "exposure"),
    ("misconfig", "misconfiguration"),
    ("default-login", "default_credentials"),
    ("takeover", "subdomain_takeover"),
    ("tech", "technology"),
    ("detect", "technology"),
]


def _severity(value: Any) -> Severity:
    text = str(value or "").strip().lower()
    if text in {"critical", "high", "medium", "low", "info"}:
        return Severity(text)
    return Severity.INFO


def _host_of(event: Dict[str, Any]) -> str:
    host = str(event.get("host", "") or "").strip()
    if host:
        return host
    for key in ("url", "matched-at"):
        value = str(event.get(key, "") or "")
        match = _URL_HOST.match(value)
        if match:
            return match.group(1)
    return ""


def _as_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


class VigilIntegration(BaseIntegration):
    name = "VIGIL"
    display_name = "VIGIL"
    role = "Template-driven vulnerability and exposure scanning"
    upstream = "https://github.com/projectdiscovery/nuclei"
    license = "MIT"
    tool = "nuclei"

    # -- detection -----------------------------------------------------
    def binary(self) -> str:
        return str(self.config.get("binary") or "nuclei").strip() or "nuclei"

    def detect(self) -> Dict[str, Any]:
        binary = self.binary()
        path = self.which(binary)
        result: Dict[str, Any] = {
            "name": self.name,
            "installed": bool(path),
            "ready": False,
            "type": "vulnerability scanner",
            "version": "",
            "path": path or "",
            "dependencies": [],
            "message": "",
            "upstream": self.upstream,
            "license": self.license,
        }
        if not path:
            result["message"] = (
                f"Nuclei executable not found: {binary!r}. Install it explicitly "
                "and keep templates updated with 'nuclei -update-templates' after review."
            )
            result["action"] = "Install Nuclei after review; Argus never downloads it."
            return result
        outcome = self.run_process([binary, "-version"], timeout=self.detect_timeout())
        if outcome.timed_out and not outcome.cancelled:
            result["degraded"] = True
            result["version_timed_out"] = True
            result["message"] = (
                "Nuclei CLI detected; version query timed out "
                "(raise ARGUS_DETECT_TIMEOUT if this persists)."
            )
        elif outcome.ok:
            text = (outcome.stdout or outcome.stderr).strip()
            result["version"] = text.splitlines()[0][:160] if text else ""
        else:
            result["message"] = f"Nuclei failed to start (exit={outcome.exit_code})."
            result["stderr_tail"] = (outcome.stderr or "")[-500:]
            return result
        result["ready"] = True
        if "timed out" not in result["message"]:
            result["message"] = "Nuclei CLI detected."
        return result

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "operations": list(_OPERATION_PROFILE),
            "target_types": ["domain", "hostname", "url", "ip", "cidr"],
            "risk_by_operation": {operation: "active" for operation in _OPERATION_PROFILE},
            "requires_authorization": True,
            "executes_commands": True,
            "interfaces": ["nuclei -target <target> -jsonl -o <file>"],
            "profiles": sorted((self.config.get("profiles") or {}).keys()),
            "limitations": [
                "Matches are unverified until reproduced manually; false positives occur.",
                "Nuclei templates change upstream; pin and review templates for repeatability.",
                "Interactsh/OAST is disabled unless explicitly enabled in configuration.",
                "Active scanning can affect fragile services; use rate limits and a window.",
            ],
        }

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        try:
            rate = int(self.config.get("rate_limit", 25))
            if not (1 <= rate <= 500):
                errors.append("vigil.rate_limit must be between 1 and 500")
        except (TypeError, ValueError):
            errors.append("vigil.rate_limit must be an integer")
        try:
            concurrency = int(self.config.get("concurrency", 10))
            if not (1 <= concurrency <= 100):
                errors.append("vigil.concurrency must be between 1 and 100")
        except (TypeError, ValueError):
            errors.append("vigil.concurrency must be an integer")
        severities = self.config.get("severities") or []
        if not isinstance(severities, list) or not severities:
            errors.append("vigil.severities must be a non-empty list")
        else:
            unknown = [s for s in severities if str(s).lower() not in _SEVERITIES]
            if unknown:
                errors.append(f"unknown vigil severities: {unknown}")
        profiles = self.config.get("profiles") or {}
        if not isinstance(profiles, dict):
            errors.append("vigil.profiles must be a mapping")
        if not isinstance(self.config.get("require_signed_templates", True), bool):
            errors.append("vigil.require_signed_templates must be a boolean")
        if not self.which(self.binary()):
            warnings.append(f"Nuclei executable not found: {self.binary()}")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    # -- signed-template guard -----------------------------------------
    @staticmethod
    def _template_protocol_scan(path: Path) -> Dict[str, Any]:
        """Best-effort scan: which signed-protocols a template uses, signed?"""
        info: Dict[str, Any] = {"protocols": [], "signed": False}
        try:
            text = read_capped(path)
        except OSError:
            return info
        if _DIGEST_MARKER.search(text):
            info["signed"] = True
        info["protocols"] = sorted({m.group(1).lower() for m in _PROTOCOL_KEY.finditer(text)})
        return info

    def _signed_template_report(self, templates: List[str]) -> Dict[str, Any]:
        """Classify explicit templates; unsigned code/javascript is a refusal
        when require_signed_templates is on (Nuclei would skip them silently)."""
        per_template: Dict[str, Dict[str, Any]] = {}
        unsigned: List[str] = []
        for item in templates:
            scan = self._template_protocol_scan(Path(item))
            per_template[Path(item).name] = scan
            if scan["protocols"] and not scan["signed"]:
                unsigned.append(Path(item).name)
        return {"templates": per_template, "unsigned_signed_protocols": unsigned}

    # -- selection -----------------------------------------------------
    def _templates_dir(self) -> Optional[Path]:
        configured = str(self.config.get("templates_dir") or "").strip()
        if not configured:
            return None
        path = Path(configured).expanduser()
        return path.resolve() if path.is_dir() else None

    def _profile(self, task: TaskSpec) -> Dict[str, Any]:
        profiles = self.config.get("profiles") or {}
        requested = task.settings.get("profile") or _OPERATION_PROFILE.get(task.operation)
        if not requested:
            return {}
        if not isinstance(profiles, dict) or requested not in profiles:
            raise IntegrationNotAvailable(
                f"VIGIL profile '{requested}' is not configured; available: {sorted(profiles or {})}"
            )
        profile = profiles.get(requested) or {}
        return profile if isinstance(profile, dict) else {}

    def _templates(self, task: TaskSpec, profile: Dict[str, Any]) -> List[str]:
        requested = task.settings.get("templates")
        if requested is None:
            requested = profile.get("templates")
        if not requested:
            return []
        if isinstance(requested, str):
            requested = [item.strip() for item in requested.split(",") if item.strip()]
        root = self._templates_dir()
        out: List[str] = []
        for item in requested:
            text = str(item).strip()
            if not text or not _SAFE_TOKEN.match(text):
                raise IntegrationNotAvailable(f"VIGIL refused unsafe template selector: {text!r}")
            if root is None:
                raise IntegrationNotAvailable(
                    "VIGIL custom templates require integrations.vigil.templates_dir"
                )
            candidate = (root / text).resolve()
            if root not in candidate.parents and candidate != root:
                raise IntegrationNotAvailable(f"VIGIL template escapes templates_dir: {text}")
            if not candidate.exists():
                raise IntegrationNotAvailable(f"VIGIL template not found: {text}")
            out.append(str(candidate))
        return out

    def _tags(self, task: TaskSpec, profile: Dict[str, Any]) -> List[str]:
        requested = task.settings.get("tags") or profile.get("tags") or []
        if isinstance(requested, str):
            requested = [item.strip() for item in requested.split(",") if item.strip()]
        tags: List[str] = []
        for item in requested:
            text = str(item).strip().lower()
            if not text:
                continue
            if not re.match(r"^[a-z0-9][a-z0-9_-]{0,60}$", text):
                raise IntegrationNotAvailable(f"VIGIL refused unsafe tag: {text!r}")
            tags.append(text)
        return tags

    def _severities(self, task: TaskSpec, profile: Dict[str, Any]) -> List[str]:
        requested = (
            task.settings.get("severities")
            or profile.get("severities")
            or self.config.get("severities")
            or ["low", "medium", "high", "critical"]
        )
        if isinstance(requested, str):
            requested = [item.strip() for item in requested.split(",") if item.strip()]
        values: List[str] = []
        allowed = {str(item).lower() for item in (self.config.get("severities") or [])}
        for item in requested:
            text = str(item).strip().lower()
            if text not in _SEVERITIES:
                raise IntegrationNotAvailable(f"VIGIL refused unknown severity: {text!r}")
            if allowed and text not in allowed and text != "info":
                raise IntegrationNotAvailable(
                    f"VIGIL severity '{text}' is not enabled in integrations.vigil.severities"
                )
            if text not in values:
                values.append(text)
        return values

    # -- execution -----------------------------------------------------
    def execute(self, task: TaskSpec) -> IntegrationResult:
        try:
            return self._scan(task)
        except IntegrationNotAvailable as exc:
            return IntegrationResult(status="blocked", summary=str(exc), error=str(exc))
        except IntegrationExecutionFailed as exc:
            return IntegrationResult(status="failed", summary=str(exc), error=str(exc))

    def _scan(self, task: TaskSpec) -> IntegrationResult:
        self.prepare_task(task)
        binary = self.binary()
        self._resolve_argv([binary])
        profile = self._profile(task)
        tags = self._tags(task, profile)
        templates = self._templates(task, profile)
        severities = self._severities(task, profile)
        if not tags and not templates:
            raise IntegrationNotAvailable(
                "VIGIL needs a profile with tags/templates; refusing a full-template run"
            )
        require_signed = task.settings.get(
            "require_signed_templates", self.config.get("require_signed_templates", True)
        )
        signed_report = self._signed_template_report(templates)
        if require_signed and signed_report["unsigned_signed_protocols"]:
            raise IntegrationNotAvailable(
                "VIGIL refused unsigned code/javascript template(s): "
                + ", ".join(signed_report["unsigned_signed_protocols"])
                + ". Sign them with 'nuclei -sign -t <file>' or set "
                "vigil.require_signed_templates=false to allow them explicitly."
            )

        timeout = int(
            task.settings.get("timeout_seconds")
            or self.config.get("timeout_seconds")
            or task.timeout_seconds
        )
        timeout = max(30, min(timeout, 3600))
        rate_limit = int(task.settings.get("rate_limit") or self.config.get("rate_limit", 25) or 25)
        concurrency = int(
            task.settings.get("concurrency") or self.config.get("concurrency", 10) or 10
        )
        request_timeout = int(
            task.settings.get("request_timeout") or self.config.get("request_timeout", 10) or 10
        )
        rate_limit = max(1, min(rate_limit, 500))
        concurrency = max(1, min(concurrency, 100))
        request_timeout = max(1, min(request_timeout, 120))

        workdir = self.workdir(task, f"vigil_{task.task_id}")
        output_file = workdir / "nuclei.jsonl"
        for stale in workdir.glob("nuclei.jsonl*"):
            try:
                stale.unlink()
            except OSError:
                pass

        argv = [
            binary,
            "-target",
            task.target.value,
            "-jsonl",
            "-o",
            str(output_file),
            "-severity",
            ",".join(severities),
            "-rate-limit",
            str(rate_limit),
            "-concurrency",
            str(concurrency),
            "-timeout",
            str(request_timeout),
            "-no-color",
            "-disable-update-check",
            "-silent",
        ]
        if tags:
            argv.extend(["-tags", ",".join(tags)])
        for template in templates:
            argv.extend(["-t", template])
        if not bool(self.config.get("allow_interactsh", False)):
            argv.append("-no-interactsh")
        if bool(self.config.get("omit_raw", True)):
            argv.append("-omit-raw")
        if require_signed:
            # Fail loudly instead of silently skipping unsigned templates.
            argv.append("-dut")
        if templates and any(
            "code" in (signed_report["templates"].get(Path(t).name, {}).get("protocols") or [])
            for t in templates
        ):
            # Unsigned code templates are disabled by Nuclei unless -code is
            # set; only enable it for explicitly configured code templates.
            argv.append("-code")

        outcome = self.run_process(
            argv, timeout=timeout, cwd=workdir, execution_id=task.task_id
        )
        stdout = outcome.stdout or ""
        stderr = outcome.stderr or ""

        raw_text = ""
        if output_file.is_file():
            try:
                raw_text = read_capped(output_file)
            except OSError:
                raw_text = ""
        if not raw_text.strip():
            raw_text = stdout

        artifacts: List[RawArtifact] = [
            RawArtifact(
                name=f"vigil_{task.operation}_results",
                content=raw_text,
                media_type="application/x-ndjson",
                suffix="jsonl",
                source=self.upstream,
            )
        ]
        if stderr:
            artifacts.append(
                RawArtifact(
                    name=f"vigil_{task.operation}_stderr",
                    content=stderr,
                    media_type="text/plain",
                    suffix="log",
                    source=self.upstream,
                )
            )

        template_hashes: Dict[str, str] = {}
        for item in templates:
            try:
                template_hashes[Path(item).name] = sha256_file(Path(item))
            except OSError:
                template_hashes[Path(item).name] = ""

        command_meta = {
            "command": redact_argv(outcome.argv),
            "profile": task.settings.get("profile") or _OPERATION_PROFILE.get(task.operation),
            "tags": tags,
            "templates": [Path(item).name for item in templates],
            "template_hashes": template_hashes,
            "template_signed": signed_report,
            "require_signed_templates": bool(require_signed),
            "severities": severities,
            "rate_limit": rate_limit,
            "concurrency": concurrency,
            "interactsh": bool(self.config.get("allow_interactsh", False)),
            "timeout_seconds": timeout,
        }
        if getattr(outcome, "cancelled", False):
            return IntegrationResult(
                status="cancelled",
                summary="Nuclei cancelled by operator",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )
        if outcome.timed_out:
            return IntegrationResult(
                status="timeout",
                summary=f"Nuclei timed out after {timeout}s",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )

        events, parse_errors = self._parse_jsonl(raw_text)
        if not events and not outcome.ok:
            return IntegrationResult(
                status="failed",
                summary=f"Nuclei failed (exit={outcome.exit_code})",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=(stderr or "no results produced")[-1000:],
                metadata={"command": command_meta, "parse_errors": parse_errors[:5]},
            )

        findings, metadata = self._normalize(task, events)
        metadata.update(
            {
                "command": command_meta,
                "events_total": len(events),
                "parse_errors": parse_errors[:5],
            }
        )
        return IntegrationResult(
            status="completed",
            summary=f"{len(events)} template match(es), {len(findings)} finding(s)",
            findings=findings,
            raw=artifacts,
            exit_code=outcome.exit_code,
            metadata=metadata,
        )

    @staticmethod
    def _parse_jsonl(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
        events: List[Dict[str, Any]] = []
        errors: List[str] = []
        for line in (text or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(str(exc))
                continue
            if isinstance(item, dict):
                events.append(item)
        return events, errors

    # -- normalization -------------------------------------------------
    def _normalize(
        self, task: TaskSpec, events: Iterable[Dict[str, Any]]
    ) -> Tuple[List[Any], Dict[str, Any]]:
        limit = int(task.settings.get("max_findings") or self.config.get("max_findings") or 500)
        findings: List[Any] = []
        seen: set = set()
        skipped = 0
        for event in events:
            if event.get("matcher-status") is False:
                skipped += 1
                continue
            raw_info = event.get("info")
            info: Dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
            template_id = str(event.get("template-id") or event.get("template") or "unknown")
            matched_at = str(
                event.get("matched-at")
                or event.get("url")
                or event.get("host")
                or task.target.value
            )
            matcher = str(event.get("matcher-name") or "")
            key = (template_id, matched_at, matcher)
            if key in seen:
                skipped += 1
                continue
            seen.add(key)

            name = str(info.get("name") or template_id)
            severity = _severity(info.get("severity"))
            tags = [str(tag).lower() for tag in _as_list(info.get("tags"))]
            category = "vulnerability"
            for tag, mapped in _CATEGORY_TAGS:
                if tag in tags:
                    category = mapped
                    break
            host = _host_of(event)
            raw_classification = info.get("classification")
            classification: Dict[str, Any] = (
                raw_classification if isinstance(raw_classification, dict) else {}
            )
            references = _as_list(info.get("reference"))
            cves = _as_list(classification.get("cve-id"))
            cwes = _as_list(classification.get("cwe-id"))
            for cve in cves[:5]:
                references.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
            for cwe in cwes[:5]:
                references.append(f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html")

            description_bits = [
                str(info.get("description") or "").strip(),
                f"Template `{template_id}` matched at `{matched_at}`.",
            ]
            extracted = _as_list(event.get("extracted-results"))
            if extracted:
                description_bits.append(
                    "Extracted values: " + ", ".join(item[:120] for item in extracted[:10])
                )
            if event.get("type"):
                description_bits.append(f"Protocol: {event.get('type')}.")

            remediation = _as_list(info.get("remediation"))
            if not remediation and category in {"misconfiguration", "exposure"}:
                remediation = [
                    "Review the matched service configuration and remove unnecessary exposure.",
                    "Confirm the finding manually before reporting it as a vulnerability.",
                ]

            findings.append(
                self.make_finding(
                    task,
                    title=f"{name} — {host or task.target.value}",
                    severity=severity,
                    confidence=Confidence.MEDIUM,
                    verification=(
                        VerificationStatus.UNVERIFIED
                        if severity == Severity.INFO
                        else VerificationStatus.REQUIRES_MANUAL_VALIDATION
                    ),
                    category=category,
                    description="\n".join(bit for bit in description_bits if bit),
                    affected_asset=host or task.target.value,
                    references=references,
                    remediation=remediation,
                    metadata={
                        "template_id": template_id,
                        "template_path": str(event.get("template-path") or ""),
                        "matcher_name": matcher,
                        "type": str(event.get("type") or ""),
                        "url": str(event.get("url") or ""),
                        "matched_at": matched_at,
                        "port": str(event.get("port") or ""),
                        "scheme": str(event.get("scheme") or ""),
                        "ip": str(event.get("ip") or ""),
                        "tags": tags,
                        "cve": cves,
                        "cwe": cwes,
                        "cvss_score": classification.get("cvss-score"),
                        "cvss_metrics": str(classification.get("cvss-metrics") or ""),
                        "extracted_results": extracted[:20],
                        "matcher_status": event.get("matcher-status"),
                        "timestamp": str(event.get("timestamp") or ""),
                    },
                )
            )
            if len(findings) >= limit:
                skipped += 1
                break

        metadata = {
            "events_total": len(list(events)) if isinstance(events, list) else len(findings) + skipped,
            "findings": len(findings),
            "skipped": skipped,
            "truncated": skipped > 0,
            "source_tool": self.tool,
            "source": self.upstream,
        }
        return findings, metadata
