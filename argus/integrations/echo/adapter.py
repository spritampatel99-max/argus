#!/usr/bin/env python3
"""ECHO — Sherlock username-presence adapter.

Runs the documented Sherlock CLI for a single username and reads the CSV it
writes.  A hit means *the username exists on that site*, never that a specific
person owns it.  Findings therefore stay low-severity and require manual
validation.

Sherlock contacts many third-party sites.  Argus records that fact in the
finding metadata and requires the assessment scope to authorize
``username_lookup`` before the adapter runs.
"""
from __future__ import annotations

import csv
import io
from typing import Any, Dict, List, Tuple

from ...core.models import Confidence, Severity, TaskSpec, VerificationStatus
from ..base import (
    BaseIntegration,
    IntegrationExecutionFailed,
    IntegrationNotAvailable,
    IntegrationResult,
    RawArtifact,
    redact_argv,
    read_capped,)

_CLAIMED = "claimed"
_CSV_COLUMNS = [
    "username",
    "name",
    "url_main",
    "url_user",
    "exists",
    "http_status",
    "response_time_s",
]


class EchoIntegration(BaseIntegration):
    name = "ECHO"
    display_name = "ECHO"
    role = "Username and public-profile intelligence"
    upstream = "https://github.com/sherlock-project/sherlock"
    license = "MIT"
    tool = "sherlock"

    # -- detection -----------------------------------------------------
    def binary(self) -> str:
        configured = str(self.config.get("binary") or "").strip()
        return configured or "sherlock"

    def detect(self) -> Dict[str, Any]:
        binary = self.binary()
        path = self.which(binary)
        result: Dict[str, Any] = {
            "name": self.name,
            "installed": bool(path),
            "ready": False,
            "type": "username OSINT",
            "version": "",
            "path": path or "",
            "dependencies": [],
            "message": "",
            "upstream": self.upstream,
            "license": self.license,
        }
        if not path:
            result["message"] = (
                f"Sherlock executable not found: {binary!r}. Install it explicitly "
                "(pipx install sherlock-project) and ensure it is on PATH."
            )
            result["action"] = "Install Sherlock after review; Argus never installs it silently."
            return result
        outcome = self.run_process([binary, "--version"], timeout=self.detect_timeout())
        if outcome.timed_out and not outcome.cancelled:
            result["degraded"] = True
            result["version_timed_out"] = True
            result["message"] = (
                "Sherlock CLI detected; version query timed out "
                "(raise ARGUS_DETECT_TIMEOUT if this persists)."
            )
        elif outcome.ok:
            _lines = (outcome.stdout or outcome.stderr).strip().splitlines()
            result["version"] = _lines[-1][:160] if _lines else ""
        else:
            result["message"] = f"Sherlock failed to start (exit={outcome.exit_code})."
            result["stderr_tail"] = (outcome.stderr or "")[-500:]
            return result
        result["ready"] = True
        if "timed out" not in result["message"]:
            result["message"] = "Sherlock CLI detected."
        return result

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "operations": ["username_lookup"],
            "target_types": ["username"],
            "risk_by_operation": {"username_lookup": "passive"},
            "requires_authorization": True,
            "executes_commands": True,
            "interfaces": ["sherlock <username> --csv --folderoutput <dir>"],
            "limitations": [
                "Contacts dozens of third-party sites; only run for authorized usernames.",
                "A match is account presence on a platform, not proof of identity or ownership.",
                "Sites change frequently; stale definitions and WAF blocks cause false negatives.",
                "NSFW sites are excluded by default and are never enabled by Argus.",
            ],
        }

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        timeout = self.config.get("timeout_seconds", 300)
        try:
            if not (10 <= int(timeout) <= 3600):
                errors.append("echo.timeout_seconds must be between 10 and 3600")
        except (TypeError, ValueError):
            errors.append("echo.timeout_seconds must be an integer")
        try:
            request_timeout = int(self.config.get("request_timeout_seconds", 20))
            if not (1 <= request_timeout <= 120):
                errors.append("echo.request_timeout_seconds must be between 1 and 120")
        except (TypeError, ValueError):
            errors.append("echo.request_timeout_seconds must be an integer")
        if not self.which(self.binary()):
            warnings.append(f"Sherlock executable not found: {self.binary()}")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    # -- execution -----------------------------------------------------
    def _parse_csv(self, text: str) -> List[Dict[str, str]]:
        if not (text or "").strip():
            return []
        reader = csv.DictReader(io.StringIO(text))
        rows: List[Dict[str, str]] = []
        for row in reader:
            if not row:
                continue
            cleaned = {str(k or "").strip(): (v or "") for k, v in row.items()}
            if cleaned.get("name") or cleaned.get("url_user"):
                rows.append(cleaned)
        return rows

    def _parse_stdout(self, text: str) -> List[Dict[str, str]]:
        """Fallback parser for Sherlock's human-readable output.

        Lines look like ``[+] GitHub: https://github.com/user`` after colour is
        disabled.  Only claimed lines are emitted by default.
        """
        rows: List[Dict[str, str]] = []
        for raw in (text or "").splitlines():
            line = raw.strip()
            if not line.startswith("[+]"):
                continue
            body = line[3:].strip()
            if ":" not in body:
                continue
            site, url = body.split(":", 1)
            site = site.strip()
            url = url.strip()
            if not site or not url:
                continue
            rows.append(
                {
                    "username": "",
                    "name": site,
                    "url_main": "",
                    "url_user": url,
                    "exists": "Claimed",
                    "http_status": "",
                    "response_time_s": "",
                }
            )
        return rows

    def execute(self, task: TaskSpec) -> IntegrationResult:
        try:
            return self._lookup(task)
        except IntegrationNotAvailable as exc:
            return IntegrationResult(status="blocked", summary=str(exc), error=str(exc))
        except IntegrationExecutionFailed as exc:
            return IntegrationResult(status="failed", summary=str(exc), error=str(exc))

    def _lookup(self, task: TaskSpec) -> IntegrationResult:
        self.prepare_task(task)
        binary = self.binary()
        self._resolve_argv([binary])
        username = task.target.value
        timeout = int(
            task.settings.get("timeout_seconds")
            or self.config.get("timeout_seconds")
            or task.timeout_seconds
        )
        timeout = max(10, min(timeout, 3600))
        request_timeout = int(
            task.settings.get("request_timeout_seconds")
            or self.config.get("request_timeout_seconds", 20)
            or 20
        )
        request_timeout = max(1, min(request_timeout, 120))

        workdir = self.workdir(task, f"echo_{task.task_id}")
        # Keep the output directory clean so a previous run cannot be mistaken
        # for the current one.
        for stale in workdir.glob("*.csv"):
            try:
                stale.unlink()
            except OSError:
                pass

        argv = [
            binary,
            username,
            "--csv",
            "--folderoutput",
            str(workdir),
            "--timeout",
            str(request_timeout),
            "--no-color",
        ]
        if bool(self.config.get("local_site_data", True)):
            argv.append("--local")
        print_all = bool(task.settings.get("print_all") or self.config.get("print_all", False))
        if print_all:
            argv.append("--print-all")
        # Sherlock >= 0.16: --no-txt stops stray .txt side-output files in the
        # evidence dir. Task setting wins over config; default on.
        no_txt = task.settings.get("no_txt", self.config.get("no_txt", True))
        if bool(no_txt):
            argv.append("--no-txt")

        outcome = self.run_process(
            argv, timeout=timeout, cwd=workdir, execution_id=task.task_id
        )
        stdout = outcome.stdout or ""
        stderr = outcome.stderr or ""
        artifacts: List[RawArtifact] = [
            RawArtifact(
                name=f"echo_{task.operation}_stdout",
                content=stdout,
                media_type="text/plain",
                suffix="log",
                source=self.upstream,
            )
        ]
        if stderr:
            artifacts.append(
                RawArtifact(
                    name=f"echo_{task.operation}_stderr",
                    content=stderr,
                    media_type="text/plain",
                    suffix="log",
                    source=self.upstream,
                )
            )

        csv_text = ""
        csv_path = workdir / f"{username}.csv"
        if csv_path.is_file():
            try:
                csv_text = read_capped(csv_path)
            except OSError:
                csv_text = ""
        if csv_text.strip():
            artifacts.append(
                RawArtifact(
                    name=f"echo_{task.operation}_results",
                    content=csv_text,
                    media_type="text/csv",
                    suffix="csv",
                    source=self.upstream,
                )
            )

        command_meta = {
            "command": redact_argv(outcome.argv),
            "timeout_seconds": timeout,
            "request_timeout_seconds": request_timeout,
            "third_party_requests": True,
            "print_all": print_all,
            "no_txt": bool(no_txt),
        }
        if getattr(outcome, "cancelled", False):
            return IntegrationResult(
                status="cancelled",
                summary="Sherlock cancelled by operator",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )
        if outcome.timed_out:
            return IntegrationResult(
                status="timeout",
                summary=f"Sherlock timed out after {timeout}s",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )

        rows = self._parse_csv(csv_text)
        parsed_from = "csv" if rows else ""
        if not rows:
            rows = self._parse_stdout(stdout)
            parsed_from = "stdout" if rows else ""
        max_sites = int(self.config.get("max_sites") or 0)
        if max_sites > 0 and len(rows) > max_sites:
            rows = rows[:max_sites]

        if not rows and not outcome.ok:
            return IntegrationResult(
                status="failed",
                summary=f"Sherlock failed (exit={outcome.exit_code})",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=(stderr or "no results produced")[-1000:],
                metadata={"command": command_meta},
            )

        findings, metadata = self._normalize(task, rows)
        metadata.update(
            {
                "command": command_meta,
                "rows": len(rows),
                "parsed_from": parsed_from,
                "claimed": sum(
                    1 for row in rows if str(row.get("exists", "")).lower() == _CLAIMED
                ),
            }
        )
        if not rows:
            summary = "No public profile matches were returned"
        else:
            summary = (
                f"{metadata['claimed']} claimed profile(s) across "
                f"{len({row.get('name', '') for row in rows})} site(s)"
            )
        return IntegrationResult(
            status="completed",
            summary=summary,
            findings=findings,
            raw=artifacts,
            exit_code=outcome.exit_code,
            metadata=metadata,
        )

    # -- normalization -------------------------------------------------
    def _normalize(
        self, task: TaskSpec, rows: List[Dict[str, str]]
    ) -> Tuple[List[Any], Dict[str, Any]]:
        limit = int(task.settings.get("max_findings") or self.config.get("max_findings") or 50)
        claimed: List[Dict[str, Any]] = []
        blocked: List[str] = []
        for row in rows:
            status = str(row.get("exists", "")).strip()
            site = str(row.get("name", "")).strip()
            url = str(row.get("url_user", "")).strip()
            entry = {
                "site": site,
                "url": url,
                "status": status,
                "http_status": str(row.get("http_status", "")).strip(),
                "response_time_s": str(row.get("response_time_s", "")).strip(),
                "main_url": str(row.get("url_main", "")).strip(),
            }
            if status.lower() == _CLAIMED:
                claimed.append(entry)
            elif status.lower() in {"waf", "unknown"}:
                blocked.append(site)
        claimed.sort(key=lambda item: item["site"].lower())
        findings: List[Any] = []
        if claimed:
            findings.append(
                self.make_finding(
                    task,
                    title=f"Username presence on {len(claimed)} public platform(s)",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                    category="identity_osint",
                    description=(
                        f"Sherlock reported that the username '{task.target.value}' exists on "
                        f"{len(claimed)} public site(s). This is account presence only: it does "
                        "not establish identity, ownership, or that the accounts belong to the "
                        "same person. Treat the URLs as leads and confirm with the asset owner."
                    ),
                    affected_asset=task.target.value,
                    metadata={
                        "username": task.target.value,
                        "claimed_sites": claimed[:limit],
                        "claimed_count": len(claimed),
                        "sites_with_blocked_or_unknown_status": blocked[:50],
                        "third_party_requests": True,
                        "identity_claim": False,
                    },
                )
            )
        if len(claimed) > limit:
            findings[0].metadata["truncated"] = True
        metadata = {
            "username": task.target.value,
            "claimed_count": len(claimed),
            "claimed_sites": claimed[:limit],
            "blocked_or_unknown": blocked[:50],
            "truncated": len(claimed) > limit,
            "source_tool": self.tool,
            "source": self.upstream,
            "identity_claim": False,
        }
        return findings, metadata
