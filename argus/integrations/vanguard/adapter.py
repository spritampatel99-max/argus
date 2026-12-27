#!/usr/bin/env python3
"""VANGUARD — Strix autonomous-assessment adapter.

Strix is an AI agent that runs inside a Docker sandbox.  Argus invokes its
documented headless CLI, constrains the run to one authorized target, then reads
the artifacts Strix writes under ``strix_runs/<run>/``.

Important honesty note: Strix findings are AI-assisted.  They are imported as
``requires_manual_validation`` and the report says so.  Argus does not treat an
agent's claim as proof.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...core.models import Confidence, Severity, TaskSpec, VerificationStatus
from ..base import (
    BaseIntegration,
    IntegrationExecutionFailed,
    IntegrationNotAvailable,
    IntegrationResult,
    RawArtifact,
    redact_argv,
    read_capped,)

_RUN_ARTIFACTS = [
    "vulnerabilities.json",
    "run.json",
    "penetration_test_report.md",
    "vulnerabilities.csv",
    "coverage.json",
]


def _severity(value: Any) -> Severity:
    text = str(value or "").strip().lower()
    if text in {"critical", "high", "medium", "low", "info"}:
        return Severity(text)
    return Severity.INFO


def _confidence(value: Any) -> Confidence:
    text = str(value or "").strip().lower()
    if text in {"low", "medium", "high"}:
        return Confidence(text)
    return Confidence.LOW


def _lines(value: Any, limit: int = 40) -> List[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()][:limit]
    text = str(value or "").strip()
    if not text:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip().lstrip("-*0123456789. ").strip()
        if line:
            out.append(line)
    return out[:limit]


class VanguardIntegration(BaseIntegration):
    name = "VANGUARD"
    display_name = "VANGUARD"
    role = "AI-assisted application assessment and exploit validation"
    upstream = "https://github.com/usestrix/strix"
    license = "Apache-2.0"
    tool = "strix"

    # -- detection -----------------------------------------------------
    def binary(self) -> str:
        return str(self.config.get("binary") or "strix").strip() or "strix"

    def _extra_env_names(self) -> List[str]:  # only Vanguard forwards LLM env
        names = [str(v) for v in (self.config.get("llm_env_vars") or ["STRIX_LLM"])]
        names += [str(v) for v in (self.config.get("api_key_env_vars") or ["LLM_API_KEY"])]
        names += ["LLM_API_BASE", "LLM_MODEL", "OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY"]
        return names

    def _llm_env_status(self) -> Tuple[bool, List[str], List[str]]:
        required = [str(v) for v in (self.config.get("llm_env_vars") or ["STRIX_LLM"])]
        api_vars = [str(v) for v in (self.config.get("api_key_env_vars") or ["LLM_API_KEY"])]
        missing = [name for name in required if not str(os.environ.get(name, "")).strip()]
        present = [name for name in required + api_vars if str(os.environ.get(name, "")).strip()]
        return (not missing, missing, present)

    def detect(self) -> Dict[str, Any]:
        binary = self.binary()
        path = self.which(binary)
        docker_required = bool(self.config.get("require_docker", True))
        llm_required = bool(self.config.get("require_llm_env", True))
        result: Dict[str, Any] = {
            "name": self.name,
            "installed": bool(path),
            "ready": False,
            "type": "AI agent (Docker sandbox)",
            "version": "",
            "path": path or "",
            "docker": {"required": docker_required, "ok": False},
            "llm": {"required": llm_required, "ok": False},
            "dependencies": [],
            "message": "",
            "upstream": self.upstream,
            "license": self.license,
        }
        if not path:
            result["message"] = (
                f"Strix executable not found: {binary!r}. Install it explicitly "
                "(pipx install strix-agent) and configure an LLM provider."
            )
            result["action"] = "Install Strix after review; Argus never installs it silently."
            return result

        outcome = self.run_process([binary, "--version"], timeout=self.detect_timeout())
        if outcome.timed_out and not outcome.cancelled:
            result["degraded"] = True
            result["version_timed_out"] = True
            result["message"] = (
                "Strix CLI detected; version query timed out "
                "(raise ARGUS_DETECT_TIMEOUT if this persists)."
            )
        elif outcome.ok:
            text = (outcome.stdout or outcome.stderr).strip()
            result["version"] = text.splitlines()[0][:160] if text else ""
        else:
            result["message"] = f"Strix failed to start (exit={outcome.exit_code})."
            result["stderr_tail"] = (outcome.stderr or "")[-500:]
            return result

        docker_ok = not docker_required
        if docker_required:
            docker_path = shutil.which("docker")
            docker_ok = False
            if docker_path:
                info = self.run_process(["docker", "info"], timeout=self.detect_timeout())
                docker_ok = info.ok
                if not docker_ok:
                    result["docker"]["message"] = (
                        "Docker CLI is present but the engine is not reachable."
                    )
            else:
                result["docker"]["message"] = "Docker CLI not found."
            result["docker"]["ok"] = docker_ok
            result["dependencies"].append({"name": "docker", "ok": docker_ok})
            if not docker_ok:
                result["message"] = (
                    "Strix needs a working Docker engine; Docker is unavailable or not running."
                )
                result["action"] = "Start Docker Desktop/engine, or disable require_docker only if you know Strix can run."
                return result
        else:
            result["docker"]["ok"] = False
            result["docker"]["message"] = "Docker check skipped (require_docker=false)."

        llm_ok, missing, present = self._llm_env_status()
        result["llm"] = {
            "required": llm_required,
            "ok": llm_ok,
            "present": present,
            "missing": missing,
        }
        if llm_required and not llm_ok:
            result["message"] = (
                "Strix LLM provider environment is incomplete. Set "
                + ", ".join(missing)
                + " (and API base/key as needed) before running."
            )
            result["action"] = "Configure STRIX_LLM (and LLM_API_BASE/LLM_API_KEY) in the environment; never commit keys."
            return result
        if not llm_required and not llm_ok:
            result["llm"]["message"] = "LLM check skipped/optional (require_llm_env=false)."

        result["ready"] = (docker_ok or not docker_required) and (llm_ok or not llm_required)
        result["message"] = "Strix CLI detected; required runtime checks passed."
        return result

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "operations": ["app_assessment", "exploit_validation"],
            "target_types": ["url", "domain", "hostname", "ip", "repo", "path"],
            "risk_by_operation": {
                "app_assessment": "active",
                "exploit_validation": "destructive",
            },
            "requires_authorization": True,
            "executes_commands": True,
            "interfaces": ["strix --target <target> --non-interactive"],
            "llm_required": bool(self.config.get("require_llm_env", True)),
            "limitations": [
                "AI-generated findings are unverified until a human reproduces them.",
                "Requires Docker and an LLM provider; local models are weaker at agentic testing.",
                "LLM calls may send target context to the configured provider; review data handling.",
                "Strix may take a long time and can consume LLM budget; limits are enforced by config.",
                "Argus does not copy Strix's report as its own; provenance is recorded.",
            ],
        }

    def validate_config(self) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []
        try:
            timeout = int(self.config.get("timeout_seconds", 3600))
            if not (60 <= timeout <= 14400):
                errors.append("vanguard.timeout_seconds must be between 60 and 14400")
        except (TypeError, ValueError):
            errors.append("vanguard.timeout_seconds must be an integer")
        mode = str(self.config.get("scan_mode", "standard")).lower()
        if mode not in {"quick", "standard", "deep"}:
            errors.append("vanguard.scan_mode must be quick, standard or deep")
        try:
            turns = int(self.config.get("max_turns", 60))
            if not (1 <= turns <= 500):
                errors.append("vanguard.max_turns must be between 1 and 500")
        except (TypeError, ValueError):
            errors.append("vanguard.max_turns must be an integer")
        if not self.which(self.binary()):
            warnings.append(f"Strix executable not found: {self.binary()}")
        return {"valid": not errors, "errors": errors, "warnings": warnings}

    # -- execution -----------------------------------------------------
    def execute(self, task: TaskSpec) -> IntegrationResult:
        try:
            return self._assess(task)
        except IntegrationNotAvailable as exc:
            return IntegrationResult(status="blocked", summary=str(exc), error=str(exc))
        except IntegrationExecutionFailed as exc:
            return IntegrationResult(status="failed", summary=str(exc), error=str(exc))

    def _instruction(self, task: TaskSpec) -> str:
        scope = task.scope
        parts = [
            "You are running under a written authorization recorded as "
            f"'{scope.authorization_id}'.",
            f"Test only this target: {task.target.value}.",
            "Do not test any other host, domain, IP or repository.",
            "Do not perform denial-of-service, persistence, destructive writes, or data exfiltration.",
            "Report each finding with reproduction steps and evidence.",
        ]
        if scope.window_end:
            parts.append(f"The authorization window ends at {scope.window_end}.")
        custom = str(task.settings.get("instruction") or "").strip()
        if custom:
            parts.append("Additional operator instructions: " + custom[:2000])
        return "\n".join(parts)

    def _athena_checklist_text(self, task: TaskSpec) -> str:
        """ATHENA capability-map checklists for configured categories.

        Config: ``instruction_file_categories`` (list, default web_security).
        Falls back to the task's ``instruction_categories`` setting. Returns ""
        when no categories match; never executes upstream skill content.
        """
        configured = self.config.get("instruction_file_categories")
        wanted = task.settings.get("instruction_categories") or configured
        if isinstance(wanted, str):
            wanted_list = [c.strip() for c in wanted.split(",") if c.strip()]
        elif isinstance(wanted, list):
            wanted_list = [str(c).strip() for c in wanted if str(c).strip()]
        else:
            wanted_list = []
        if not wanted_list:
            return ""
        # Reuse ATHENA's own loader (read-only YAML parse of bundled map).
        try:
            from ..athena.adapter import AthenaIntegration

            athena = AthenaIntegration(config={}, store=self.store)
            categories = (athena.capability_map() or {}).get("categories") or {}
        except Exception:
            return ""
        blocks: List[str] = []
        for name in wanted_list:
            entry = categories.get(name) if isinstance(categories, dict) else None
            if not isinstance(entry, dict):
                continue
            checklist = entry.get("checklist") or []
            if checklist:
                steps = "\n".join(f"- {str(s)[:300]}" for s in checklist[:20])
                blocks.append(f"ATHENA checklist ({name}):\n{steps}")
        return "\n\n".join(blocks)

    def _write_instruction_file(self, task: TaskSpec, workdir: Path) -> Optional[Path]:
        """Write the full instruction (base + ATHENA checklist) to a file.

        Strix >= 1.8 supports ``--instruction-file``; older builds need the
        inline ``--instruction`` string, which the caller falls back to.
        """
        text = self._instruction(task)
        checklist = self._athena_checklist_text(task)
        if checklist:
            text = text + "\n\n" + checklist
        path = workdir / "strix_instruction.txt"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text + "\n", encoding="utf-8")
        except OSError:
            return None
        return path

    def _supports_instruction_file(self) -> bool:
        """Probe `strix --help` once (cached); safe default False.

        Short-circuits when a test runner is injected so unit tests never
        trigger an extra process invocation.
        """
        cached = getattr(self, "_instruction_file_supported", None)
        if cached is not None:
            return bool(cached)
        supported = False
        if self._runner is None:
            try:
                outcome = self.run_process(
                    [self.binary(), "--help"], timeout=self.detect_timeout()
                )
                text = (outcome.stdout or "") + (outcome.stderr or "")
                supported = "--instruction-file" in text
            except Exception:
                supported = False
        self._instruction_file_supported = supported
        return supported

    def _new_run_dir(self, runs_dir: Path, before: set) -> Optional[Path]:
        if not runs_dir.is_dir():
            return None
        candidates = [
            path
            for path in runs_dir.iterdir()
            if path.is_dir() and path.name not in before
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        return candidates[0]

    @staticmethod
    def _contained(run_dir: Path, path: Path) -> Optional[Path]:
        """Resolved path iff inside run_dir and not a symlink escape."""
        try:
            root = run_dir.resolve()
            resolved = path.resolve()
        except OSError:
            return None
        if resolved != root and root not in resolved.parents:
            return None
        return resolved

    def _read_artifacts(self, run_dir: Path) -> List[RawArtifact]:
        artifacts: List[RawArtifact] = []
        candidates = list(_RUN_ARTIFACTS)
        for extra in self.config.get("artifact_candidates") or []:
            name = str(extra).strip()
            if name and name not in candidates:
                candidates.append(name)
        for name in candidates:
            path = self._contained(run_dir, run_dir / name)
            if path is None or not path.is_file():
                continue
            try:
                content = read_capped(path)
            except OSError:
                continue
            artifacts.append(
                RawArtifact(
                    name=f"vanguard_{name}",
                    content=content,
                    media_type="text/markdown" if name.endswith(".md") else "application/json",
                    suffix=path.suffix.lstrip(".") or "txt",
                    source=self.upstream,
                )
            )
        vuln_dir = run_dir / "vulnerabilities"
        if vuln_dir.is_dir():
            for raw_path in sorted(vuln_dir.glob("*.md"))[:100]:
                path = self._contained(run_dir, raw_path)
                if path is None or not path.is_file():
                    continue
                try:
                    content = read_capped(path)
                except OSError:
                    continue
                artifacts.append(
                    RawArtifact(
                        name=f"vanguard_vulnerability_{path.stem}",
                        content=content,
                        media_type="text/markdown",
                        suffix="md",
                        source=self.upstream,
                    )
                )
        return artifacts

    def _load_reports(self, run_dir: Path) -> List[Dict[str, Any]]:
        path = run_dir / "vulnerabilities.json"
        if not path.is_file():
            return []
        try:
            data = json.loads(read_capped(path))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(data, dict):
            data = data.get("vulnerabilities") or data.get("findings") or []
        if not isinstance(data, list):
            return []
        return [item for item in data if isinstance(item, dict)]

    def _spent_budget(self, run_dir: Path) -> Optional[float]:
        """Best-effort spent-USD figure from run/coverage JSON, if recorded."""
        found: List[float] = []

        def walk(value: Any, key: str = "") -> None:
            if isinstance(value, dict):
                for name, item in value.items():
                    walk(item, str(name).lower())
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                if any(word in key for word in ("cost", "spent", "total_usd", "usage_cost")) and "max" not in key:
                    found.append(float(value))

        for name in ("run.json", "coverage.json"):
            path = run_dir / name
            if path.is_file():
                try:
                    walk(json.loads(read_capped(path)))
                except (OSError, ValueError):
                    continue
        return max(found) if found else None

    def _assess(self, task: TaskSpec) -> IntegrationResult:
        self.prepare_task(task)
        binary = self.binary()
        self._resolve_argv([binary])
        detection = self.detect()
        if not detection.get("ready"):
            raise IntegrationNotAvailable(detection.get("message") or "VANGUARD is not ready")

        try:
            timeout = int(task.settings.get("timeout_seconds") or self.config.get("timeout_seconds") or task.timeout_seconds)
        except (TypeError, ValueError):
            timeout = task.timeout_seconds
        timeout = max(60, min(timeout, int(task.timeout_seconds or 3600), 3600))
        scan_mode = str(task.settings.get("scan_mode") or self.config.get("scan_mode", "standard")).lower()
        if scan_mode not in {"quick", "standard", "deep"}:
            raise IntegrationNotAvailable(f"VANGUARD refused scan mode: {scan_mode!r}")
        max_turns = int(task.settings.get("max_turns") or self.config.get("max_turns", 60) or 60)
        max_turns = max(1, min(max_turns, 500))
        max_budget = task.settings.get("max_budget") or self.config.get("max_budget")
        if max_budget is not None:
            try:
                import math as _math
                max_budget = float(max_budget)
                if not _math.isfinite(max_budget) or max_budget <= 0 or max_budget > 100000:
                    max_budget = None  # NaN/Inf must not defeat the spend cap
            except (TypeError, ValueError):
                max_budget = None

        workdir = self.workdir(task, f"vanguard_{task.task_id}")
        runs_dir = workdir / str(self.config.get("runs_dir", "strix_runs") or "strix_runs")
        before = {path.name for path in runs_dir.iterdir()} if runs_dir.is_dir() else set()
        started = time.time()

        resume_run = str(
            task.settings.get("resume_run") or self.config.get("resume_run") or ""
        ).strip()
        if resume_run and not resume_run.replace("-", "").replace("_", "").isalnum():
            raise IntegrationNotAvailable(f"VANGUARD refused resume run name: {resume_run!r}")
        instruction_file: Optional[Path] = None
        use_instruction_file = bool(
            task.settings.get("use_instruction_file", self.config.get("use_instruction_file", True))
        )
        # P1: --target-list from the task setting beats single --target when
        # the operator supplies multiple in-scope targets.
        target_list_raw = task.settings.get("target_list")
        extra_targets: List[str] = []
        if isinstance(target_list_raw, list):
            extra_targets = [str(t).strip() for t in target_list_raw if str(t).strip()]
        elif isinstance(target_list_raw, str) and target_list_raw.strip():
            extra_targets = [t.strip() for t in target_list_raw.split(",") if t.strip()]

        if resume_run:
            # --resume picks up the original run (targets included); Strix
            # refuses to combine it with --target.
            argv = [
                binary,
                "--resume",
                resume_run,
                "--non-interactive",
                "--max-turns",
                str(max_turns),
            ]
        else:
            argv = [
                binary,
                "--non-interactive",
                "--scan-mode",
                scan_mode,
                "--max-turns",
                str(max_turns),
            ]
            if extra_targets:
                list_path = workdir / "targets.txt"
                try:
                    list_path.parent.mkdir(parents=True, exist_ok=True)
                    list_path.write_text(
                        "\n".join(extra_targets) + "\n", encoding="utf-8"
                    )
                    argv.extend(["--target-list", str(list_path)])
                except OSError:
                    argv.extend(["--target", task.target.value])
            else:
                argv.extend(["--target", task.target.value])
            if use_instruction_file:
                candidate = self._write_instruction_file(task, workdir)
                if candidate is not None and self._supports_instruction_file():
                    instruction_file = candidate
                    argv.extend(["--instruction-file", str(candidate)])
                else:
                    argv.extend(["--instruction", self._instruction(task)])
            else:
                argv.extend(["--instruction", self._instruction(task)])
        if max_budget is not None:
            argv.extend(["--max-budget", f"{max_budget:.2f}"])

        outcome = self.run_process(
            argv, timeout=timeout, cwd=workdir, execution_id=task.task_id
        )
        stdout = outcome.stdout or ""
        stderr = outcome.stderr or ""
        artifacts: List[RawArtifact] = [
            RawArtifact(
                name=f"vanguard_{task.operation}_stdout",
                content=stdout,
                media_type="text/plain",
                suffix="log",
                source=self.upstream,
            )
        ]
        if stderr:
            artifacts.append(
                RawArtifact(
                    name=f"vanguard_{task.operation}_stderr",
                    content=stderr,
                    media_type="text/plain",
                    suffix="log",
                    source=self.upstream,
                )
            )

        run_dir = self._new_run_dir(runs_dir, before)
        if run_dir is None:
            # A tool can be slow to flush; give it one short grace period.
            deadline = min(time.time() + 5, started + timeout + 5)
            while time.time() < deadline and run_dir is None:
                time.sleep(0.5)
                run_dir = self._new_run_dir(runs_dir, before)

        command_meta = {
            "command": redact_argv(outcome.argv),
            "scan_mode": scan_mode,
            "max_turns": max_turns,
            "max_budget": max_budget,
            "timeout_seconds": timeout,
            "run_dir": str(run_dir) if run_dir else "",
            "resume_run": resume_run or None,
            "llm_env_present": self._llm_env_status()[2],
            "instruction_file": str(instruction_file) if instruction_file else None,
            "extra_targets": extra_targets,
        }
        if run_dir is not None:
            command_meta["strix_view_command"] = f"strix view {run_dir.name}"

        if getattr(outcome, "cancelled", False):
            return IntegrationResult(
                status="cancelled",
                summary="Strix cancelled by operator",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )
        if outcome.timed_out:
            return IntegrationResult(
                status="timeout",
                summary=f"Strix timed out after {timeout}s",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=outcome.error,
                metadata={"command": command_meta},
            )

        if run_dir is None:
            return IntegrationResult(
                status="failed",
                summary="Strix produced no run directory",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=(stderr or "no strix_runs directory was created")[-1500:],
                metadata={"command": command_meta},
            )

        artifacts.extend(self._read_artifacts(run_dir))
        reports = self._load_reports(run_dir)
        findings, metadata = self._normalize(task, reports, run_dir)

        # Strix exits 2 in headless mode when it found something (unless
        # --fail-on is narrowed).  That is success for Argus.
        if outcome.exit_code not in (0, 2) and not reports:
            return IntegrationResult(
                status="failed",
                summary=f"Strix failed (exit={outcome.exit_code})",
                raw=artifacts,
                exit_code=outcome.exit_code,
                error=(stderr or "no vulnerability reports were produced")[-1500:],
                metadata={"command": command_meta},
            )

        metadata.update(
            {
                "command": command_meta,
                "reports": len(reports),
                "run_dir": str(run_dir),
                "exit_code": outcome.exit_code,
                "spent_budget_usd": self._spent_budget(run_dir),
                "resume_run": resume_run or None,
            }
        )
        return IntegrationResult(
            status="completed",
            summary=f"{len(reports)} Strix report(s), {len(findings)} normalized finding(s)",
            findings=findings,
            raw=artifacts,
            exit_code=outcome.exit_code,
            metadata=metadata,
        )

    # -- normalization -------------------------------------------------
    def _normalize(
        self, task: TaskSpec, reports: List[Dict[str, Any]], run_dir: Path
    ) -> Tuple[List[Any], Dict[str, Any]]:
        limit = int(task.settings.get("max_findings") or self.config.get("max_findings") or 200)
        findings: List[Any] = []
        for report in reports[:limit]:
            title = str(report.get("title") or "Strix finding").strip()
            description_parts: List[str] = []
            for key in ("description", "impact", "technical_analysis"):
                value = str(report.get(key) or "").strip()
                if value:
                    description_parts.append(f"**{key.replace('_', ' ').title()}**\n{value[:3500]}")
            poc = str(report.get("poc_description") or "").strip()
            if poc:
                description_parts.append(f"**Proof of concept**\n{poc[:2500]}")
            evidence = str(report.get("evidence") or "").strip()
            if evidence:
                description_parts.append(f"**Agent evidence**\n{evidence[:2500]}")
            assumptions = str(report.get("assumptions") or "").strip()
            if assumptions:
                description_parts.append(f"**Assumptions**\n{assumptions[:1500]}")
            counter = str(report.get("counterevidence") or "").strip()
            if counter:
                description_parts.append(f"**Counterevidence**\n{counter[:1500]}")

            references: List[str] = []
            cve = str(report.get("cve") or "").strip()
            cwe = str(report.get("cwe") or "").strip()
            if cve:
                references.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
            if cwe:
                references.append(
                    f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html"
                )

            remediation = _lines(report.get("remediation_steps"))
            report_id = str(report.get("id") or "")
            md_rel = f"vulnerabilities/{report_id}.md" if report_id else ""
            finding = self.make_finding(
                task,
                title=title,
                severity=_severity(report.get("severity")),
                confidence=_confidence(report.get("confidence")),
                verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
                category=str(report.get("finding_class") or "application").strip() or "application",
                description="\n\n".join(description_parts),
                affected_asset=str(
                    report.get("target")
                    or report.get("endpoint")
                    or task.target.value
                ),
                references=references,
                remediation=remediation,
                metadata={
                    "strix_report_id": report_id,
                    "endpoint": str(report.get("endpoint") or ""),
                    "method": str(report.get("method") or ""),
                    "cve": cve,
                    "cwe": cwe,
                    "cvss": report.get("cvss"),
                    "confidence_rationale": str(report.get("confidence_rationale") or ""),
                    "fix_effort": str(report.get("fix_effort") or ""),
                    "finding_class": str(report.get("finding_class") or ""),
                    "agent_name": str(report.get("agent_name") or ""),
                    "timestamp": str(report.get("timestamp") or ""),
                    "ai_assisted": True,
                    "evidence_file": md_rel if (run_dir / md_rel).is_file() else "",
                    "run_dir": str(run_dir),
                },
            )
            if md_rel and (run_dir / md_rel).is_file():
                finding.evidence.append(md_rel)
            findings.append(finding)

        metadata = {
            "reports": len(reports),
            "findings": len(findings),
            "truncated": len(reports) > limit,
            "source_tool": self.tool,
            "source": self.upstream,
            "ai_assisted": True,
        }
        return findings, metadata
