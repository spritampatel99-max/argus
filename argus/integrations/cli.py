#!/usr/bin/env python3
"""CLI surface for specialists and assessments.

The legacy Argus commands stay untouched.  These commands are additive:
``argus integrations ...``, ``argus specialists`` and ``argus assessment ...``.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.audit import redact
from ..core.config import integrations_path, load_integrations, load_policies, policies_path
from ..core.models import Scope, Target, TargetType, VerificationStatus, string_list
from ..core.report import build_html, build_sarif, compare_findings
from ..core.scope import ScopeError, validate_scope_entries
from ..core.store import AssessmentStore
from .orchestrator import Orchestrator
from .plans import PROFILE_DESCRIPTIONS, PROFILES
from .registry import IntegrationRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _split(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in str(value).split(",") if item.strip()]


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def _infer_target_type(value: str, requested: str) -> str:
    if requested and requested != "auto":
        return requested
    text = (value or "").strip()
    if "://" in text:
        return "url"
    if text.upper().startswith("AS") and text[2:].isdigit():
        return "asn"
    if "/" in text:
        try:
            import ipaddress

            ipaddress.ip_network(text, strict=False)
            return "cidr"
        except ValueError:
            pass
    try:
        import ipaddress

        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    return "domain"


def _load_json_file(path: Optional[str]) -> Dict[str, Any]:
    text = str(path or "").strip()
    if not text:
        return {}
    candidate = Path(text).expanduser()
    if not candidate.is_file():
        return {}
    try:
        data = json.loads(candidate.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _scope_from(args: argparse.Namespace) -> Scope:
    path = Path(
        getattr(args, "scope_file", "")
        or os.environ.get("ARGUS_SCOPE_FILE", "")
        or (REPO_ROOT / "scope.json")
    ).expanduser()
    data = _load_json_file(str(path)) if path.exists() else {}

    authorization = (
        getattr(args, "authorization", "")
        or data.get("authorization_id")
        or data.get("authorization")
        or data.get("authorized_by")
        or ""
    )
    note = (
        getattr(args, "authorization_note", "")
        or data.get("authorization_note")
        or data.get("note")
        or ""
    )
    allowed = _split(getattr(args, "allow", ""))
    if not allowed:
        allowed = string_list(data.get("allowed_targets") or data.get("allow"))
    excluded = _split(getattr(args, "exclude", ""))
    if not excluded:
        excluded = string_list(data.get("excluded_targets") or data.get("exclude"))
    permitted = _split(getattr(args, "permit", ""))
    if not permitted:
        permitted = string_list(data.get("permitted_operations"))
    return Scope(
        authorization_id=str(authorization).strip(),
        authorization_note=str(note),
        allowed_targets=allowed,
        excluded_targets=excluded,
        permitted_operations=permitted,
        window_start=str(getattr(args, "window_start", "") or data.get("window_start") or ""),
        window_end=str(getattr(args, "window_end", "") or data.get("window_end") or ""),
    )


def _settings_from(value: Optional[str]) -> Dict[str, Dict[str, Any]]:
    text = str(value or "").strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"--settings-json is not valid JSON: {exc}") from exc
    else:
        candidate = Path(text).expanduser()
        if not candidate.is_file():
            raise ValueError(f"--settings-json file not found: {text}")
        try:
            data = json.loads(candidate.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"--settings-json is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("--settings-json must be an object keyed by specialist")
    out: Dict[str, Dict[str, Any]] = {}
    for key, item in data.items():
        if not isinstance(item, dict):
            raise ValueError(f"--settings-json[{key}] must be an object")
        out[str(key).upper()] = item
    return out


def _resolve_assessment(store: AssessmentStore, value: str) -> str:
    text = str(value or "").strip()
    if text and text.lower() not in {"latest", "last"}:
        return text
    latest = store.latest_assessment()
    if latest is None:
        raise FileNotFoundError("no assessments have been created")
    return latest.assessment_id


def _status_label(value: str) -> str:
    return {
        "completed": "COMPLETED",
        "partial": "PARTIAL",
        "failed": "FAILED",
        "blocked": "BLOCKED",
        "cancelled": "CANCELLED",
        "running": "RUNNING",
        "created": "CREATED",
    }.get(str(value).lower(), str(value).upper())


# ---------------------------------------------------------------------------
# integrations commands
# ---------------------------------------------------------------------------

def cmd_integrations_list(args: argparse.Namespace) -> int:
    registry = IntegrationRegistry()
    items = registry.list()
    if getattr(args, "detect", False):
        for item in items:
            detection = registry.detect(item["name"])
            item["detection"] = detection
    if getattr(args, "json", False):
        _print_json(items)
        return 0
    print("Argus specialists")
    for item in items:
        state = "enabled" if item["enabled"] else "disabled"
        print(f"  {item['name']:<9} [{state:<8}] {item['role']}")
        print(f"            component: {item['component']} | license: {item['license']}")
        if "detection" in item:
            detection = item["detection"]
            ready = "ready" if detection.get("ready") else "not ready"
            print(f"            {ready}: {detection.get('message', '')}")
    print("")
    print("Profiles:")
    for name, description in PROFILE_DESCRIPTIONS.items():
        print(f"  {name:<12} {description}")
    return 0


def cmd_integrations_detect(args: argparse.Namespace) -> int:
    registry = IntegrationRegistry()
    names = [name.upper() for name in _split(getattr(args, "name", ""))] or registry.names()
    unknown = [name for name in names if name not in registry.names()]
    if unknown:
        print(f"[error] unknown specialist(s): {', '.join(unknown)}")
        print(f"  available: {', '.join(registry.names())}")
        return 2
    results = [registry.detect(name, refresh=True) for name in names]
    if getattr(args, "json", False):
        _print_json(results)
        return 0
    verbose = getattr(args, "verbose", False)
    for result in results:
        state = "READY" if result.get("ready") else "NOT READY"
        print(f"[{state:<9}] {result.get('name', '?'):<9} {result.get('message', '')}")
        if verbose or not result.get("ready"):
            for key in ("path", "version", "config", "action"):
                if result.get(key):
                    print(f"            {key}: {result[key]}")
            roots = result.get("skills_roots") or []
            if roots:
                print(f"            skills: {len(roots)} root(s)")
            dependencies = result.get("dependencies") or []
            if dependencies:
                print(
                    "            dependencies: "
                    + ", ".join(
                        f"{item.get('name')}={'ok' if item.get('ok') else 'missing'}"
                        for item in dependencies
                        if isinstance(item, dict)
                    )
                )
    return 0


def cmd_integrations_capabilities(args: argparse.Namespace) -> int:
    registry = IntegrationRegistry()
    name = str(getattr(args, "name", "") or "").strip().upper()
    if name and name not in registry.names():
        print(f"[error] unknown specialist: {name}")
        print(f"  available: {', '.join(registry.names())}")
        return 2
    payload = registry.capabilities(name or None)
    if getattr(args, "json", False):
        _print_json(payload)
        return 0
    if "specialists" not in payload:
        print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
        return 0
    for name, caps in payload.get("specialists", {}).items():
        print(f"{name}: {caps.get('role', '')} [{caps.get('enabled') and 'enabled' or 'disabled'}]")
        print(f"  operations : {', '.join(caps.get('operations', []))}")
        print(f"  targets    : {', '.join(caps.get('target_types', []))}")
        print(f"  commands   : {', '.join(caps.get('interfaces', [])) or 'none'}")
        for limitation in caps.get("limitations", []):
            print(f"  note       : {limitation}")
        print("")
    return 0


def cmd_integrations_test(args: argparse.Namespace) -> int:
    registry = IntegrationRegistry()
    name = str(args.name).upper()
    try:
        health = registry.health(name)
    except KeyError as exc:
        print(f"[error] {exc}")
        return 2
    if getattr(args, "json", False):
        _print_json(health)
        return 0 if health.get("ready") else 1
    print(f"{name}: {'READY' if health.get('ready') else 'NOT READY'}")
    print(f"  enabled: {health.get('enabled')}")
    detection = health.get("detection", {})
    print(f"  message: {detection.get('message', '')}")
    if detection.get("path"):
        print(f"  path   : {detection.get('path')}")
    if detection.get("version"):
        print(f"  version: {detection.get('version')}")
    for warning in (health.get("config", {}).get("warnings") or []):
        print(f"  warning: {warning}")
    for error in (health.get("config", {}).get("errors") or []):
        print(f"  error  : {error}")
    return 0 if health.get("ready") else 1


def cmd_integrations_config(args: argparse.Namespace) -> int:
    payload = {
        "integrations_config": str(integrations_path()),
        "policies_config": str(policies_path()),
        "effective_integrations": load_integrations(),
        "effective_policies": load_policies(),
    }
    safe = redact(payload)
    if getattr(args, "json", False):
        _print_json(safe)
        return 0
    print("Integration configuration")
    print(f"  integrations: {safe['integrations_config']}")
    print(f"  policies    : {safe['policies_config']}")
    print(json.dumps(safe["effective_integrations"], indent=2, ensure_ascii=False))
    print("Policies")
    print(json.dumps(safe["effective_policies"], indent=2, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# assessment commands
# ---------------------------------------------------------------------------

def _spawn_background(assessment_id: str, store: AssessmentStore) -> int:
    main_path = REPO_ROOT / "main.py"
    command = [
        sys.executable,
        str(main_path),
        "assessment",
        "run",
        "--resume",
        assessment_id,
    ]
    log_path = store.assessment_dir(assessment_id) / "run.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    kwargs: Dict[str, Any] = {
        "cwd": str(REPO_ROOT),
        "stdin": subprocess.DEVNULL,
        "stdout": open(log_path, "ab"),
        "stderr": subprocess.STDOUT,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        kwargs["start_new_session"] = True
    try:
        process = subprocess.Popen(command, **kwargs)
    finally:
        handle = kwargs["stdout"]
        if hasattr(handle, "close"):
            handle.close()
    # The resumed child writes its own pid via Orchestrator._write_pid once it
    # starts; writing the launcher's pid here would race and record the wrong
    # process for `assessment cancel`.
    return process.pid


def cmd_assessment_run(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    orchestrator = Orchestrator(store=store)
    try:
        settings = _settings_from(getattr(args, "settings_json", ""))
    except ValueError as exc:
        print(f"[error] {exc}")
        return 2

    resume = str(getattr(args, "resume", "") or "").strip()
    if resume:
        try:
            assessment = orchestrator.run_assessment(resume)
        except FileNotFoundError as exc:
            print(f"[error] {exc}")
            return 2
        return _print_assessment_result(assessment, getattr(args, "json", False))

    target_value = str(getattr(args, "target", "") or "").strip()
    if not target_value:
        print("[error] a target is required (or --resume ASSESSMENT_ID)")
        return 2
    target_type = _infer_target_type(target_value, getattr(args, "target_type", "auto"))
    scope = _scope_from(args)
    if not scope.authorization_id:
        print(
            "[refused] authorization_id is required. Record the written authorization "
            "in scope.json or pass --authorization."
        )
        return 2
    if not scope.allowed_targets:
        print(
            "[refused] no allowed targets. Add an explicit allow-list entry "
            "(scope.json 'allow' or --allow host1,host2)."
        )
        return 2
    errors = validate_scope_entries(scope.allowed_targets, allow_paths=True)
    errors += validate_scope_entries(scope.excluded_targets, allow_paths=True)
    if errors:
        print("[refused] invalid scope entries:")
        for error in errors:
            print(f"  - {error}")
        return 2

    approvals = []
    for item in getattr(args, "approve", []) or []:
        approvals.extend(_split(item))
    specialists = _split(getattr(args, "specialists", ""))
    try:
        assessment = orchestrator.prepare(
            target=Target(type=TargetType(target_type), value=target_value),
            scope=scope,
            profile=str(getattr(args, "profile", "methodology") or "methodology"),
            specialists=specialists or None,
            approvals=approvals,
            approved_by=str(getattr(args, "approved_by", "") or "operator"),
            settings=settings,
            name=str(getattr(args, "name", "") or ""),
            assessment_id=str(getattr(args, "assessment_id", "") or ""),
        )
    except (ScopeError, ValueError, KeyError, FileExistsError) as exc:
        print(f"[refused] {exc}")
        return 2

    if getattr(args, "background", False):
        try:
            pid = _spawn_background(assessment.assessment_id, store)
        except OSError as exc:
            print(f"[error] could not start background run: {exc}")
            return 2
        payload = {
            "assessment_id": assessment.assessment_id,
            "status": "running",
            "pid": pid,
            "log": str(store.assessment_dir(assessment.assessment_id) / "run.log"),
            "next": f"python main.py assessment status {assessment.assessment_id}",
        }
        if getattr(args, "json", False):
            _print_json(payload)
        else:
            print(f"[started] assessment {assessment.assessment_id} (pid {pid})")
            print(f"  log: {payload['log']}")
            print(f"  poll: {payload['next']}")
        return 0

    assessment = orchestrator.run_assessment(assessment.assessment_id)
    return _print_assessment_result(assessment, getattr(args, "json", False))


def _print_assessment_result(assessment: Any, as_json: bool) -> int:
    store = AssessmentStore()
    payload = Orchestrator(store=store).status(assessment.assessment_id)
    if as_json:
        _print_json(payload)
    else:
        summary = payload["assessment"]
        print(f"[{_status_label(summary['status'])}] {summary['assessment_id']}")
        print(f"  target : {summary['target']['type']} {summary['target']['value']}")
        print(f"  profile: {summary['profile']}")
        print(f"  tasks  : {len(payload['tasks'])} | findings: {payload['findings']} | evidence: {payload['evidence']}")
        for task in payload["tasks"]:
            print(
                f"    {task['specialist']:<9} {task['operation']:<18} "
                f"{task['risk']:<11} {task['status']:<10} {task['error'][:120]}"
            )
        if payload["by_severity"]:
            print("  severity: " + ", ".join(f"{k}={v}" for k, v in payload["by_severity"].items()))
        if payload["report"]["markdown"]:
            print(f"  report : {payload['report']['markdown']}")
    status = str(assessment.status).lower()
    if status == "completed":
        return 0
    if status == "cancelled":
        return 2
    return 1


def cmd_assessment_list(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    items = store.list_assessments()
    if getattr(args, "json", False):
        _print_json([item.to_dict() for item in items])
        return 0
    if not items:
        print("No assessments yet. Run: python main.py assessment run <target> --profile methodology")
        return 0
    print("Assessments")
    for item in items:
        print(
            f"  {item.assessment_id}  {item.created_at[:19]}  "
            f"{_status_label(item.status):<9}  {item.profile:<11}  {item.target.type.value}:{item.target.value}"
        )
    return 0


def cmd_assessment_status(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, getattr(args, "assessment_id", "") or "latest")
        payload = Orchestrator(store=store).status(assessment_id)
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    if getattr(args, "json", False):
        _print_json(payload)
        return 0
    summary = payload["assessment"]
    print(f"Assessment {summary['assessment_id']}")
    print(f"  status  : {_status_label(summary['status'])}")
    print(f"  target  : {summary['target']['type']} {summary['target']['value']}")
    print(f"  profile : {summary['profile']}")
    print(f"  created : {summary['created_at']}")
    print(f"  findings: {payload['findings']} | evidence: {payload['evidence']}")
    if payload["cancelled"]:
        print("  cancel requested: yes")
    print("")
    print("Tasks")
    if not payload["tasks"]:
        print("  (no tasks materialized yet)")
    for task in payload["tasks"]:
        print(
            f"  {task['specialist']:<9} {task['operation']:<18} "
            f"{task['risk']:<11} {task['status']:<10} {task['error'][:160]}"
        )
    if payload["by_severity"]:
        print("")
        print("Findings by severity: " + ", ".join(f"{k}={v}" for k, v in payload["by_severity"].items()))
    if payload["report"]["markdown"]:
        print("")
        print(f"Report: {payload['report']['markdown']}")
    return 0


def cmd_assessment_show(args: argparse.Namespace) -> int:
    return cmd_assessment_status(args)


def cmd_assessment_cancel(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
        assessment = store.load_assessment(assessment_id)
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    if assessment.status not in {"created", "running"}:
        print(f"[cancel] {assessment_id} is already '{assessment.status}'; nothing to cancel")
        return 0
    store.request_cancel(assessment_id)
    killed = False
    pid_path = store.assessment_dir(assessment_id) / "run.pid"
    if pid_path.exists():
        try:
            info = json.loads(pid_path.read_text(encoding="utf-8"))
            pid = int(info.get("pid"))
            if pid > 0:
                os.kill(pid, signal.SIGTERM)
                killed = True
        except (OSError, ValueError, TypeError):
            killed = False
    if assessment.status == "running" and not killed:
        assessment.status = "cancelled"
        store.save_assessment(assessment)
    print(f"[cancel] {assessment_id} requested" + (" (process signalled)" if killed else ""))
    print("  Long-running external tools stop between tasks; a killed process may leave a task in 'running' state.")
    return 0


def cmd_assessment_findings(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
        findings = store.load_findings(assessment_id)
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    severity_filter = _split(getattr(args, "severity", ""))
    if severity_filter:
        findings = [f for f in findings if f.severity.value in severity_filter]
    if getattr(args, "json", False):
        _print_json([finding.to_dict() for finding in findings])
        return 0
    if not findings:
        print(f"No findings for {assessment_id}.")
        return 0
    print(f"Findings for {assessment_id} ({len(findings)})")
    for finding in findings:
        print(
            f"  [{finding.severity.value:<8}] {finding.verification_status.value:<27} "
            f"{finding.source_specialist:<9} {finding.title}"
        )
        print(f"             id={finding.finding_id} asset={finding.affected_asset or finding.target}")
        if finding.correlation_reason:
            print(f"             correlated: {finding.correlation_reason}")
    return 0


def cmd_assessment_evidence(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
        records = store.list_evidence(assessment_id)
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    if getattr(args, "json", False):
        _print_json([record.to_dict() for record in records])
        return 0
    if not records:
        print(f"No evidence for {assessment_id}.")
        return 0
    print(f"Evidence for {assessment_id} ({len(records)})")
    for record in records:
        print(f"  {record.evidence_id}  {record.source_specialist:<9}  {record.sha256[:16]}…")
        print(f"    {record.path}")
        print(f"    task={record.task_id} findings={', '.join(record.finding_ids) or '-'}")
    return 0


def cmd_assessment_triage(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
        finding = Orchestrator(store=store).triage_finding(
            assessment_id,
            str(args.finding_id),
            str(args.status),
            note=str(getattr(args, "note", "") or ""),
            triaged_by=str(
                getattr(args, "by", "") or os.environ.get("USERNAME") or "operator"
            ),
        )
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"[error] {exc}")
        return 2
    if getattr(args, "json", False):
        _print_json(finding.to_dict())
        return 0
    print(
        f"[triaged] {finding.finding_id}: {finding.verification_status.value}"
        f" (by {finding.triaged_by or 'operator'})"
    )
    if finding.triage_note:
        print(f"  note: {finding.triage_note}")
    print("  report regenerated (report.md / report JSON / report.sarif)")
    return 0


def cmd_assessment_compare(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        old_id = _resolve_assessment(store, args.old_assessment_id)
        new_id = _resolve_assessment(store, args.new_assessment_id)
        diff = compare_findings(
            store.load_findings(old_id), store.load_findings(new_id)
        )
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"[error] {exc}")
        return 2
    payload = {"old": old_id, "new": new_id, **diff}
    if getattr(args, "json", False):
        _print_json(payload)
        return 0
    print(f"Compare {old_id} -> {new_id}")
    for label, items in (
        ("Added", diff["added"]),
        ("Still present", diff["still_present"]),
        ("Resolved", diff["resolved"]),
    ):
        print(f"{label} ({len(items)}):")
        for item in items:
            print(
                f"  [{item.get('severity', '')}] {item.get('title', '')}"
                f" — {item.get('affected_asset') or item.get('target', '')}"
            )
    return 0


def cmd_assessment_prune(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    keep = int(getattr(args, "keep", 10))
    dry_run = bool(getattr(args, "dry_run", False))
    if keep < 0:
        print("[error] --keep must be >= 0")
        return 2
    if not dry_run and not getattr(args, "yes", False):
        print("[refused] prune deletes assessment directories; pass --yes or --dry-run")
        return 2
    pruned = store.prune_assessments(keep=keep, dry_run=dry_run)
    if getattr(args, "json", False):
        _print_json(
            {
                "dry_run": dry_run,
                "keep": keep,
                "pruned": [item.to_dict() for item in pruned],
            }
        )
        return 0
    verb = "would prune" if dry_run else "pruned"
    print(f"{verb} {len(pruned)} assessment(s) (keeping newest {keep} finished):")
    for item in pruned:
        print(f"  {item.assessment_id}  {item.status}  {item.created_at[:19]}")
    return 0


def cmd_assessment_audit(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
        if getattr(args, "verify", False):
            result = {**store.audit(assessment_id).verify(), "assessment_id": assessment_id}
            if getattr(args, "json", False):
                _print_json(result)
            elif result["ok"]:
                print(
                    f"[audit ok] {assessment_id}: {result['checked']} record(s), "
                    f"{result['hashed']} hashed, {result['legacy']} legacy"
                )
            else:
                print(f"[audit FAILED] {assessment_id}:")
                for error in result["errors"]:
                    print(f"  - {error}")
            return 0 if result["ok"] else 1
        records = store.audit(assessment_id).read(limit=int(args.limit))
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    if getattr(args, "json", False):
        _print_json(records)
        return 0
    if not records:
        print(f"No audit records for {assessment_id}.")
        return 0
    for record in records:
        event = record.get("event", "?")
        extra = {
            key: value
            for key, value in record.items()
            if key not in {"timestamp", "event"}
        }
        print(f"  {record.get('timestamp', '')}  {event:<28} {json.dumps(extra, ensure_ascii=False, default=str)[:300]}")
    return 0


def cmd_assessment_report(args: argparse.Namespace) -> int:
    store = AssessmentStore()
    try:
        assessment_id = _resolve_assessment(store, args.assessment_id)
    except FileNotFoundError as exc:
        print(f"[error] {exc}")
        return 2
    directory = store.assessment_dir(assessment_id) / "reports"
    if not directory.exists() or not (directory / "report.md").exists():
        print(f"[error] no report for {assessment_id} yet")
        return 2
    fmt = str(getattr(args, "format", "markdown") or "markdown").lower()
    if fmt == "json":
        candidates = sorted(directory.glob("report_*.json"))
        if not candidates:
            print(f"[error] no JSON report for {assessment_id}")
            return 2
        content = candidates[-1].read_text(encoding="utf-8")
    elif fmt == "sarif":
        sarif_path = directory / "report.sarif"
        if sarif_path.exists():
            content = sarif_path.read_text(encoding="utf-8")
        else:
            content = json.dumps(
                build_sarif(
                    assessment=store.load_assessment(assessment_id),
                    findings=store.load_findings(assessment_id),
                ),
                indent=2,
                ensure_ascii=False,
            )
    elif fmt == "html":
        candidates = sorted(directory.glob("report_*.json"))
        if candidates:
            payload = json.loads(candidates[-1].read_text(encoding="utf-8"))
            content = build_html(payload)
        else:  # pragma: no cover - report.md exists but no JSON sibling
            import html as _html

            text = (directory / "report.md").read_text(encoding="utf-8")
            content = (
                "<!doctype html><html><head><meta charset='utf-8'>"
                f"<title>Argus report {_html.escape(assessment_id)}</title></head><body>"
                f"<pre>{_html.escape(text)}</pre></body></html>"
            )
    else:
        content = (directory / "report.md").read_text(encoding="utf-8")
    out = str(getattr(args, "out", "") or "").strip()
    if out:
        target = Path(out).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        print(f"[saved] {target}")
        return 0
    print(content)
    return 0


# ---------------------------------------------------------------------------
# parser + dispatch
# ---------------------------------------------------------------------------

def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_int = sub.add_parser(
        "integrations",
        help="Inspect and test specialist integrations (ATHENA/HERMES/ECHO/VIGIL/VANGUARD)",
    )
    int_sub = p_int.add_subparsers(dest="integration_cmd", required=True)

    p_list = int_sub.add_parser("list", help="List specialists, licenses and assessment profiles")
    p_list.add_argument("--detect", action="store_true", help="Also run tool detection")
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=cmd_integrations_list)

    p_detect = int_sub.add_parser("detect", help="Detect installed upstream tools and readiness")
    p_detect.add_argument("--name", default="", help="Comma-separated specialist names")
    p_detect.add_argument("--json", action="store_true")
    p_detect.add_argument("--verbose", action="store_true")
    p_detect.set_defaults(func=cmd_integrations_detect)

    p_caps = int_sub.add_parser("capabilities", help="Show operations, target types and limits")
    p_caps.add_argument("name", nargs="?", default="")
    p_caps.add_argument("--json", action="store_true")
    p_caps.set_defaults(func=cmd_integrations_capabilities)

    p_test = int_sub.add_parser("test", help="Run a health check for one specialist")
    p_test.add_argument("name")
    p_test.add_argument("--json", action="store_true")
    p_test.set_defaults(func=cmd_integrations_test)

    p_conf = int_sub.add_parser("config", help="Show effective integration and policy config (redacted)")
    p_conf.add_argument("--json", action="store_true")
    p_conf.set_defaults(func=cmd_integrations_config)

    p_spec = sub.add_parser("specialists", help="List specialists (alias for integrations list)")
    p_spec.add_argument("--detect", action="store_true")
    p_spec.add_argument("--json", action="store_true")
    p_spec.set_defaults(func=cmd_integrations_list)

    p_assess = sub.add_parser(
        "assessment",
        help="Run and inspect multi-specialist assessments",
    )
    assess_sub = p_assess.add_subparsers(dest="assessment_cmd", required=True)

    profiles = sorted(PROFILES)
    p_run = assess_sub.add_parser("run", help="Create and run an assessment")
    p_run.add_argument("target", nargs="?", help="Authorized target (omit with --resume)")
    p_run.add_argument("--type", dest="target_type", default="auto",
                       help="Target type: auto, domain, hostname, url, ip, cidr, asn, email, username, repo, path")
    p_run.add_argument("--profile", default="methodology", choices=profiles)
    p_run.add_argument("--specialists", default="", help="Comma-separated explicit specialists (overrides profile)")
    p_run.add_argument("--scope-file", default="", help="Scope JSON (defaults to ARGUS_SCOPE_FILE or scope.json)")
    p_run.add_argument("--authorization", default="", help="Written authorization identifier")
    p_run.add_argument("--authorization-note", default="", help="Free-form note about the written authorization (stored in assessment metadata)")
    p_run.add_argument("--allow", default="", help="Comma-separated allowed targets")
    p_run.add_argument("--exclude", default="", help="Comma-separated excluded targets")
    p_run.add_argument("--permit", default="", help="Comma-separated permitted operations")
    p_run.add_argument("--window-start", default="", help="ISO8601 authorization window start")
    p_run.add_argument("--window-end", default="", help="ISO8601 authorization window end")
    p_run.add_argument("--approve", action="append", default=[],
                       help="Approve a risk level or specialist:op (e.g. active, destructive, VIGIL:template_scan)")
    p_run.add_argument("--approved-by", default=os.environ.get("USERNAME") or os.environ.get("USER") or "operator")
    p_run.add_argument("--settings-json", default="", help="JSON object/file of per-specialist settings")
    p_run.add_argument("--name", default="", help="Human-readable assessment name")
    p_run.add_argument("--assessment-id", default="", help=argparse.SUPPRESS)
    p_run.add_argument("--resume", default="", help=argparse.SUPPRESS)
    p_run.add_argument("--background", action="store_true", help="Run detached and return immediately")
    p_run.add_argument("--json", action="store_true")
    p_run.set_defaults(func=cmd_assessment_run)

    p_alist = assess_sub.add_parser("list", help="List assessments")
    p_alist.add_argument("--json", action="store_true")
    p_alist.set_defaults(func=cmd_assessment_list)

    p_astatus = assess_sub.add_parser("status", help="Show assessment status (latest by default)")
    p_astatus.add_argument("assessment_id", nargs="?", default="latest")
    p_astatus.add_argument("--json", action="store_true")
    p_astatus.set_defaults(func=cmd_assessment_status)

    p_ashow = assess_sub.add_parser("show", help="Show an assessment (alias for status)")
    p_ashow.add_argument("assessment_id", nargs="?", default="latest")
    p_ashow.add_argument("--json", action="store_true")
    p_ashow.set_defaults(func=cmd_assessment_show)

    p_acancel = assess_sub.add_parser("cancel", help="Request cancellation of a running assessment")
    p_acancel.add_argument("assessment_id", nargs="?", default="latest")
    p_acancel.set_defaults(func=cmd_assessment_cancel)

    p_afind = assess_sub.add_parser("findings", help="List normalized findings")
    p_afind.add_argument("assessment_id", nargs="?", default="latest")
    p_afind.add_argument("--severity", default="", help="Comma-separated severity filter")
    p_afind.add_argument("--json", action="store_true")
    p_afind.set_defaults(func=cmd_assessment_findings)

    p_aev = assess_sub.add_parser("evidence", help="List evidence records and hashes")
    p_aev.add_argument("assessment_id", nargs="?", default="latest")
    p_aev.add_argument("--json", action="store_true")
    p_aev.set_defaults(func=cmd_assessment_evidence)

    p_aaudit = assess_sub.add_parser("audit", help="Show the append-only audit trail")
    p_aaudit.add_argument("assessment_id", nargs="?", default="latest")
    p_aaudit.add_argument("--limit", type=int, default=200)
    p_aaudit.add_argument("--verify", action="store_true", help="Verify the audit hash chain")
    p_aaudit.add_argument("--json", action="store_true")
    p_aaudit.set_defaults(func=cmd_assessment_audit)

    triage_statuses = [item.value for item in VerificationStatus]
    p_atriage = assess_sub.add_parser("triage", help="Set a finding's verification status")
    p_atriage.add_argument("assessment_id", nargs="?", default="latest")
    p_atriage.add_argument("finding_id")
    p_atriage.add_argument("--status", required=True, choices=triage_statuses)
    p_atriage.add_argument("--note", default="")
    p_atriage.add_argument("--by", default="", help="Triaging operator (defaults to USERNAME)")
    p_atriage.add_argument("--json", action="store_true")
    p_atriage.set_defaults(func=cmd_assessment_triage)

    p_acompare = assess_sub.add_parser("compare", help="Diff findings between two assessments")
    p_acompare.add_argument("old_assessment_id")
    p_acompare.add_argument("new_assessment_id")
    p_acompare.add_argument("--json", action="store_true")
    p_acompare.set_defaults(func=cmd_assessment_compare)

    p_aprune = assess_sub.add_parser("prune", help="Delete finished assessments beyond --keep")
    p_aprune.add_argument("--keep", type=int, default=10)
    p_aprune.add_argument("--dry-run", action="store_true")
    p_aprune.add_argument("--yes", action="store_true")
    p_aprune.add_argument("--json", action="store_true")
    p_aprune.set_defaults(func=cmd_assessment_prune)

    p_arep = assess_sub.add_parser("report", help="Print or save the assessment report")
    p_arep.add_argument("assessment_id", nargs="?", default="latest")
    p_arep.add_argument("--format", choices=["markdown", "json", "html", "sarif"], default="markdown")
    p_arep.add_argument("--out", default="", help="Write the report to this path")
    p_arep.set_defaults(func=cmd_assessment_report)


def dispatch(args: argparse.Namespace) -> int:
    func = getattr(args, "func", None)
    if func is None:
        print("No integration command selected.")
        return 2
    try:
        return int(func(args))
    except KeyboardInterrupt:
        print("[interrupted]")
        return 130
    except BrokenPipeError:
        return 0
    except Exception as exc:  # pragma: no cover - last-resort CLI guard
        print(f"[error] {exc}")
        if os.environ.get("ARGUS_DEBUG"):
            import traceback

            traceback.print_exc()
        return 1
