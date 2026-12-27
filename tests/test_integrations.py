#!/usr/bin/env python3
"""Regression tests for the specialist integration layer.

All tests are offline: external tools are replaced with a fake process runner
and no third-party host is ever contacted.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from argus.core.config import load_integrations, load_policies
from argus.core.correlation import correlate
from argus.core.models import (
    Assessment,
    Confidence,
    RiskLevel,
    Scope,
    Severity,
    Target,
    TargetType,
    TaskSpec,
    TaskStatus,
    VerificationStatus,
)
from argus.core.report import build_html, build_markdown, build_payload, build_sarif, compare_findings
from argus.core.scope import ScopeError, ScopePolicy, validate_target
from argus.core.store import AssessmentStore, sha256_file
from argus.integrations.athena.adapter import AthenaIntegration
from argus.integrations.base import BaseIntegration, IntegrationResult, ProcessOutcome, RawArtifact
from argus.integrations.echo.adapter import EchoIntegration
from argus.integrations.hermes.adapter import HermesIntegration
from argus.integrations.orchestrator import Orchestrator
from argus.integrations.registry import IntegrationRegistry
from argus.integrations.vanguard.adapter import VanguardIntegration
from argus.integrations.vigil.adapter import VigilIntegration

REPO_ROOT = Path(__file__).resolve().parents[1]


def scope_for(*allowed: str, **kwargs) -> Scope:
    return Scope(
        authorization_id=kwargs.get("authorization_id", "TEST-AUTH-001"),
        allowed_targets=list(allowed),
        excluded_targets=list(kwargs.get("excluded", [])),
        permitted_operations=list(kwargs.get("permitted", [])),
        window_start=kwargs.get("window_start", ""),
        window_end=kwargs.get("window_end", ""),
    )


def make_task(
    specialist: str,
    operation: str,
    target: Target,
    *,
    settings=None,
    risk: RiskLevel = RiskLevel.PASSIVE,
) -> TaskSpec:
    return TaskSpec(
        task_id="tsk_test0001",
        assessment_id="asm_test0001",
        specialist=specialist,
        operation=operation,
        target=target,
        scope=scope_for(target.value),
        risk=risk,
        settings=dict(settings or {}),
        timeout_seconds=120,
    )


class ScopeTests(unittest.TestCase):
    def test_exact_allow_list(self):
        policy = ScopePolicy(scope_for("127.0.0.1"))
        target = validate_target(Target(TargetType.IP, "127.0.0.1"))
        self.assertIsNone(policy.check_target(target))

    def test_out_of_scope_refused(self):
        policy = ScopePolicy(scope_for("127.0.0.1"))
        target = validate_target(Target(TargetType.IP, "10.0.0.5"))
        self.assertIn("not in the authorized allow-list", policy.check_target(target) or "")

    def test_subdomain_matches_domain_entry(self):
        policy = ScopePolicy(scope_for("example.com"))
        target = validate_target(Target(TargetType.HOSTNAME, "api.example.com"))
        self.assertIsNone(policy.check_target(target))

    def test_domain_entry_does_not_authorize_unrelated_host(self):
        policy = ScopePolicy(scope_for("example.com"))
        target = validate_target(Target(TargetType.HOSTNAME, "example.com.evil.test"))
        self.assertIsNotNone(policy.check_target(target))

    def test_excluded_host_refused(self):
        policy = ScopePolicy(scope_for("example.com", excluded=["api.example.com"]))
        target = validate_target(Target(TargetType.HOSTNAME, "api.example.com"))
        self.assertIn("excluded", policy.check_target(target) or "")

    def test_expired_window_refused(self):
        policy = ScopePolicy(scope_for("example.com", window_end="2000-01-01T00:00:00Z"))
        target = validate_target(Target(TargetType.DOMAIN, "example.com"))
        self.assertIn("expired", policy.check_target(target) or "")

    def test_unparseable_window_refused(self):
        policy = ScopePolicy(scope_for("example.com", window_end="next friday"))
        target = validate_target(Target(TargetType.DOMAIN, "example.com"))
        self.assertIn("not a valid ISO8601", policy.check_target(target) or "")

    def test_missing_authorization_refused(self):
        policy = ScopePolicy(scope_for("example.com", authorization_id=""))
        target = validate_target(Target(TargetType.DOMAIN, "example.com"))
        self.assertIn("authorization_id is required", policy.check_target(target) or "")

    def test_permitted_operations_filter(self):
        policy = ScopePolicy(scope_for("example.com", permitted=["passive_intel"]))
        target = validate_target(Target(TargetType.DOMAIN, "example.com"))
        self.assertIsNotNone(policy.check(target, "active_intel"))
        self.assertIsNone(policy.check(target, "passive_intel"))

    def test_allows_any_handles_ip_entries(self):
        policy = ScopePolicy(scope_for("127.0.0.1"))
        self.assertEqual(
            policy.allows_any(["127.0.0.1", "10.0.0.1"]),
            ["127.0.0.1"],
        )

    def test_argument_injection_refused(self):
        with self.assertRaises(ScopeError):
            validate_target(Target(TargetType.DOMAIN, "-oH"))
        with self.assertRaises(ScopeError):
            validate_target(Target(TargetType.USERNAME, "-admin"))

    def test_string_allow_entry_is_one_target_not_characters(self):
        scope = Scope.from_dict(
            {"authorization_id": "AUTH-1", "allowed_targets": "example.com"}
        )
        self.assertEqual(scope.allowed_targets, ["example.com"])
        policy = ScopePolicy(scope)
        target = validate_target(Target(TargetType.DOMAIN, "example.com"))
        self.assertIsNone(policy.check_target(target))

    def test_legacy_scope_file_with_string_allow(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(json.dumps({"allow": "example.com"}), encoding="utf-8")
            policy = ScopePolicy.from_scope(
                Scope(authorization_id="AUTH-1"), legacy_scope_file=path
            )
            self.assertEqual(policy.scope.allowed_targets, ["example.com"])

    def test_validate_scope_entries_accepts_bare_string(self):
        from argus.core.scope import validate_scope_entries

        self.assertEqual(validate_scope_entries("example.com"), [])
        self.assertEqual(len(validate_scope_entries("bad host!")), 1)

    def test_relative_path_entry_allowed_when_paths_permitted(self):
        from argus.core.scope import validate_scope_entries

        self.assertEqual(validate_scope_entries(["src/app"], allow_paths=True), [])
        self.assertTrue(validate_scope_entries(["src/app"]))

    def test_scope_file_with_utf8_bom_and_string_entries(self):
        from argparse import Namespace

        from argus.integrations.cli import _scope_from

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            # PowerShell's `Set-Content -Encoding utf8` writes a BOM; a scope
            # file must still load instead of silently becoming empty.
            path.write_bytes(
                b"\xef\xbb\xbf"
                + json.dumps(
                    {
                        "authorization_id": "LAB-1",
                        "allow": "example.com",
                        "permitted_operations": "passive_intel",
                    }
                ).encode("utf-8")
            )
            args = Namespace(
                scope_file=str(path),
                authorization="",
                authorization_note="",
                allow="",
                exclude="",
                permit="",
                window_start="",
                window_end="",
            )
            scope = _scope_from(args)
            self.assertEqual(scope.authorization_id, "LAB-1")
            self.assertEqual(scope.allowed_targets, ["example.com"])
            self.assertEqual(scope.permitted_operations, ["passive_intel"])


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        self.registry = IntegrationRegistry(store=self.store)
        self.orchestrator = Orchestrator(
            store=self.store,
            registry=self.registry,
            policies=load_policies(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _prepare(self, specialist: str, operation: str, target: Target, approvals, approved_by=""):
        assessment = self.orchestrator.prepare(
            target=target,
            scope=scope_for(target.value),
            profile="custom",
            specialists=[specialist],
            approvals=approvals,
            approved_by=approved_by,
            settings={specialist: {"operation": operation}},
        )
        request = self.store.load_request(assessment.assessment_id)
        return assessment, self.orchestrator._materialize_tasks(assessment, request)[0]

    def test_active_operation_blocked_without_approval(self):
        _, task = self._prepare(
            "VIGIL", "template_scan", Target(TargetType.IP, "127.0.0.1"), []
        )
        self.assertEqual(task.status, TaskStatus.BLOCKED)
        self.assertIn("approval required", task.error)

    def test_active_operation_allowed_with_approval(self):
        _, task = self._prepare(
            "VIGIL",
            "template_scan",
            Target(TargetType.IP, "127.0.0.1"),
            ["active"],
            approved_by="tester",
        )
        self.assertEqual(task.status, TaskStatus.PENDING)
        self.assertEqual(task.approval.approved_by, "tester")

    def test_destructive_operation_needs_destructive_approval(self):
        target = Target(TargetType.IP, "127.0.0.1")
        _, task = self._prepare("VANGUARD", "exploit_validation", target, ["active"])
        self.assertEqual(task.status, TaskStatus.BLOCKED)
        _, task = self._prepare("VANGUARD", "exploit_validation", target, ["destructive"])
        self.assertEqual(task.status, TaskStatus.PENDING)

    def test_specialist_scoped_approval(self):
        target = Target(TargetType.DOMAIN, "example.com")
        _, task = self._prepare(
            "HERMES", "active_intel", target, ["VIGIL:template_scan"]
        )
        self.assertEqual(task.status, TaskStatus.BLOCKED)
        _, task = self._prepare("HERMES", "active_intel", target, ["HERMES:active_intel"])
        self.assertEqual(task.status, TaskStatus.PENDING)

    def test_scope_refused_before_assessment_created(self):
        with self.assertRaises(ScopeError):
            self.orchestrator.prepare(
                target=Target(TargetType.DOMAIN, "not-allowed.example"),
                scope=scope_for("example.com"),
                profile="custom",
                specialists=["ATHENA"],
            )
        self.assertEqual(self.store.list_assessments(), [])

    def test_blocked_assessment_is_recorded_not_failed_silently(self):
        assessment = self.orchestrator.run(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["VIGIL"],
        )
        self.assertEqual(assessment.status, "blocked")
        tasks = self.store.list_tasks(assessment.assessment_id)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].status, TaskStatus.BLOCKED)
        self.assertIn("approval required", tasks[0].error)
        report = (
            self.store.assessment_dir(assessment.assessment_id) / "reports" / "report.md"
        )
        self.assertTrue(report.exists())
        self.assertIn("approval required", report.read_text(encoding="utf-8"))


class LimitsTests(unittest.TestCase):
    def test_max_tasks_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            policies = {**load_policies(), "limits": {"max_tasks": 1}}
            orchestrator = Orchestrator(store=store, policies=policies)
            with self.assertRaises(ValueError):
                orchestrator.prepare(
                    target=Target(TargetType.IP, "127.0.0.1"),
                    scope=scope_for("127.0.0.1"),
                    profile="custom",
                    specialists=["ATHENA", "VIGIL"],
                )

    def test_task_timeout_respects_policy_ceiling(self):
        task = make_task("ATHENA", "methodology", Target(TargetType.IP, "127.0.0.1"))
        task.timeout_seconds = 7200
        self.assertTrue(any("timeout_seconds" in error for error in task.validate()))
        self.assertEqual(task.validate(max_timeout_seconds=14400), [])

    def test_max_findings_per_specialist_truncates(self):
        class FloodAthena(FakeAthena):
            def execute(self, task):
                return IntegrationResult(
                    status="completed",
                    summary="flood",
                    findings=[
                        self.make_finding(task, title=f"Flood issue {index}")
                        for index in range(10)
                    ],
                    raw=[RawArtifact(name="flood", content="{}")],
                )

        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            registry = IntegrationRegistry(
                store=store, adapters={"ATHENA": FloodAthena(store=store)}
            )
            policies = {
                **load_policies(),
                "limits": {"max_findings_per_specialist": 3},
            }
            orchestrator = Orchestrator(store=store, registry=registry, policies=policies)
            assessment = orchestrator.run(
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
                profile="custom",
                specialists=["ATHENA"],
            )
            self.assertEqual(len(store.load_findings(assessment.assessment_id)), 3)
            events = [
                record["event"]
                for record in store.audit(assessment.assessment_id).read()
            ]
            self.assertIn("findings.truncated", events)


class EchoAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def _adapter(self, runner=None, **extra):
        config = {"binary": sys.executable, "timeout_seconds": 60, "request_timeout_seconds": 5}
        config.update(extra)
        return EchoIntegration(
            config,
            store=self.store,
            runner=runner,
        )

    def test_missing_binary_is_blocked(self):
        adapter = EchoIntegration(
            {"binary": "argus-definitely-not-installed"}, store=self.store
        )
        result = adapter.execute(
            make_task("ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"))
        )
        self.assertEqual(result.status, "blocked")
        self.assertIn("not found", result.summary)

    def test_csv_parsed_into_single_low_finding(self):
        def runner(argv, timeout, cwd, env):
            out = Path(argv[argv.index("--folderoutput") + 1])
            rows = [
                "username,name,url_main,url_user,exists,http_status,response_time_s",
                'alice,GitHub,https://github.com,https://github.com/alice,Claimed,200,0.4',
                'alice,Reddit,https://reddit.com,https://reddit.com/user/alice,Claimed,200,0.3',
                'alice,Example,https://example.com,https://example.com/alice,Available,404,0.1',
            ]
            (out / f"{argv[1]}.csv").write_text("\n".join(rows), encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        task = make_task("ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"))
        result = self._adapter(runner).execute(task)
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.severity, Severity.LOW)
        self.assertEqual(
            finding.verification_status, VerificationStatus.REQUIRES_MANUAL_VALIDATION
        )
        self.assertFalse(finding.metadata["identity_claim"])
        self.assertEqual(finding.metadata["claimed_count"], 2)
        self.assertTrue(any(a.suffix == "csv" for a in result.raw))

    def test_timeout_reported(self):
        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(
                argv=argv, exit_code=-1, stdout="", stderr="", timed_out=True, error="timeout"
            )

        result = self._adapter(runner).execute(
            make_task("ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"))
        )
        self.assertEqual(result.status, "timeout")

    def test_max_sites_caps_parsed_rows(self):
        def runner(argv, timeout, cwd, env):
            out = Path(argv[argv.index("--folderoutput") + 1])
            rows = [
                "username,name,url_main,url_user,exists,http_status,response_time_s",
                'alice,GitHub,https://github.com,https://github.com/alice,Claimed,200,0.4',
                'alice,Reddit,https://reddit.com,https://reddit.com/user/alice,Claimed,200,0.3',
            ]
            (out / f"{argv[1]}.csv").write_text("\n".join(rows), encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        task = make_task("ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"))
        result = self._adapter(runner, max_sites=1).execute(task)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.metadata["claimed_count"], 1)

    def test_unparseable_failure_is_failed(self):
        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(argv=argv, exit_code=3, stdout="", stderr="boom")

        result = self._adapter(runner).execute(
            make_task("ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"))
        )
        self.assertEqual(result.status, "failed")
        self.assertIn("exit=3", result.summary)


class VigilAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def _adapter(self, runner=None):
        return VigilIntegration(
            {
                "binary": sys.executable,
                "timeout_seconds": 120,
                "severities": ["low", "medium", "high", "critical"],
                "rate_limit": 10,
                "concurrency": 5,
                "profiles": {"tech": {"tags": ["tech"]}},
            },
            store=self.store,
            runner=runner,
        )

    def _task(self, settings=None):
        return make_task(
            "VIGIL",
            "template_scan",
            Target(TargetType.IP, "127.0.0.1"),
            settings=settings or {"profile": "tech"},
            risk=RiskLevel.ACTIVE,
        )

    def test_malformed_jsonl_is_tolerated(self):
        events = "\n".join(
            [
                "not json at all",
                json.dumps(
                    {
                        "template-id": "tech-detect",
                        "info": {"name": "Tech Detect", "severity": "info", "tags": ["tech"]},
                        "host": "127.0.0.1",
                        "matched-at": "http://127.0.0.1/",
                        "type": "http",
                    }
                ),
                "{broken",
            ]
        )

        def runner(argv, timeout, cwd, env):
            Path(argv[argv.index("-o") + 1]).write_text(events, encoding="utf-8")
            return ProcessOutcome(
                argv=argv, exit_code=0, stdout="", stderr="warning"
            )

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.metadata["parse_errors"]), 1)
        self.assertEqual(result.findings[0].severity, Severity.INFO)

    def test_duplicate_events_deduped(self):
        event = {
            "template-id": "exposed-panel",
            "info": {
                "name": "Exposed Panel",
                "severity": "high",
                "tags": ["exposure"],
                "classification": {"cve-id": ["CVE-2024-1234"], "cwe-id": ["CWE-200"]},
                "reference": ["https://example.com/advisory"],
            },
            "host": "127.0.0.1",
            "matched-at": "http://127.0.0.1/admin",
            "matcher-name": "panel",
            "type": "http",
        }
        events = json.dumps(event) + "\n" + json.dumps(event) + "\n"

        def runner(argv, timeout, cwd, env):
            Path(argv[argv.index("-o") + 1]).write_text(events, encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].severity, Severity.HIGH)
        self.assertEqual(
            result.findings[0].verification_status,
            VerificationStatus.REQUIRES_MANUAL_VALIDATION,
        )
        references = " ".join(result.findings[0].references)
        self.assertIn("CVE-2024-1234", references)
        self.assertIn("cwe.mitre.org/data/definitions/200.html", references)

    def test_unconfigured_profile_is_blocked(self):
        result = self._adapter().execute(self._task({"profile": "nope"}))
        self.assertEqual(result.status, "blocked")
        self.assertIn("not configured", result.summary)

    def test_unsafe_template_selector_is_blocked(self):
        result = self._adapter().execute(
            self._task({"templates": "../../etc/passwd"})
        )
        self.assertEqual(result.status, "blocked")

    def test_full_template_run_refused(self):
        result = self._adapter().execute(self._task({"tags": "", "profile": "custom"}))
        self.assertEqual(result.status, "blocked")
        self.assertIn("not configured", result.summary.lower())


class VanguardAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_vulnerabilities_are_normalized_and_flagged_unverified(self):
        run_dir = Path(self.tmp.name) / "strix_runs" / "run_1"
        (run_dir / "vulnerabilities").mkdir(parents=True)
        report = {
            "id": "vuln-001",
            "title": "Reflected XSS in search",
            "severity": "high",
            "confidence": "high",
            "finding_class": "xss",
            "description": "Input is reflected unencoded.",
            "impact": "Script execution in victim browsers.",
            "target": "http://127.0.0.1/search",
            "endpoint": "/search",
            "method": "GET",
            "cve": "CVE-2024-0001",
            "cwe": "CWE-79",
            "remediation_steps": ["Encode output", "Add CSP"],
            "evidence": "Payload q=<script>alert(1)</script>",
        }
        (run_dir / "vulnerabilities.json").write_text(
            json.dumps([report]), encoding="utf-8"
        )
        (run_dir / "vulnerabilities" / "vuln-001.md").write_text(
            "# Reflected XSS\n", encoding="utf-8"
        )
        adapter = VanguardIntegration({}, store=self.store)
        task = make_task(
            "VANGUARD", "app_assessment", Target(TargetType.URL, "http://127.0.0.1")
        )
        findings, metadata = adapter._normalize(task, [report], run_dir)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertEqual(finding.confidence, Confidence.HIGH)
        self.assertEqual(
            finding.verification_status, VerificationStatus.REQUIRES_MANUAL_VALIDATION
        )
        self.assertTrue(finding.metadata["ai_assisted"])
        self.assertIn("vulnerabilities/vuln-001.md", finding.evidence)
        self.assertTrue(metadata["ai_assisted"])

    def test_missing_docker_or_llm_blocks_execution(self):
        adapter = VanguardIntegration(
            {"binary": sys.executable, "require_docker": False, "require_llm_env": True},
            store=self.store,
        )
        result = adapter.execute(
            make_task(
                "VANGUARD", "app_assessment", Target(TargetType.URL, "http://127.0.0.1")
            )
        )
        self.assertEqual(result.status, "blocked")


class FakeAthena(BaseIntegration):
    name = "ATHENA"
    display_name = "ATHENA"
    role = "test double"
    upstream = "https://example.test"
    license = "MIT"
    tool = "fake"

    def detect(self):
        return {"name": self.name, "installed": True, "ready": True, "message": "fake"}

    def capabilities(self):
        return {
            "name": self.name,
            "role": self.role,
            "operations": ["methodology"],
            "target_types": ["domain", "hostname", "url", "ip", "cidr", "asn", "email", "username", "repo", "path"],
            "risk_by_operation": {"methodology": "passive"},
        }

    def execute(self, task):
        finding = self.make_finding(
            task,
            title="Fake issue",
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            verification=VerificationStatus.UNVERIFIED,
            description="test double",
        )
        duplicate = self.make_finding(
            task,
            title="Fake issue",
            severity=Severity.MEDIUM,
            description="test double duplicate",
        )
        return IntegrationResult(
            status="completed",
            summary="fake",
            findings=[finding, duplicate],
            raw=[RawArtifact(name="fake_result", content='{"ok": true}')],
            metadata={"methodology": {"categories": ["test"]}},
        )


class OrchestratorEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        self.registry = IntegrationRegistry(
            store=self.store, adapters={"ATHENA": FakeAthena(store=self.store)}
        )
        self.orchestrator = Orchestrator(
            store=self.store, registry=self.registry, policies=load_policies()
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_run_persists_findings_evidence_and_report(self):
        assessment = self.orchestrator.run(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["ATHENA"],
        )
        self.assertEqual(assessment.status, "completed")

        tasks = self.store.list_tasks(assessment.assessment_id)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].status, TaskStatus.COMPLETED)

        findings = self.store.load_findings(assessment.assessment_id)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.correlation_group for f in findings))

        evidence = self.store.list_evidence(assessment.assessment_id)
        self.assertEqual(len(evidence), 1)
        stored = self.store.assessment_dir(assessment.assessment_id) / evidence[0].path
        self.assertEqual(sha256_file(stored), evidence[0].sha256)

        report = (
            self.store.assessment_dir(assessment.assessment_id) / "reports" / "report.md"
        )
        self.assertTrue(report.exists())
        text = report.read_text(encoding="utf-8")
        self.assertIn("not proof", text.lower())
        self.assertIn("Fake issue", text)

        events = [record["event"] for record in self.store.audit(assessment.assessment_id).read()]
        for expected in ("assessment.created", "task.started", "evidence.stored", "finding.recorded"):
            self.assertIn(expected, events)

    def test_rerun_resume_is_idempotent(self):
        assessment = self.orchestrator.run(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["ATHENA"],
        )
        first = self.store.list_tasks(assessment.assessment_id)
        self.assertEqual(len(first), 1)

        again = self.orchestrator.run_assessment(assessment.assessment_id)
        second = self.store.list_tasks(assessment.assessment_id)
        self.assertEqual(len(second), 1)  # no duplicate tasks on resume
        self.assertEqual(again.status, "completed")
        self.assertEqual(len(again.finding_ids), 2)
        snapshot = json.loads(
            (
                self.store.assessment_dir(assessment.assessment_id) / "findings.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(len(snapshot), 2)  # findings snapshot is not wiped
        self.assertTrue(
            (
                self.store.assessment_dir(assessment.assessment_id) / "methodology.json"
            ).exists()
        )

    def test_cancel_marks_pending_tasks(self):
        from argus.integrations import orchestrator as orchestrator_module

        original = orchestrator_module.Orchestrator._execute_task

        def fake_execute(inner_self, assessment, task, audit):
            return None, orchestrator_module.ExecutionRecord(
                execution_id="exe_stub",
                assessment_id=assessment.assessment_id,
                task_id=task.task_id,
                specialist=task.specialist,
                operation=task.operation,
                status=TaskStatus.PENDING,
            )

        assessment = self.orchestrator.prepare(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["ATHENA"],
        )
        self.store.request_cancel(assessment.assessment_id)
        orchestrator_module.Orchestrator._execute_task = fake_execute
        try:
            result = self.orchestrator.run_assessment(assessment.assessment_id)
        finally:
            orchestrator_module.Orchestrator._execute_task = original
        self.assertEqual(result.status, "cancelled")
        tasks = self.store.list_tasks(assessment.assessment_id)
        self.assertTrue(all(task.status == TaskStatus.CANCELLED for task in tasks))


class CorrelationTests(unittest.TestCase):
    def test_normalize_asset_keeps_ipv6(self):
        from argus.core.correlation import normalize_asset

        self.assertEqual(normalize_asset("2001:db8::1"), "2001:db8::1")
        self.assertEqual(normalize_asset("http://[2001:db8::1]:8080/x"), "2001:db8::1")
        self.assertEqual(normalize_asset("example.com:443"), "example.com")
        self.assertEqual(normalize_asset("https://www.example.com/a"), "example.com")

    def test_same_asset_same_title_grouped(self):
        first = FakeAthena().make_finding(
            TaskSpec(
                task_id="t1",
                assessment_id="a1",
                specialist="ATHENA",
                operation="methodology",
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
            ),
            title="TLS certificate expiring",
            affected_asset="example.com",
        )
        second = FakeAthena().make_finding(
            TaskSpec(
                task_id="t2",
                assessment_id="a1",
                specialist="ATHENA",
                operation="methodology",
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
            ),
            title="TLS certificate expiring",
            affected_asset="https://example.com/login",
        )
        annotated, groups = correlate([first, second])
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(annotated), 2)
        self.assertTrue(all(item.correlation_group for item in annotated))
        self.assertTrue(all(item.metadata.get("possible_duplicate") for item in annotated))


class AuditRedactionTests(unittest.TestCase):
    def test_secret_values_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            assessment = Assessment.create(
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
                profile="methodology",
            )
            store.create_assessment(assessment)
            log = store.audit(assessment.assessment_id)
            log.write(
                "test",
                api_key="super-secret",
                note="token=ghp_abcdefghijklmnopqrstuvwxyz",
                authorization_id="LAB-2026-001",
                sha256="a" * 64,
                path="evidence/evd_abc__artifact.json",
            )
            records = log.read()
            self.assertEqual(records[-1]["api_key"], "***redacted***")
            self.assertNotIn("super-secret", json.dumps(records))
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz", json.dumps(records))
            self.assertEqual(records[-1]["authorization_id"], "LAB-2026-001")
            self.assertEqual(records[-1]["sha256"], "a" * 64)
            self.assertEqual(records[-1]["path"], "evidence/evd_abc__artifact.json")

    def test_redact_argv_hides_headers_and_flag_values(self):
        from argus.integrations.base import redact_argv

        argv = [
            "tool",
            "--api-key",
            "super-secret",
            "--token=abc123",
            "--header",
            "Authorization: Bearer abcdefghijklmnop",
            "https://example.com/ok",
        ]
        safe = redact_argv(argv)
        joined = " ".join(safe)
        self.assertNotIn("super-secret", joined)
        self.assertNotIn("abc123", joined)
        self.assertNotIn("abcdefghijklmnop", joined)
        self.assertIn("--api-key", safe)
        self.assertIn("Authorization: ***redacted***", safe)
        self.assertIn("https://example.com/ok", safe)


class CliSmokeTests(unittest.TestCase):
    def _run(self, *args: str, env=None):
        merged = None
        if env:
            import os

            merged = dict(os.environ)
            merged.update(env)
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env=merged,
        )

    def test_integrations_list_json(self):
        proc = self._run("integrations", "list", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        names = [item["name"] for item in payload]
        self.assertEqual(names, ["ATHENA", "HERMES", "ECHO", "VIGIL", "VANGUARD"])
        self.assertTrue(all("license" in item for item in payload))

    def test_capabilities_json(self):
        proc = self._run("integrations", "capabilities", "VIGIL", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIn("template_scan", payload["operations"])
        self.assertIn("ip", payload["target_types"])

    def test_assessment_requires_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(
                "assessment",
                "run",
                "127.0.0.1",
                "--profile",
                "methodology",
                "--allow",
                "127.0.0.1",
                env={"ARGUS_SCOPE_FILE": str(Path(tmp) / "missing-scope.json")},
            )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("authorization_id is required", proc.stdout + proc.stderr)


class HermesAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        self.home = Path(self.tmp.name) / "spiderfoot"
        self.home.mkdir()
        (self.home / "sf.py").write_text("# stub\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _adapter(self, runner=None):
        return HermesIntegration(
            {
                "home": str(self.home),
                "python": sys.executable,
                "timeout_seconds": 120,
                "passive_modules": ["sfp_dnsresolve", "sfp_pageinfo"],
                "active_modules": ["sfp_portscan_tcp"],
                "third_party_modules": [],
            },
            store=self.store,
            runner=runner,
        )

    def _task(self, operation="passive_intel", settings=None):
        return make_task(
            "HERMES",
            operation,
            Target(TargetType.DOMAIN, "example.com"),
            settings=settings or {},
            risk=RiskLevel.PASSIVE if operation == "passive_intel" else RiskLevel.ACTIVE,
        )

    def test_events_normalized(self):
        events = [
            {"type": "Domain Name", "data": "example.com", "module": "sfp_dnsresolve", "source": ""},
            {"type": "Internet Name", "data": "api.example.com", "module": "sfp_dnsresolve", "source": "example.com"},
            {"type": "TCP Port Open", "data": "3389", "module": "sfp_portscan_tcp", "source": "example.com"},
            {"type": "Email Address", "data": "alice@example.com", "module": "sfp_pageinfo", "source": ""},
            {"type": "Web Server", "data": "nginx", "module": "sfp_pageinfo", "source": "example.com"},
            {"type": "Vulnerability", "data": "CVE-2020-0001 exposed", "module": "sfp_pageinfo", "source": ""},
        ]

        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(
                argv=argv, exit_code=0, stdout=json.dumps(events), stderr=""
            )

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(result.status, "completed")
        categories = {finding.category for finding in result.findings}
        self.assertIn("osint_asset", categories)
        self.assertIn("network_exposure", categories)
        self.assertIn("technology", categories)
        self.assertIn("identity_osint", categories)
        self.assertIn("osint_risk", categories)
        port = next(f for f in result.findings if f.category == "network_exposure")
        self.assertEqual(port.severity, Severity.MEDIUM)
        self.assertIn("example.com", result.metadata["assets"])
        for finding in result.findings:
            self.assertIn(
                finding.verification_status,
                {VerificationStatus.UNVERIFIED, VerificationStatus.REQUIRES_MANUAL_VALIDATION},
            )

    def test_spiderfoot_real_description_variants(self):
        # SpiderFoot's JSON `type` is the description, e.g. "Open TCP Port",
        # not "TCP Port Open".  Both spellings must normalize correctly.
        events = [
            {"type": "Open TCP Port", "data": "5432", "module": "sfp_portscan_tcp", "source": "example.com"},
            {"type": "Open UDP Port", "data": "161", "module": "sfp_portscan_udp", "source": "example.com"},
            {"type": "Hacked Email Address", "data": "bob@example.com", "module": "sfp_hunter", "source": ""},
            {"type": "SSL Certificate - Issued to", "data": "example.com", "module": "sfp_sslcert", "source": ""},
        ]

        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(argv=argv, exit_code=0, stdout=json.dumps(events), stderr="")

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(result.status, "completed")
        exposure = [f for f in result.findings if f.category == "network_exposure"]
        self.assertEqual(len(exposure), 2)
        by_event = {f.metadata["event"]: f for f in exposure}
        self.assertIn("TCP_PORT_OPEN", by_event)
        self.assertIn("UDP_PORT_OPEN", by_event)
        self.assertEqual(by_event["TCP_PORT_OPEN"].severity, Severity.MEDIUM)
        risky = [f for f in result.findings if f.category == "osint_risk"]
        self.assertTrue(any("Hacked Email Address" in f.title for f in risky))

    def test_unconfigured_module_refused(self):
        result = self._adapter().execute(self._task(settings={"modules": ["sfp_evil"]}))
        self.assertEqual(result.status, "blocked")
        self.assertIn("refused unconfigured modules", result.summary)

    def test_malformed_output_failed(self):
        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(argv=argv, exit_code=0, stdout="{not json", stderr="")

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(result.status, "failed")
        self.assertIn("unparseable", result.summary.lower())

    def test_timeout_reported(self):
        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(
                argv=argv, exit_code=-1, stdout="", stderr="", timed_out=True, error="timeout"
            )

        result = self._adapter(runner).execute(self._task())
        self.assertEqual(result.status, "timeout")

    def test_missing_sf_script_blocked(self):
        adapter = HermesIntegration(
            {"home": str(Path(self.tmp.name) / "missing")}, store=self.store
        )
        result = adapter.execute(self._task())
        self.assertEqual(result.status, "blocked")
        self.assertIn("not configured", result.summary)


class AthenaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        self.skills = Path(self.tmp.name) / "skills" / "web2-recon"
        self.skills.mkdir(parents=True)
        (self.skills / "SKILL.md").write_text(
            "---\n"
            "name: web2-recon\n"
            "description: Web reconnaissance checklist\n"
            "---\n\n"
            "# Web recon\n\n"
            "Passive-first web reconnaissance.\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _adapter(self):
        return AthenaIntegration(
            {"skills_path": str(Path(self.tmp.name) / "skills"), "max_skill_bytes": 4000},
            store=self.store,
        )

    def _task(self, operation="methodology", settings=None):
        return make_task(
            "ATHENA",
            operation,
            Target(TargetType.URL, "http://127.0.0.1"),
            settings=settings or {"category": "web_security"},
        )

    def test_methodology_pack(self):
        result = self._adapter().execute(self._task())
        self.assertEqual(result.status, "completed")
        pack = result.metadata["methodology"]
        self.assertEqual(pack["categories"], ["web_security"])
        self.assertTrue(any(skill.get("name") == "web2-recon" for skill in pack["skills"]))
        self.assertEqual(len(result.raw), 1)
        artifact = json.loads(result.raw[0].content)
        self.assertEqual(artifact["source"], "ATHENA / Claude-BugHunter")
        self.assertIn("attribution", artifact)

    def test_triage_and_report_guidance(self):
        triage = self._adapter().execute(self._task("triage_guidance"))
        self.assertIn("triage", triage.metadata["methodology"])
        self.assertIn(
            "confirmed", triage.metadata["methodology"]["triage"]["states"]
        )
        report = self._adapter().execute(self._task("report_guidance"))
        self.assertIn("reporting", report.metadata["methodology"])
        artifact = json.loads(report.raw[0].content)
        self.assertIn("reproduction", artifact["reporting"]["structure"])
        self.assertIn("evidence", artifact["reporting"]["structure"])

    def test_detection_reports_skills(self):
        detection = self._adapter().detect()
        self.assertTrue(detection["ready"])
        self.assertGreaterEqual(detection["skills_found"], 1)

    def test_configured_methodology_categories_used(self):
        adapter = AthenaIntegration(
            {
                "skills_path": str(Path(self.tmp.name) / "skills"),
                "methodology_categories": ["web_security"],
            },
            store=self.store,
        )
        task = make_task(
            "ATHENA", "methodology", Target(TargetType.URL, "http://127.0.0.1")
        )
        result = adapter.execute(task)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.metadata["methodology"]["categories"], ["web_security"])


class VanguardExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        self.adapter = VanguardIntegration(
            {"binary": sys.executable, "timeout_seconds": 300}, store=self.store
        )
        self.adapter.detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stubbed"}

    def tearDown(self):
        self.tmp.cleanup()

    def _task(self):
        return make_task(
            "VANGUARD",
            "app_assessment",
            Target(TargetType.URL, "http://127.0.0.1"),
            risk=RiskLevel.ACTIVE,
        )

    def test_artifacts_discovered_and_imported(self):
        report = {
            "id": "vuln-1",
            "title": "SQL injection in login",
            "severity": "critical",
            "confidence": "high",
            "target": "http://127.0.0.1/login",
            "description": "Unsanitized parameter.",
        }

        def runner(argv, timeout, cwd, env):
            run = Path(cwd) / "strix_runs" / "run_20261213"
            (run / "vulnerabilities").mkdir(parents=True)
            (run / "vulnerabilities.json").write_text(json.dumps([report]), encoding="utf-8")
            (run / "penetration_test_report.md").write_text("# Report\n", encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=2, stdout="done", stderr="")

        self.adapter._runner = runner
        result = self.adapter.execute(self._task())
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].severity, Severity.CRITICAL)
        self.assertIn("vanguard_vulnerabilities", " ".join(a.name for a in result.raw))
        self.assertTrue(result.metadata["ai_assisted"])

    def test_timeout_reported(self):
        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(
                argv=argv, exit_code=-1, stdout="", stderr="", timed_out=True, error="timeout"
            )

        self.adapter._runner = runner
        result = self.adapter.execute(self._task())
        self.assertEqual(result.status, "timeout")


class ReportTests(unittest.TestCase):
    def _fixture(self):
        scope = scope_for("example.com")
        assessment = Assessment.create(
            target=Target(TargetType.DOMAIN, "example.com"),
            scope=scope,
            profile="methodology",
            name="Report test",
        )
        task = make_task(
            "ATHENA", "methodology", Target(TargetType.DOMAIN, "example.com")
        )
        finding = FakeAthena().make_finding(
            task,
            title="SQL injection",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            verification=VerificationStatus.REQUIRES_MANUAL_VALIDATION,
            affected_asset="example.com",
        )
        return assessment, task, finding

    def test_payload_is_json_serializable(self):
        assessment, task, finding = self._fixture()
        payload = build_payload(
            assessment=assessment,
            findings=[finding],
            tasks=[task],
            executions=[],
            evidence=[],
            methodology={"source": "ATHENA", "categories": ["web_security"]},
            correlation_groups=[],
            audit_records=[{"event": "test"}],
        )
        text = json.dumps(payload)
        self.assertIn("findings", text)
        self.assertEqual(payload["summary"]["findings"], 1)
        self.assertEqual(payload["summary"]["by_severity"]["high"], 1)

    def test_markdown_states_verification_caveat(self):
        assessment, task, finding = self._fixture()
        markdown = build_markdown(
            assessment=assessment,
            findings=[finding],
            tasks=[task],
            executions=[],
            evidence=[],
            methodology={"source": "ATHENA", "categories": ["web_security"]},
            correlation_groups=[],
            audit_records=[],
        )
        self.assertIn("not proof", markdown.lower())
        self.assertIn("SQL injection", markdown)
        self.assertIn("requires_manual_validation", markdown)
        self.assertIn("Authorization", markdown)


class ConfigTests(unittest.TestCase):
    def test_env_override_disables_specialist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "integrations.yaml"
            path.write_text("integrations:\n  echo:\n    enabled: false\n", encoding="utf-8")
            old = os.environ.get("ARGUS_INTEGRATIONS_CONFIG")
            os.environ["ARGUS_INTEGRATIONS_CONFIG"] = str(path)
            try:
                config = load_integrations()
            finally:
                if old is None:
                    os.environ.pop("ARGUS_INTEGRATIONS_CONFIG", None)
                else:
                    os.environ["ARGUS_INTEGRATIONS_CONFIG"] = old
            self.assertFalse(config["integrations"]["echo"]["enabled"])
            self.assertTrue(config["integrations"]["vigil"]["enabled"])
            self.assertIn("passive_modules", config["integrations"]["hermes"])

    def test_disabled_specialist_task_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            registry = IntegrationRegistry(
                config={"integrations": {"athena": {"enabled": False}}}, store=store
            )
            orchestrator = Orchestrator(store=store, registry=registry, policies=load_policies())
            assessment = orchestrator.prepare(
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
                profile="custom",
                specialists=["ATHENA"],
            )
            request = store.load_request(assessment.assessment_id)
            task = orchestrator._materialize_tasks(assessment, request)[0]
            self.assertEqual(task.status, TaskStatus.BLOCKED)
            self.assertIn("disabled", task.error)

    def test_unsupported_target_type_is_blocked_task_not_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            orchestrator = Orchestrator(store=store, policies=load_policies())
            assessment = orchestrator.prepare(
                target=Target(TargetType.USERNAME, "octocat"),
                scope=scope_for("octocat"),
                profile="custom",
                specialists=["ATHENA", "VIGIL"],
            )
            request = store.load_request(assessment.assessment_id)
            tasks = orchestrator._materialize_tasks(assessment, request)
            vigil = next(task for task in tasks if task.specialist == "VIGIL")
            self.assertEqual(vigil.status, TaskStatus.BLOCKED)
            self.assertIn("does not accept target type 'username'", vigil.error)
            self.assertEqual(len(tasks), 2)


class CliEdgeTests(unittest.TestCase):
    def _run(self, *args: str):
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

    def test_unknown_specialist_refused(self):
        proc = self._run(
            "assessment",
            "run",
            "127.0.0.1",
            "--profile",
            "custom",
            "--specialists",
            "BOGUS",
            "--authorization",
            "X",
            "--allow",
            "127.0.0.1",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refused", (proc.stdout + proc.stderr).lower())

    def test_invalid_settings_json_refused(self):
        proc = self._run(
            "assessment",
            "run",
            "127.0.0.1",
            "--profile",
            "methodology",
            "--authorization",
            "X",
            "--allow",
            "127.0.0.1",
            "--settings-json",
            "{bad json",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid JSON", proc.stdout + proc.stderr)

    def test_unknown_integration_health_check(self):
        proc = self._run("integrations", "test", "NOPE")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown specialist", proc.stdout + proc.stderr)

    def test_unknown_integration_detect(self):
        proc = self._run("integrations", "detect", "--name", "NOPE")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown specialist", proc.stdout + proc.stderr)

    def test_unknown_integration_capabilities(self):
        proc = self._run("integrations", "capabilities", "NOPE")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown specialist", proc.stdout + proc.stderr)

    def test_scope_mismatch_refused(self):
        proc = self._run(
            "assessment",
            "run",
            "10.9.9.9",
            "--profile",
            "methodology",
            "--authorization",
            "X",
            "--allow",
            "127.0.0.1",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not in the authorized allow-list", proc.stdout + proc.stderr)


class AuditChainTests(unittest.TestCase):
    def test_hash_chain_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            assessment = Assessment.create(
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
                profile="methodology",
            )
            store.create_assessment(assessment)
            log = store.audit(assessment.assessment_id)
            log.write("test.one", value=1)
            log.write("test.two", value=2)
            result = log.verify()
            self.assertTrue(result["ok"], result)
            self.assertGreaterEqual(result["hashed"], 3)

            path = log.path
            lines = path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["event"] = "assessment.forged"
            lines[0] = json.dumps(tampered)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = log.verify()
            self.assertFalse(result["ok"])
            self.assertTrue(result["errors"])


class TriageSarifHtmlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AssessmentStore(Path(self.tmp.name))
        registry = IntegrationRegistry(
            store=self.store, adapters={"ATHENA": FakeAthena(store=self.store)}
        )
        self.orchestrator = Orchestrator(
            store=self.store, registry=registry, policies=load_policies()
        )
        self.assessment = self.orchestrator.run(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["ATHENA"],
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_triage_updates_status_audits_and_rebuilds_reports(self):
        finding = self.store.load_findings(self.assessment.assessment_id)[0]
        updated = self.orchestrator.triage_finding(
            self.assessment.assessment_id,
            finding.finding_id,
            "false_positive",
            note="banner only",
            triaged_by="tester",
        )
        self.assertEqual(updated.verification_status, VerificationStatus.FALSE_POSITIVE)
        self.assertEqual(updated.triage_note, "banner only")
        events = [
            record["event"]
            for record in self.store.audit(self.assessment.assessment_id).read(limit=0)
        ]
        self.assertIn("finding.triaged", events)
        sarif_path = (
            self.store.assessment_dir(self.assessment.assessment_id)
            / "reports"
            / "report.sarif"
        )
        self.assertTrue(sarif_path.exists())
        payload = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], "2.1.0")

    def test_triage_invalid_status_refused(self):
        finding = self.store.load_findings(self.assessment.assessment_id)[0]
        with self.assertRaises(ValueError):
            self.orchestrator.triage_finding(
                self.assessment.assessment_id, finding.finding_id, "bogus"
            )

    def test_sarif_and_html_builders(self):
        findings = self.store.load_findings(self.assessment.assessment_id)
        sarif = build_sarif(assessment=self.assessment, findings=findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "warning")

        payload = build_payload(
            assessment=self.assessment,
            findings=findings,
            tasks=self.store.list_tasks(self.assessment.assessment_id),
            executions=[],
            evidence=[],
            methodology=None,
            correlation_groups=[],
            audit_records=[],
        )
        html = build_html(payload)
        self.assertIn("<table", html)
        self.assertIn("Fake issue", html)
        self.assertIn("not</strong> proof", html)

    def test_compare_findings_added_resolved_present(self):
        def finding(title):
            return FakeAthena().make_finding(
                make_task("ATHENA", "methodology", Target(TargetType.DOMAIN, "example.com")),
                title=title,
                affected_asset="example.com",
            )

        diff = compare_findings(
            [finding("Old issue"), finding("Shared issue")],
            [finding("Shared issue"), finding("New issue")],
        )
        self.assertEqual([f["title"] for f in diff["added"]], ["New issue"])
        self.assertEqual([f["title"] for f in diff["resolved"]], ["Old issue"])
        self.assertEqual([f["title"] for f in diff["still_present"]], ["Shared issue"])


class PruneTests(unittest.TestCase):
    def test_prune_keeps_newest_finished_and_skips_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))

            def make(status, stamp):
                item = Assessment.create(
                    target=Target(TargetType.IP, "127.0.0.1"),
                    scope=scope_for("127.0.0.1"),
                    profile="methodology",
                )
                item.status = status
                item.created_at = stamp
                # assessment_id randomness would reorder list_assessments' dir
                # scan; created_at is the sort key used by prune.
                store.create_assessment(item)
                return item

            old = make("completed", "2026-01-01T00:00:00Z")
            mid = make("completed", "2026-01-02T00:00:00Z")
            new = make("completed", "2026-01-03T00:00:00Z")
            running = make("running", "2025-01-01T00:00:00Z")

            dry = store.prune_assessments(keep=1, dry_run=True)
            self.assertEqual([i.assessment_id for i in dry], [old.assessment_id, mid.assessment_id])
            self.assertTrue(store.assessment_dir(old.assessment_id).exists())

            pruned = store.prune_assessments(keep=1)
            self.assertEqual(len(pruned), 2)
            self.assertFalse(store.assessment_dir(old.assessment_id).exists())
            self.assertTrue(store.assessment_dir(new.assessment_id).exists())
            self.assertTrue(store.assessment_dir(running.assessment_id).exists())


class AdapterDepthTests(unittest.TestCase):
    def test_vigil_template_hashes_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            templates_dir = Path(tmp) / "templates"
            templates_dir.mkdir()
            template = templates_dir / "tech.yaml"
            template.write_text("id: tech-detect\n", encoding="utf-8")

            def runner(argv, timeout, cwd, env):
                output = Path(argv[argv.index("-o") + 1])
                output.write_text('{"template-id":"t1","host":"127.0.0.1"}\n', encoding="utf-8")
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = VigilIntegration(
                {
                    "binary": sys.executable,
                    "timeout_seconds": 60,
                    "templates_dir": str(templates_dir),
                    "profiles": {"custom": {"templates": ["tech.yaml"]}},
                },
                store=store,
                runner=runner,
            )
            task = make_task(
                "VIGIL",
                "template_scan",
                Target(TargetType.IP, "127.0.0.1"),
                settings={"profile": "custom"},
                risk=RiskLevel.ACTIVE,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed")
            hashes = result.metadata["command"]["template_hashes"]
            self.assertEqual(hashes["tech.yaml"], sha256_file(template))

    def test_hermes_scan_profile_rejected_and_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            home = Path(tmp) / "spiderfoot"
            home.mkdir()
            (home / "sf.py").write_text("# stub\n", encoding="utf-8")

            def runner(argv, timeout, cwd, env):
                self.assertIn("-u", argv)
                self.assertEqual(argv[argv.index("-u") + 1], "passive")
                return ProcessOutcome(argv=argv, exit_code=0, stdout="[]", stderr="")

            adapter = HermesIntegration(
                {
                    "home": str(home),
                    "python": sys.executable,
                    "passive_modules": ["sfp_dnsresolve"],
                    "active_modules": [],
                    "third_party_modules": [],
                },
                store=store,
                runner=runner,
            )
            task = make_task(
                "HERMES", "passive_intel", Target(TargetType.DOMAIN, "example.com"),
                settings={"scan_profile": "passive"},
            )
            self.assertEqual(adapter.execute(task).status, "completed")

            bad = make_task(
                "HERMES", "passive_intel", Target(TargetType.DOMAIN, "example.com"),
                settings={"scan_profile": "everything-ever"},
            )
            adapter._runner = None
            adapter._runner = runner
            bad.settings = {"scan_profile": "everything-ever"}
            # make_task ids repeat by design; the refusal happens before any run.
            result = adapter.execute(bad)
            self.assertEqual(result.status, "blocked")
            self.assertIn("scan_profile", result.summary)

    def test_echo_print_all_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            seen = {}

            def runner(argv, timeout, cwd, env):
                seen["argv"] = list(argv)
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = EchoIntegration(
                {"binary": sys.executable, "timeout_seconds": 60},
                store=store,
                runner=runner,
            )
            task = make_task(
                "ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"),
                settings={"print_all": True},
            )
            adapter.execute(task)
            self.assertIn("--print-all", seen["argv"])

    def test_echo_no_txt_flag_default_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            seen = {}

            def runner(argv, timeout, cwd, env):
                seen["argv"] = list(argv)
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = EchoIntegration(
                {"binary": sys.executable, "timeout_seconds": 60},
                store=store,
                runner=runner,
            )
            task = make_task(
                "ECHO", "username_lookup", Target(TargetType.USERNAME, "alice"),
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed")
            self.assertIn("--no-txt", seen["argv"])
            self.assertTrue(result.metadata["command"]["no_txt"])

    def test_vigil_unsigned_javascript_template_blocked_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            templates_dir = Path(tmp) / "templates"
            templates_dir.mkdir()
            (templates_dir / "js.yaml").write_text(
                "id: js-test\njavascript:\n  - code: |\n      x\n", encoding="utf-8"
            )

            def runner(argv, timeout, cwd, env):
                raise AssertionError("nuclei must not run for unsigned js templates")

            adapter = VigilIntegration(
                {
                    "binary": sys.executable,
                    "timeout_seconds": 60,
                    "templates_dir": str(templates_dir),
                    "profiles": {"custom": {"templates": ["js.yaml"]}},
                },
                store=store,
                runner=runner,
            )
            task = make_task(
                "VIGIL",
                "template_scan",
                Target(TargetType.IP, "127.0.0.1"),
                settings={"profile": "custom"},
                risk=RiskLevel.ACTIVE,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "blocked")
            self.assertIn("unsigned", result.summary.lower())

    def test_vigil_unsigned_allowed_when_explicitly_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            templates_dir = Path(tmp) / "templates"
            templates_dir.mkdir()
            (templates_dir / "js.yaml").write_text(
                "id: js-test\njavascript:\n  - code: |\n      x\n", encoding="utf-8"
            )
            seen = {}

            def runner(argv, timeout, cwd, env):
                seen["argv"] = list(argv)
                Path(argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = VigilIntegration(
                {
                    "binary": sys.executable,
                    "timeout_seconds": 60,
                    "templates_dir": str(templates_dir),
                    "profiles": {"custom": {"templates": ["js.yaml"]}},
                    "require_signed_templates": False,
                },
                store=store,
                runner=runner,
            )
            task = make_task(
                "VIGIL",
                "template_scan",
                Target(TargetType.IP, "127.0.0.1"),
                settings={"profile": "custom"},
                risk=RiskLevel.ACTIVE,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed")
            self.assertNotIn("-dut", seen["argv"])
            self.assertFalse(result.metadata["command"]["require_signed_templates"])

    def test_vanguard_instruction_file_and_target_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            seen = {}

            def runner(argv, timeout, cwd, env):
                seen["argv"] = list(argv)
                runs = Path(cwd) / "strix_runs" / "run99"
                runs.mkdir(parents=True)
                (runs / "vulnerabilities.json").write_text("[]", encoding="utf-8")
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = VanguardIntegration(
                {"binary": sys.executable, "timeout_seconds": 300},
                store=store,
                runner=runner,
            )
            adapter.detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stub"}
            adapter._instruction_file_supported = True
            task = make_task(
                "VANGUARD", "app_assessment", Target(TargetType.URL, "http://127.0.0.1"),
                settings={"target_list": ["http://127.0.0.1", "http://127.0.0.1/admin"]},
                risk=RiskLevel.ACTIVE,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed")
            self.assertIn("--target-list", seen["argv"])
            self.assertIn("--instruction-file", seen["argv"])
            self.assertIsNotNone(result.metadata["command"]["instruction_file"])
            self.assertEqual(
                result.metadata["command"]["extra_targets"],
                ["http://127.0.0.1", "http://127.0.0.1/admin"],
            )
            self.assertEqual(
                result.metadata["command"]["strix_view_command"], "strix view run99"
            )

    def test_vanguard_resume_and_spent_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            seen = {}

            def runner(argv, timeout, cwd, env):
                seen["argv"] = list(argv)
                runs = Path(cwd) / "strix_runs" / "run42"
                runs.mkdir(parents=True)
                (runs / "vulnerabilities.json").write_text("[]", encoding="utf-8")
                (runs / "run.json").write_text(
                    json.dumps({"usage": {"total_cost_usd": 1.25}}), encoding="utf-8"
                )
                return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

            adapter = VanguardIntegration(
                {"binary": sys.executable, "timeout_seconds": 300},
                store=store,
                runner=runner,
            )
            adapter.detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stub"}
            task = make_task(
                "VANGUARD", "app_assessment", Target(TargetType.URL, "http://127.0.0.1"),
                settings={"resume_run": "run42"},
                risk=RiskLevel.ACTIVE,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed")
            self.assertIn("--resume", seen["argv"])
            self.assertNotIn("--target", seen["argv"])
            self.assertEqual(result.metadata["spent_budget_usd"], 1.25)
            self.assertEqual(result.metadata["resume_run"], "run42")


class CancelProcessTests(unittest.TestCase):
    def test_cancel_kills_running_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            adapter = FakeAthena(store=store)
            argv = [
                sys.executable,
                "-c",
                "import time; time.sleep(30)",
            ]
            outcome_box = {}

            def target():
                outcome_box["outcome"] = adapter.run_process(
                    argv, timeout=30, execution_id="tsk_cancel01"
                )

            thread = __import__("threading").Thread(target=target)
            thread.start()
            __import__("time").sleep(0.7)
            self.assertTrue(adapter.cancel("tsk_cancel01"))
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
            self.assertTrue(outcome_box["outcome"].cancelled)


class UpgradeCliTests(unittest.TestCase):
    def _run(self, *args: str, env=None):
        merged = dict(os.environ)
        if env:
            merged.update(env)
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env=merged,
        )

    def _seed(self, data_dir: str) -> str:
        """Create a real assessment in ``data_dir/evidence`` for CLI tests.

        The CLI resolves its store through ``ARGUS_DATA_DIR`` so these tests do
        not depend on whatever evidence happens to exist on the developer host.
        """
        store = AssessmentStore(Path(data_dir) / "evidence")
        registry = IntegrationRegistry(
            store=store, adapters={"ATHENA": FakeAthena(store=store)}
        )
        orchestrator = Orchestrator(
            store=store, registry=registry, policies=load_policies()
        )
        assessment = orchestrator.run(
            target=Target(TargetType.IP, "127.0.0.1"),
            scope=scope_for("127.0.0.1"),
            profile="custom",
            specialists=["ATHENA"],
        )
        return assessment.assessment_id

    def test_report_sarif_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            assessment_id = self._seed(tmp)
            for fmt in ("sarif", "html"):
                out = Path(tmp) / f"report.{fmt}"
                proc = self._run(
                    "assessment",
                    "report",
                    assessment_id,
                    "--format",
                    fmt,
                    "--out",
                    str(out),
                    env={"ARGUS_DATA_DIR": tmp},
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                text = out.read_text(encoding="utf-8")
                if fmt == "sarif":
                    self.assertEqual(json.loads(text)["version"], "2.1.0")
                else:
                    self.assertIn("<table", text)

    def test_audit_verify_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            assessment_id = self._seed(tmp)
            proc = self._run(
                "assessment",
                "audit",
                assessment_id,
                "--verify",
                "--json",
                env={"ARGUS_DATA_DIR": tmp},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["assessment_id"], assessment_id)

    def test_triage_cli(self):
        # Exercise the real CLI handler against a temp store (the repo's
        # latest real assessment has no findings to triage).
        import argparse
        import io
        from contextlib import redirect_stdout

        from argus.integrations.cli import cmd_assessment_triage

        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp))
            registry = IntegrationRegistry(
                store=store, adapters={"ATHENA": FakeAthena(store=store)}
            )
            orchestrator = Orchestrator(
                store=store, registry=registry, policies=load_policies()
            )
            assessment = orchestrator.run(
                target=Target(TargetType.IP, "127.0.0.1"),
                scope=scope_for("127.0.0.1"),
                profile="custom",
                specialists=["ATHENA"],
            )
            finding = store.load_findings(assessment.assessment_id)[0]
            import argus.integrations.cli as cli_module

            original_store = cli_module.AssessmentStore
            cli_module.AssessmentStore = lambda: store
            try:
                args = argparse.Namespace(
                    assessment_id=assessment.assessment_id,
                    finding_id=finding.finding_id,
                    status="confirmed",
                    note="cli test",
                    by="tester",
                    json=False,
                )
                buffer = io.StringIO()
                with redirect_stdout(buffer):
                    code = cmd_assessment_triage(args)
            finally:
                cli_module.AssessmentStore = original_store
            self.assertEqual(code, 0)
            self.assertIn("triaged", buffer.getvalue().lower())
            updated = store.get_finding(assessment.assessment_id, finding.finding_id)
            self.assertEqual(updated.verification_status, VerificationStatus.CONFIRMED)

    def test_prune_requires_yes(self):
        proc = self._run("assessment", "prune", "--keep", "1")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refused", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
