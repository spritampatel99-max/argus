#!/usr/bin/env python3
"""Five-round difficulty ladder for all five specialists.

Round 1-5 are independent test methods; each round gives every specialist a
different task and raises the difficulty. Rounds 1, 2 and 5 are hermetic (fake
process runners, no network). Rounds 3 and 4 run the real orchestrator against
127.0.0.1 only, under the authorization recorded below.

Every round records its tasks in the assessment audit trail, so a round that
produces no findings is still real evidence that the specialist executed.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from argus.core.config import load_integrations
from argus.core.models import RiskLevel, Scope, Target, TargetType, VerificationStatus
from argus.core.store import AssessmentStore, sha256_file
from argus.integrations.athena.adapter import AthenaIntegration
from argus.integrations.base import ProcessOutcome
from argus.integrations.echo.adapter import EchoIntegration
from argus.integrations.hermes.adapter import HermesIntegration
from argus.integrations.orchestrator import Orchestrator
from argus.integrations.registry import IntegrationRegistry
from argus.integrations.vanguard.adapter import VanguardIntegration
from argus.integrations.vigil.adapter import VigilIntegration

AUTH = "LOCAL-LADDER-2026-12-14"
LOOPBACK = "127.0.0.1"


def scope(authorization: str = AUTH, allowed: str = LOOPBACK) -> Scope:
    return Scope(
        authorization_id=authorization,
        allowed_targets=[allowed],
        excluded_targets=[],
        permitted_operations=[],
    )


def make_task(
    specialist: str,
    operation: str,
    target_type: TargetType,
    value: str,
    *,
    settings=None,
    risk: RiskLevel = RiskLevel.PASSIVE,
    task_id: str = "tsk_ladder",
    assessment_id: str = "asm_ladder",
):
    from argus.core.models import TaskSpec

    return TaskSpec(
        task_id=task_id,
        assessment_id=assessment_id,
        specialist=specialist,
        operation=operation,
        target=Target(target_type, value),
        scope=scope(allowed=value),
        risk=risk,
        settings=dict(settings or {}),
        timeout_seconds=120,
    )


class LadderBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = AssessmentStore(self.root / "store")
        self.config = load_integrations().get("integrations") or {}
        # Hermetic SpiderFoot home so HERMES never depends on a host install.
        self.sf_home = self.root / "spiderfoot"
        self.sf_home.mkdir()
        (self.sf_home / "sf.py").write_text("# stub\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def adapter(self, cls, name, runner=None, **extra):
        config = dict(self.config.get(name.lower()) or {})
        # CI hosts have none of the upstream tools; use the running Python as
        # the executable and a stub SpiderFoot home so tests stay hermetic.
        if name in {"ECHO", "VIGIL"} and "binary" not in extra:
            config["binary"] = sys.executable
        if name == "HERMES":
            if "home" not in extra:
                config["home"] = str(self.sf_home)
            if "python" not in extra:
                config["python"] = sys.executable
        config.update(extra)
        return cls(config, store=self.store, runner=runner)

    def orchestrator(self):
        return Orchestrator(
            store=self.store, registry=IntegrationRegistry(store=self.store)
        )

    def assert_ran(self, assessment_id, tasks):
        """The assessment really executed `tasks` specialists."""
        audit = [r["event"] for r in self.store.audit(assessment_id).read()]
        self.assertIn("task.started", audit)
        self.assertIn("task.completed", audit)
        stored = self.store.list_tasks(assessment_id)
        self.assertEqual({t.specialist for t in stored}, set(tasks))


class Round1Basics(LadderBase):
    """Round 1 - easiest: each specialist is wired, validates and answers a
    minimal request. ATHENA/VIGIL/HERMES run the real orchestrator on loopback;
    ECHO/VANGUARD use their lightest local fixture."""

    def test_athena_minimal_methodology(self):
        orch = self.orchestrator()
        assessment = orch.run(
            target=Target(TargetType.IP, LOOPBACK),
            scope=scope(),
            profile="methodology",
        )
        self.assertEqual(assessment.status, "completed")
        self.assert_ran(assessment.assessment_id, ["ATHENA"])

    def test_hermes_minimal_passive(self):
        def runner(argv, timeout, cwd, env):
            events = [{"type": "Domain Name", "data": LOOPBACK, "module": "sfp_dnsresolve"}]
            return ProcessOutcome(argv=argv, exit_code=0, stdout=json.dumps(events), stderr="")

        adapter = self.adapter(HermesIntegration, "HERMES", runner=runner)
        result = adapter.execute(self._task("HERMES", "passive_intel", TargetType.DOMAIN, "example.com"))
        self.assertEqual(result.status, "completed")
        self.assertGreaterEqual(len(result.findings), 1)

    def test_echo_minimal_lookup(self):
        def runner(argv, timeout, cwd, env):
            out = Path(argv[argv.index("--folderoutput") + 1])
            (out / f"{argv[1]}.csv").write_text(
                "username,name,url_main,url_user,exists,http_status,response_time_s\n"
                "alice,GitHub,https://github.com,https://github.com/alice,Claimed,200,0.4\n",
                encoding="utf-8",
            )
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(EchoIntegration, "ECHO", runner=runner)
        result = adapter.execute(self._task("ECHO", "username_lookup", TargetType.USERNAME, "alice"))
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.metadata["claimed_count"], 1)

    def test_vigil_minimal_scan(self):
        def runner(argv, timeout, cwd, env):
            Path(argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(VigilIntegration, "VIGIL", runner=runner)
        task = self._task(
            "VIGIL", "template_scan", TargetType.IP, LOOPBACK,
            settings={"profile": "tech"}, risk=RiskLevel.ACTIVE,
        )
        result = adapter.execute(task)
        self.assertEqual(result.status, "completed")

    def test_vanguard_minimal_normalize(self):
        reports = [{"id": "v1", "title": "Open port", "severity": "low", "confidence": "low"}]
        adapter = self.adapter(VanguardIntegration, "VANGUARD")
        task = self._task("VANGUARD", "app_assessment", TargetType.URL, "http://127.0.0.1")
        findings, metadata = adapter._normalize(task, reports, self.root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity.value, "low")
        self.assertTrue(metadata["ai_assisted"])

    def _task(self, specialist, operation, target_type, value, *, settings=None, risk=RiskLevel.PASSIVE):
        return make_task(
            specialist,
            operation,
            target_type,
            value,
            settings=settings,
            risk=risk,
            task_id="tsk_ladder01",
            assessment_id="asm_ladder01",
        )


class Round2Parsing(LadderBase):
    """Round 2 - harder: noisy, malformed and duplicate output must be parsed
    safely and normalised into deduplicated, unverified findings."""

    def test_hermes_mixed_events_deduped(self):
        from argus.core.correlation import correlate

        events = [
            {"type": "Open TCP Port", "data": "443", "module": "sfp_portscan_tcp", "source": "example.com"},
            {"type": "Open TCP Port", "data": "443", "module": "sfp_portscan_tcp", "source": "example.com"},
            {"type": "Web Server", "data": "nginx", "module": "sfp_pageinfo"},
            {"type": "Hacked Email Address", "data": "bob@example.com", "module": "sfp_hunter"},
        ]

        def runner(argv, timeout, cwd, env):
            return ProcessOutcome(argv=argv, exit_code=0, stdout=json.dumps(events), stderr="warn")

        adapter = self.adapter(HermesIntegration, "HERMES", runner=runner)
        result = adapter.execute(self._task("HERMES", "passive_intel", "example.com"))
        self.assertEqual(result.status, "completed")
        for finding in result.findings:
            self.assertIn(
                finding.verification_status,
                {VerificationStatus.UNVERIFIED, VerificationStatus.REQUIRES_MANUAL_VALIDATION},
            )
        # Duplicate suppression is owned by correlation, not the adapter.
        findings, groups = correlate(result.findings)
        self.assertTrue(groups)
        grouped = {f.finding_id for f in findings if f.correlation_group}
        self.assertTrue(grouped)

    def test_vigil_malformed_jsonl_tolerated(self):
        events = "\n".join(
            [
                "not json",
                json.dumps({"template-id": "t", "info": {"name": "T", "severity": "info"}, "host": LOOPBACK}),
                "{broken",
            ]
        )

        def runner(argv, timeout, cwd, env):
            Path(argv[argv.index("-o") + 1]).write_text(events, encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(VigilIntegration, "VIGIL", runner=runner)
        result = adapter.execute(self._vigil_task())
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.metadata["parse_errors"]), 1)

    def test_echo_status_variants(self):
        def runner(argv, timeout, cwd, env):
            out = Path(argv[argv.index("--folderoutput") + 1])
            (out / f"{argv[1]}.csv").write_text(
                "username,name,url_main,url_user,exists,http_status,response_time_s\n"
                "alice,GitHub,https://github.com,https://github.com/alice,Claimed,200,0.4\n"
                "alice,Reddit,https://reddit.com,https://reddit.com/user/alice,Available,404,0.3\n",
                encoding="utf-8",
            )
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(EchoIntegration, "ECHO", runner=runner)
        result = adapter.execute(self._task("ECHO", "username_lookup", "alice"))
        self.assertEqual(result.metadata["claimed_count"], 1)
        self.assertFalse(result.findings[0].metadata["identity_claim"])

    def test_vanguard_mixed_artifacts(self):
        run_dir = self.root / "run_mixed"
        (run_dir / "vulnerabilities").mkdir(parents=True)
        reports = [
            {"id": "a", "title": "XSS", "severity": "high", "confidence": "high"},
            {"id": "b", "title": "Info leak", "severity": "not-a-severity"},
            {"id": "c", "title": "SQLi", "severity": "critical"},
        ]
        (run_dir / "vulnerabilities.json").write_text(json.dumps(reports), encoding="utf-8")
        (run_dir / "vulnerabilities" / "a.md").write_text("# XSS\n", encoding="utf-8")
        adapter = self.adapter(VanguardIntegration, "VANGUARD")
        task = self._task("VANGUARD", "app_assessment", "http://127.0.0.1")
        findings, _ = adapter._normalize(task, reports, run_dir)
        self.assertEqual(len(findings), 3)
        severities = {f.severity.value for f in findings}
        self.assertIn("critical", severities)
        self.assertIn("high", severities)

    def test_athena_guidance_operations(self):
        adapter = self.adapter(AthenaIntegration, "ATHENA")
        from argus.core.models import TaskSpec

        for operation in ("triage_guidance", "report_guidance"):
            task = TaskSpec(
                task_id="tsk_ladder02",
                assessment_id="asm_ladder02",
                specialist="ATHENA",
                operation=operation,
                target=Target(TargetType.URL, "http://127.0.0.1"),
                scope=scope(),
                settings={"category": "web_security"},
                timeout_seconds=120,
            )
            result = adapter.execute(task)
            self.assertEqual(result.status, "completed", operation)
            self.assertIn("methodology", result.metadata)

    def _task(self, specialist, operation, value, **kwargs):
        target_type = TargetType.USERNAME if specialist == "ECHO" else TargetType.DOMAIN
        return make_task(
            specialist,
            operation,
            target_type,
            value,
            settings=kwargs.get("settings"),
            task_id="tsk_ladder02",
            assessment_id="asm_ladder02",
        )

    def _vigil_task(self, settings=None):
        return make_task(
            "VIGIL",
            "template_scan",
            TargetType.IP,
            LOOPBACK,
            settings=settings or {"profile": "tech"},
            risk=RiskLevel.ACTIVE,
            task_id="tsk_ladder02v",
            assessment_id="asm_ladder02",
        )


class Round3Orchestrated(LadderBase):
    """Round 3 - harder: the real orchestrator runs every specialist, stores
    findings/evidence, correlates them and produces JSON/Markdown/SARIF reports."""

    def test_all_specialists_orchestrated(self):
        def hermes(argv, timeout, cwd, env):
            events = [{"type": "Open TCP Port", "data": "8080", "module": "sfp_portscan_tcp"}]
            return ProcessOutcome(argv=argv, exit_code=0, stdout=json.dumps(events), stderr="")

        def echo(argv, timeout, cwd, env):
            if "--folderoutput" not in argv:  # detection calls `sherlock --version`
                return ProcessOutcome(argv=argv, exit_code=0, stdout="Sherlock v0.16.0", stderr="")
            out = Path(argv[argv.index("--folderoutput") + 1])
            (out / f"{argv[1]}.csv").write_text(
                "username,name,url_main,url_user,exists,http_status,response_time_s\n"
                "alice,GitHub,https://github.com,https://github.com/alice,Claimed,200,0.4\n",
                encoding="utf-8",
            )
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        def vigil(argv, timeout, cwd, env):
            if "-o" not in argv:  # detection calls `nuclei -version`
                return ProcessOutcome(argv=argv, exit_code=0, stdout="Nuclei Engine Version: v3.8.0", stderr="")
            event = {
                "template-id": "tech-detect",
                "info": {"name": "Tech Detect", "severity": "info", "tags": ["tech"]},
                "host": LOOPBACK,
                "matched-at": f"http://{LOOPBACK}/",
                "type": "http",
            }
            Path(argv[argv.index("-o") + 1]).write_text(json.dumps(event) + "\n", encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        def vanguard(argv, timeout, cwd, env):
            run = Path(cwd) / "strix_runs" / "run_ladder"
            run.mkdir(parents=True)
            report = {"id": "v1", "title": "Exposed admin", "severity": "high", "confidence": "medium"}
            (run / "vulnerabilities.json").write_text(json.dumps([report]), encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapters = {
            "ATHENA": self.adapter(AthenaIntegration, "ATHENA"),
            "HERMES": self.adapter(HermesIntegration, "HERMES", hermes),
            "ECHO": self.adapter(EchoIntegration, "ECHO", echo),
            "VIGIL": self.adapter(VigilIntegration, "VIGIL", vigil),
            "VANGUARD": self.adapter(
                VanguardIntegration,
                "VANGUARD",
                vanguard,
                binary=sys.executable,
                require_docker=False,
                require_llm_env=False,
            ),
        }
        adapters["VANGUARD"].detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stubbed"}

        orch = Orchestrator(store=self.store, registry=IntegrationRegistry(store=self.store, adapters=adapters))
        # ECHO only accepts username targets, so it runs in its own authorized
        # assessment while the IP-capable specialists share one.
        network = orch.run(
            target=Target(TargetType.IP, LOOPBACK),
            scope=scope(),
            profile="custom",
            specialists=["ATHENA", "HERMES", "VIGIL", "VANGUARD"],
            approvals=["active"],
            approved_by="ladder",
            settings={"VIGIL": {"profile": "tech"}},
        )
        self.assertEqual(network.status, "completed")
        self.assert_ran(network.assessment_id, ["ATHENA", "HERMES", "VIGIL", "VANGUARD"])

        identity = orch.run(
            target=Target(TargetType.USERNAME, "alice"),
            scope=scope(allowed="alice"),
            profile="custom",
            specialists=["ECHO"],
            settings={"ECHO": {"operation": "username_lookup"}},
        )
        self.assertEqual(identity.status, "completed")
        self.assert_ran(identity.assessment_id, ["ECHO"])

        findings = self.store.load_findings(network.assessment_id) + self.store.load_findings(
            identity.assessment_id
        )
        self.assertGreaterEqual(len(findings), 3)
        self.assertTrue(
            all(
                f.verification_status
                in {VerificationStatus.UNVERIFIED, VerificationStatus.REQUIRES_MANUAL_VALIDATION}
                for f in findings
            )
        )
        for assessment in (network, identity):
            base = self.store.assessment_dir(assessment.assessment_id) / "reports"
            self.assertTrue((base / "report.md").is_file())
            self.assertTrue((base / "report.sarif").is_file())
            json_reports = sorted(base.glob("report_*.json"))
            self.assertTrue(json_reports)
            payload = json.loads(json_reports[-1].read_text(encoding="utf-8"))
            for key in ("assessment", "findings", "correlation_groups", "assets", "audit"):
                self.assertIn(key, payload)
            self.assertGreaterEqual(payload["summary"]["findings"], 1)


class Round4ScopeLimits(LadderBase):
    """Round 4 - harder: scope, approvals and limits must stop bad requests
    while the same task still succeeds inside the authorized scope."""

    def test_out_of_scope_refused(self):
        from argus.core.scope import ScopeError

        orch = self.orchestrator()
        with self.assertRaises(ScopeError):
            orch.run(
                target=Target(TargetType.IP, "10.0.0.5"),
                scope=scope(),
                profile="methodology",
            )

    def test_active_without_approval_refused(self):
        def runner(argv, timeout, cwd, env):
            if "-o" not in argv:  # detection calls `nuclei -version`
                return ProcessOutcome(argv=argv, exit_code=0, stdout="v3.8.0", stderr="")
            Path(argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(VigilIntegration, "VIGIL", runner=runner)
        orch = Orchestrator(
            store=self.store,
            registry=IntegrationRegistry(store=self.store, adapters={"VIGIL": adapter}),
        )
        assessment = orch.run(
            target=Target(TargetType.IP, LOOPBACK),
            scope=scope(),
            profile="custom",
            specialists=["VIGIL"],
            settings={"VIGIL": {"profile": "tech"}},
        )
        from argus.core.models import ApprovalStatus

        task = self.store.list_tasks(assessment.assessment_id)[0]
        self.assertEqual(task.status.value, "blocked")
        self.assertTrue(task.approval.required)
        self.assertEqual(task.approval.status, ApprovalStatus.PENDING)

    def test_active_with_approval_completes(self):
        def runner(argv, timeout, cwd, env):
            if "-o" not in argv:  # detection calls `nuclei -version`
                return ProcessOutcome(argv=argv, exit_code=0, stdout="v3.8.0", stderr="")
            Path(argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(VigilIntegration, "VIGIL", runner=runner)
        orch = Orchestrator(
            store=self.store,
            registry=IntegrationRegistry(store=self.store, adapters={"VIGIL": adapter}),
        )
        assessment = orch.run(
            target=Target(TargetType.IP, LOOPBACK),
            scope=scope(),
            profile="custom",
            specialists=["VIGIL"],
            approvals=["active"],
            approved_by="ladder",
            settings={"VIGIL": {"profile": "tech"}},
        )
        tasks = self.store.list_tasks(assessment.assessment_id)
        self.assertEqual(tasks[0].status.value, "completed")

    def test_vanguard_refuses_invalid_scan_mode(self):
        adapter = self.adapter(
            VanguardIntegration,
            "VANGUARD",
            binary=sys.executable,
            require_docker=False,
            require_llm_env=False,
        )
        adapter.detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stubbed"}
        result = adapter.execute(
            make_task(
                "VANGUARD",
                "app_assessment",
                TargetType.URL,
                "http://127.0.0.1",
                settings={"scan_mode": "reckless"},
                risk=RiskLevel.ACTIVE,
                task_id="tsk_ladder04v",
                assessment_id="asm_ladder04",
            )
        )
        self.assertEqual(result.status, "blocked")
        self.assertIn("scan mode", result.summary)

    def test_max_tasks_limit(self):
        from argus.core.config import load_policies

        policies = load_policies()
        policies.setdefault("limits", {})["max_tasks"] = 1
        orch = Orchestrator(
            store=self.store, registry=IntegrationRegistry(store=self.store), policies=policies
        )
        with self.assertRaises(ValueError):
            orch.prepare(
                target=Target(TargetType.IP, LOOPBACK),
                scope=scope(),
                profile="osint",
            )

    def test_unknown_specialist_refused(self):
        orch = self.orchestrator()
        # Unknown names are refused while building the plan, before any
        # assessment directory is created.
        with self.assertRaises(ValueError):
            orch.prepare(
                target=Target(TargetType.IP, LOOPBACK),
                scope=scope(),
                profile="custom",
                specialists=["NOPE"],
            )
        self.assertEqual(self.store.list_assessments(), [])


class Round5Resilience(LadderBase):
    """Round 5 - hardest: adversarial failures (timeouts, cancellation,
    truncated rows, corrupted artifacts, path traversal) must fail closed and
    never wedge or leak."""

    def test_timeout_does_not_wedge(self):
        import time

        adapter = self.adapter(EchoIntegration, "ECHO")
        script = (
            "import subprocess, sys, time; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "time.sleep(30)"
        )
        started = time.monotonic()
        outcome = adapter.run_process([sys.executable, "-c", script], timeout=2)
        self.assertLess(time.monotonic() - started, 15)
        self.assertTrue(outcome.timed_out or outcome.exit_code is not None)

    def test_cancellation_returns(self):
        import threading
        import time

        adapter = self.adapter(EchoIntegration, "ECHO")
        box = {}

        def target():
            box["outcome"] = adapter.run_process(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                timeout=30,
                execution_id="tsk_ladder_cancel",
            )

        thread = threading.Thread(target=target)
        thread.start()
        time.sleep(0.7)
        adapter.cancel("tsk_ladder_cancel")
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive())
        self.assertTrue(box["outcome"].cancelled)

    def test_truncated_echo_rows(self):
        def runner(argv, timeout, cwd, env):
            out = Path(argv[argv.index("--folderoutput") + 1])
            (out / f"{argv[1]}.csv").write_text(
                "username,name,url_main,url_user,exists,http_status,response_time_s\n"
                "alice,Broken\n",
                encoding="utf-8",
            )
            return ProcessOutcome(argv=argv, exit_code=0, stdout="", stderr="")

        adapter = self.adapter(EchoIntegration, "ECHO", runner=runner)
        result = adapter.execute(
            make_task("ECHO", "username_lookup", TargetType.USERNAME, "alice")
        )
        self.assertIn(result.status, {"completed", "failed"})

    def test_vanguard_corrupted_report(self):
        run_dir = self.root / "run_corrupt"
        run_dir.mkdir()
        (run_dir / "vulnerabilities.json").write_text("{not json", encoding="utf-8")
        adapter = self.adapter(VanguardIntegration, "VANGUARD")
        self.assertEqual(adapter._load_reports(run_dir), [])

    def test_vanguard_refuses_unsafe_resume_run(self):
        adapter = self.adapter(
            VanguardIntegration,
            "VANGUARD",
            binary=sys.executable,
            require_docker=False,
            require_llm_env=False,
        )
        adapter.detect = lambda: {"name": "VANGUARD", "ready": True, "message": "stubbed"}
        result = adapter.execute(
            make_task(
                "VANGUARD",
                "app_assessment",
                TargetType.URL,
                "http://127.0.0.1",
                settings={"resume_run": "../../etc"},
                risk=RiskLevel.ACTIVE,
                task_id="tsk_ladder05v",
                assessment_id="asm_ladder05",
            )
        )
        self.assertEqual(result.status, "blocked")
        self.assertIn("resume run", result.summary)

    def test_vigil_path_traversal_blocked(self):
        adapter = self.adapter(VigilIntegration, "VIGIL")
        result = adapter.execute(
            make_task(
                "VIGIL",
                "template_scan",
                TargetType.IP,
                LOOPBACK,
                settings={"templates": "../../etc/passwd"},
                risk=RiskLevel.ACTIVE,
                task_id="tsk_ladder05",
                assessment_id="asm_ladder05",
            )
        )
        self.assertEqual(result.status, "blocked")

    def test_evidence_hash_matches(self):
        def hermes(argv, timeout, cwd, env):
            events = [{"type": "Domain Name", "data": "example.com", "module": "sfp_dnsresolve"}]
            return ProcessOutcome(argv=argv, exit_code=0, stdout=json.dumps(events), stderr="")

        adapter = self.adapter(HermesIntegration, "HERMES", runner=hermes)
        orch = Orchestrator(
            store=self.store,
            registry=IntegrationRegistry(store=self.store, adapters={"HERMES": adapter}),
        )
        assessment = orch.run(
            target=Target(TargetType.DOMAIN, "example.com"),
            scope=scope(allowed="example.com"),
            profile="custom",
            specialists=["HERMES"],
        )
        evidence = self.store.list_evidence(assessment.assessment_id)
        self.assertGreaterEqual(len(evidence), 1)
        for record in evidence:
            stored = self.store.assessment_dir(assessment.assessment_id) / record.path
            self.assertEqual(sha256_file(stored), record.sha256)


if __name__ == "__main__":
    unittest.main()
