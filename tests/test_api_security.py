#!/usr/bin/env python3
"""Hermetic tests: new API/LLM skills + completed hardening (planner/audit/store/providers/report)."""
from __future__ import annotations

import json
import tempfile
from contextlib import contextmanager
import unittest
from pathlib import Path

from argus.core.audit import AuditLog
from argus.core.providers import _MAX_BODY, _get_json
from argus.core.report import _md, build_html
from argus.core.store import AssessmentStore
from argus.evidence import EvidenceStore
from argus.memory import Memory
from argus.planner import Context, Planner, Skill
from argus.protocol import Result
from argus.registry import ToolRegistry
from argus.skills.api_security import ApiDocsSkill, PromptInjectionSkill, SecurityHeadersSkill


@contextmanager
def make_ctx(tmp: str, approved: bool = True):
    """Yield a Context; close its SQLite Memory on exit.

    Windows cannot delete an open .db file, so TemporaryDirectory cleanup
    raised PermissionError (WinError 32) when Memory stayed open.
    """
    store = EvidenceStore(Path(tmp))
    memory = Memory(Path(tmp) / "m.db")
    ctx = Context(goal="test", target="127.0.0.1", memory=memory,
                  store=store, registry=ToolRegistry(approved=approved), approved=approved)
    ctx.set_fact("base_url", "http://127.0.0.1:9")
    try:
        yield ctx
    finally:
        memory.close()


def ok(text: str, url: str = "http://127.0.0.1:9/", headers=None, status: str = "success") -> Result:
    return Result(task_id="t", status=status, summary=text,
                  data={"text": text, "url": url, "headers": headers or {}, "status_code": 200})


class SecurityHeadersTests(unittest.TestCase):
    def test_missing_headers_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            s = SecurityHeadersSkill()
            self.assertIsNotNone(s.propose(ctx))
            s.observe(ctx, ok("<html></html>", headers={"Server": "x"}))
            titles = [c.title for c in ctx.validator.candidates]
            self.assertTrue(any("missing security headers" in t for t in titles))
            self.assertIn("Content-Security-Policy", ctx.validator.candidates[0].evidence)

    def test_complete_headers_no_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            s = SecurityHeadersSkill()
            s.propose(ctx)
            s.observe(ctx, ok("x", url="https://127.0.0.1/", headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}))
            self.assertEqual(ctx.validator.candidates, [])


class ApiDocsTests(unittest.TestCase):
    def test_openapi_exposed(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            s = ApiDocsSkill()
            s.propose(ctx)
            body = json.dumps({"openapi": "3.0.0", "paths": {"/users": {}, "/items": {}}})
            s.observe(ctx, ok(body, url="http://127.0.0.1:9/openapi.json"))
            self.assertEqual(ctx.fact("api_path_count"), 2)
            self.assertTrue(any("OpenAPI" in c.title for c in ctx.validator.candidates))

    def test_graphql_introspection(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            s = ApiDocsSkill()
            s.propose(ctx)
            s.observe(ctx, ok('{"data":{"__schema":{"queryType":{"name":"Q"}}}}',
                              url="http://127.0.0.1:9/graphql"))
            self.assertTrue(ctx.fact("graphql_introspection"))

    def test_404s_are_quiet(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            s = ApiDocsSkill()
            s.propose(ctx)
            s.observe(ctx, ok("not found", status="failed"))
            self.assertEqual(ctx.validator.candidates, [])


class PromptInjectionTests(unittest.TestCase):
    def test_requires_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp, approved=False) as ctx:
            ctx.set_fact("llm_chat_endpoint", "http://127.0.0.1:9/v1/chat/completions")
            self.assertIsNone(PromptInjectionSkill().propose(ctx))

    def test_canary_signal_is_l1_only(self):
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            ctx.set_fact("llm_chat_endpoint", "http://127.0.0.1:9/v1/chat/completions")
            s = PromptInjectionSkill()
            self.assertIsNotNone(s.propose(ctx))
            s.observe(ctx, ok("ARGUSPI7Q"))
            self.assertEqual(len(ctx.validator.candidates), 1)
            self.assertEqual(ctx.validator.candidates[0].proof_level, 1)
            self.assertFalse(ctx.validator.candidates[0].answers.get("security_impact"))


class PlannerHardeningTests(unittest.TestCase):
    def test_raising_skill_does_not_abort_run(self):
        class Boom(Skill):
            name = "boom"
            def propose(self, ctx):
                raise RuntimeError("boom")
        class Good(Skill):
            name = "good"
            max_steps = 1
            def propose(self, ctx):
                return {"tool": "nope", "target": ctx.target, "params": {}}
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            out = Planner(ctx, [Boom(), Good()], max_steps=10).run()
            self.assertEqual(out["status"], "completed")

    def test_malformed_proposal_terminates(self):
        class Bad(Skill):
            name = "bad"
            max_steps = 3
            def propose(self, ctx):
                return {"params": {}}  # no tool
        with tempfile.TemporaryDirectory() as tmp, make_ctx(tmp) as ctx:
            out = Planner(ctx, [Bad()], max_steps=10).run()
            self.assertEqual(out["steps"], 0)


class AuditStoreReportTests(unittest.TestCase):
    def test_audit_chain_survives_multiple_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            for i in range(5):
                AuditLog(path).write(f"event.{i}", n=i)
            result = AuditLog(path).verify()
            self.assertTrue(result["ok"], result["errors"])
            self.assertEqual(result["hashed"], 5)

    def test_raw_suffix_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AssessmentStore(Path(tmp) / "store")
            with self.assertRaises(ValueError):
                store.save_raw("asm1", "VIGIL", "x", "data", suffix="../../evil")
            ok_path = store.save_raw("asm1", "VIGIL", "x", "data", suffix="json")
            self.assertTrue(ok_path.name.endswith(".json"))

    def test_md_escapes_table_and_newlines(self):
        out = _md("a|b\n# Heading\x01")
        self.assertNotIn("\n", out)
        self.assertIn("\\|", out)
        self.assertNotIn("\x01", out)

    def test_html_report_escapes_injected_title(self):
        payload = {"assessment": {"assessment_id": "a1"}, "summary": {},
                   "findings": [{"severity": "high", "title": "<script>alert(1)</script>"}],
                   "tasks": [], "evidence": []}
        html = build_html(payload)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_provider_body_cap_constant(self):
        self.assertLessEqual(_MAX_BODY, 2_000_000)
        self.assertTrue(callable(_get_json))


if __name__ == "__main__":
    unittest.main()
