#!/usr/bin/env python3
"""Hermetic tests for the Kali user-integration path.

No installs, no network calls, no home-directory changes: the installer is run
in plan mode with a temporary HOME and its output is inspected.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from argus.integrations.base import ProcessOutcome
from argus.integrations.echo.adapter import EchoIntegration
from argus.integrations.hermes.adapter import HermesIntegration
from argus.integrations.vigil.adapter import VigilIntegration

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "integrate-kali.sh"


class DetectTimeoutTests(unittest.TestCase):
    def test_detect_timeout_env_override_is_bounded(self):
        adapter = EchoIntegration({})
        with mock.patch.dict(os.environ, {"ARGUS_DETECT_TIMEOUT": "120"}):
            self.assertEqual(adapter.detect_timeout(), 120)
        with mock.patch.dict(os.environ, {"ARGUS_DETECT_TIMEOUT": "not-a-number"}):
            self.assertEqual(adapter.detect_timeout(), 90)
        with mock.patch.dict(os.environ, {"ARGUS_DETECT_TIMEOUT": "99999"}):
            self.assertEqual(adapter.detect_timeout(), 600)

    def test_slow_version_query_does_not_hide_installed_tool(self):
        for adapter in (EchoIntegration({}), HermesIntegration({}), VigilIntegration({})):
            with self.subTest(adapter=adapter.name):
                def runner(argv, timeout, cwd, env):
                    return ProcessOutcome(
                        argv=list(argv), exit_code=-1, stdout="", stderr="",
                        timed_out=True, error="timeout",
                    )

                adapter._runner = runner
                # Simulate a detected binary on hosts without that tool.
                with mock.patch.object(adapter, "which", return_value="/fake/tool"):
                    with mock.patch.dict(os.environ, {"ARGUS_DETECT_TIMEOUT": "10"}):
                        data = adapter.detect()
                self.assertTrue(data["ready"], data.get("message"))
                self.assertIn("timed out", data["message"])


@unittest.skipIf(os.name == "nt", "bash integration script is a Kali/POSIX path")
class KaliIntegrationScriptTests(unittest.TestCase):
    def test_script_exists_and_is_valid_bash(self):
        self.assertTrue(SCRIPT.is_file())
        proc = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_help_documents_plan_and_apply(self):
        proc = subprocess.run(
            ["bash", str(SCRIPT), "--help"], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for flag in ("--plan", "--yes", "--check", "--uninstall"):
            self.assertIn(flag, proc.stdout)

    def test_plan_mode_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            data = Path(tmp) / "data"
            home.mkdir()
            env = dict(os.environ, HOME=str(home), ARGUS_DATA_DIR=str(data))
            proc = subprocess.run(
                ["bash", str(SCRIPT), "--plan"],
                capture_output=True, text=True, timeout=60, env=env, cwd=str(REPO),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Plan only", proc.stdout)
            self.assertFalse((home / ".local" / "bin" / "argus").exists())
            self.assertFalse((home / ".config" / "opencode").exists())

    def test_vendored_opencode_assets_have_frontmatter(self):
        files = [
            REPO / "opencode" / "skills" / "argus" / "SKILL.md",
            *sorted((REPO / "opencode" / "commands").glob("argus-*.md")),
        ]
        self.assertEqual(len(files), 4)
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), path)
            self.assertIn("description:", text.split("---", 2)[1], path)


if __name__ == "__main__":
    unittest.main()
