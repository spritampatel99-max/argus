#!/usr/bin/env python3
"""Hermetic tests for the self-upgrade path (``install_tool``).

The planner's recovery loop may auto-install a missing tool, but only on
approved runs and only for well-formed Debian package names. ``apt`` itself
is mocked out: these tests never invoke sudo or the network.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import main  # noqa: E402
from argus.evidence import EvidenceStore  # noqa: E402
from argus.safety import requires_approval  # noqa: E402


def _completed(returncode: int, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )


class SelfUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = EvidenceStore(Path(self.tmp.name))
        registry, _browser, _desktop = main.build_registry(
            self.store, approved=True
        )
        self.registry = registry

    def tearDown(self):
        self.tmp.cleanup()

    def dispatch(self, package, registry=None):
        reg = registry or self.registry
        return reg.dispatch(
            "install_tool", target="", params={"package": package}
        )

    def test_install_tool_requires_approval(self):
        self.assertTrue(requires_approval("install_tool"))
        tool = self.registry.get("install_tool")
        self.assertIsNotNone(tool)
        self.assertTrue(tool.requires_approval)

    def test_unapproved_run_never_invokes_apt(self):
        registry, _browser, _desktop = main.build_registry(
            self.store, approved=False
        )
        with mock.patch("subprocess.run") as run:
            result = self.dispatch("nmap", registry=registry)
        self.assertEqual(result.status, "needs_approval")
        run.assert_not_called()

    def test_valid_package_installs_and_logs_evidence(self):
        with mock.patch(
            "subprocess.run",
            return_value=_completed(0, stdout="Setting up nmap...\n"),
        ) as run:
            result = self.dispatch("nmap")
        self.assertEqual(result.status, "success")
        self.assertIn("exit=0", result.summary)
        argv = run.call_args[0][0]
        self.assertEqual(argv, ["sudo", "apt-get", "install", "-y", "nmap"])
        self.assertTrue(result.evidence_files)
        log = Path(result.evidence_files[0])
        self.assertTrue(log.is_file())
        self.assertIn("Setting up nmap", log.read_text(encoding="utf-8"))

    def test_apt_failure_is_reported_not_hidden(self):
        with mock.patch(
            "subprocess.run",
            return_value=_completed(100, stderr="E: Unable to locate package\n"),
        ):
            result = self.dispatch("nmap")
        self.assertEqual(result.status, "failed")
        self.assertIn("exit=100", result.summary)
        self.assertTrue(
            Path(result.evidence_files[0]).is_file(),
            "failed installs must still leave an evidence log",
        )

    def test_malformed_package_names_are_refused_without_apt(self):
        bad_names = [
            "",
            "a",
            "../../etc/passwd",
            "nmap; rm -rf /",
            "nmap && id",
            "NMAP",
            "nmap $(id)",
            "-oProxyCommand=id",
        ]
        with mock.patch("subprocess.run") as run:
            for name in bad_names:
                with self.subTest(package=name):
                    result = self.dispatch(name)
                    self.assertEqual(result.status, "failed")
                    self.assertIn("refusing package name", result.summary)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
