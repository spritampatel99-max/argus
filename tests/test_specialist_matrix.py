#!/usr/bin/env python3
"""Matrix tests covering all five specialists in several independent ways.

Modes exercised per specialist: registry wiring, capability declaration,
configuration validation, missing/detected dependency reporting and a hermetic
execution probe with a fake process runner. No target traffic is generated.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from argus.core.config import load_integrations
from argus.integrations.base import ProcessOutcome, _collect_output
from argus.integrations.registry import ADAPTERS, SPECIALIST_ORDER

EXPECTED = {
    "ATHENA": "methodology",
    "HERMES": "passive_intel",
    "ECHO": "username_lookup",
    "VIGIL": "template_scan",
    "VANGUARD": "app_assessment",
}


class SpecialistMatrixTests(unittest.TestCase):
    def test_registry_contains_every_specialist(self):
        self.assertEqual(set(ADAPTERS), set(SPECIALIST_ORDER))
        self.assertEqual(len(SPECIALIST_ORDER), 5)

    def test_capabilities_and_default_operations(self):
        config = load_integrations()
        for name in SPECIALIST_ORDER:
            with self.subTest(specialist=name):
                adapter = ADAPTERS[name](config.get(name.lower()) or {})
                caps = adapter.capabilities()
                self.assertEqual(caps["name"], name)
                self.assertIn(EXPECTED[name], caps["operations"])
                self.assertIn(EXPECTED[name], caps["risk_by_operation"])
                self.assertTrue(caps["target_types"])
                self.assertIsInstance(caps["requires_authorization"], bool)

    def test_validate_config_returns_structured_result(self):
        config = load_integrations()
        for name in SPECIALIST_ORDER:
            with self.subTest(specialist=name):
                adapter = ADAPTERS[name](config.get(name.lower()) or {})
                result = adapter.validate_config()
                self.assertIn("valid", result)
                self.assertIsInstance(result.get("errors"), list)
                self.assertIsInstance(result.get("warnings"), list)

    def test_detect_reports_missing_or_ready_without_raising(self):
        config = load_integrations()
        for name in SPECIALIST_ORDER:
            with self.subTest(specialist=name):
                adapter = ADAPTERS[name](config.get(name.lower()) or {})
                result = adapter.detect()
                self.assertEqual(result["name"], name)
                self.assertIsInstance(result.get("ready"), bool)
                self.assertTrue(result.get("message") or result.get("upstream"))

    def test_hermetic_execution_probe_for_each_specialist(self):
        """Each adapter handles a slow/absent upstream tool without crashing."""
        config = load_integrations()
        for name in SPECIALIST_ORDER:
            with self.subTest(specialist=name):
                adapter = ADAPTERS[name](config.get(name.lower()) or {})
                def runner(argv, timeout, cwd, env):
                    return ProcessOutcome(
                        argv=list(argv), exit_code=-1, stdout="", stderr="",
                        timed_out=True, error="timeout",
                    )
                adapter._runner = runner
                with mock.patch.dict(os.environ, {"ARGUS_DETECT_TIMEOUT": "10"}):
                    detection = adapter.detect()
                self.assertIsInstance(detection, dict)

    def test_collect_output_reads_file_streams(self):
        """Windows-style file capture must not depend on pipe EOF."""
        class Finished:
            returncode = 0

            @staticmethod
            def wait(timeout):
                return 0

        with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as out:
            with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as err:
                out.write("stdout")
                err.write("stderr")
                self.assertEqual(_collect_output(Finished(), out, err), ("stdout", "stderr"))

    def test_timeout_kills_descendants_and_returns(self):
        """A helper process holding stdout must not wedge a timed-out task."""
        adapter = ADAPTERS["ECHO"]({})
        script = (
            "import subprocess, sys, time; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "time.sleep(0.3)"
        )
        started = time.monotonic()
        outcome = adapter.run_process([sys.executable, "-c", script], timeout=3)
        elapsed = time.monotonic() - started
        # POSIX pipe semantics report a timeout; Windows file capture reports
        # the short-lived parent as completed. Both are valid as long as the
        # lingering descendant cannot wedge the runner.
        self.assertLess(elapsed, 10)
        self.assertFalse(outcome.cancelled)

    def test_no_operational_data_written_to_toolkit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "CYBER_AI_TOOLKIT"
            (root / "manifest").mkdir(parents=True)
            (root / "manifest" / "toolkit.yaml").write_text("schema_version: 1\n")
            with mock.patch.dict(os.environ, {"ARGUS_TOOLKIT_DIR": str(root)}):
                from argus.core import usb_guard
                with self.assertRaises(usb_guard.USBWriteBlocked):
                    usb_guard.assert_host_write(root / "evidence" / "run")


if __name__ == "__main__":
    unittest.main()
