#!/usr/bin/env python3
"""Tests for the cross-platform, toolkit and provider layer.

Everything here is hermetic: no network calls to real services, no dependency
on the developer's mounted USB, and all writes go to temporary directories.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from argus.core import providers, tool_detect, toolkit, usb_guard
from argus.core.platform_info import detect_platform
from argus.core.store import AssessmentStore
from argus.integrations.hermes.adapter import HermesIntegration


def _fake_toolkit(root: Path) -> Path:
    (root / "manifest").mkdir(parents=True)
    (root / "manifest" / "toolkit.yaml").write_text(
        "schema_version: 1\n", encoding="utf-8"
    )
    return root


class PlatformDetectionTests(unittest.TestCase):
    def test_detect_platform_shape(self):
        data = detect_platform()
        for key in ("os", "host", "shell", "python"):
            self.assertIn(key, data)
        self.assertIn("profile", data["os"])
        self.assertIn("family", data["os"])
        self.assertIn("machine", data["os"])
        self.assertIn("version", data["python"])
        self.assertIsInstance(data["supported"], bool)
        self.assertIn(data["os"]["profile"], {"windows", "kali", "linux", "macos", "unknown"})


class USBGuardTests(unittest.TestCase):
    def test_blocks_writes_inside_toolkit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _fake_toolkit(Path(tmp) / "CYBER_AI_TOOLKIT")
            with mock.patch.dict(os.environ, {"ARGUS_TOOLKIT_DIR": str(root)}):
                with self.assertRaises(usb_guard.USBWriteBlocked):
                    usb_guard.assert_host_write(root / "evidence")

    def test_host_data_root_must_not_be_inside_toolkit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _fake_toolkit(Path(tmp) / "CYBER_AI_TOOLKIT")
            inside = root / "data"
            with mock.patch.dict(
                os.environ,
                {"ARGUS_TOOLKIT_DIR": str(root), "ARGUS_DATA_DIR": str(inside)},
            ):
                with self.assertRaises(usb_guard.USBWriteBlocked):
                    usb_guard.host_data_root()

    def test_explicit_host_data_dir_is_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _fake_toolkit(Path(tmp) / "CYBER_AI_TOOLKIT")
            data = Path(tmp) / "host-data"
            with mock.patch.dict(
                os.environ,
                {"ARGUS_TOOLKIT_DIR": str(root), "ARGUS_DATA_DIR": str(data)},
            ):
                self.assertEqual(usb_guard.host_data_root(), data)

    def test_toolkit_root_requires_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "not-a-toolkit"
            empty.mkdir()
            self.assertIsNone(usb_guard.toolkit_root(str(empty)))


class AssessmentStoreLocationTests(unittest.TestCase):
    def test_default_store_uses_host_data_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _fake_toolkit(Path(tmp) / "CYBER_AI_TOOLKIT")
            data = Path(tmp) / "host-data"
            with mock.patch.dict(
                os.environ,
                {"ARGUS_TOOLKIT_DIR": str(root), "ARGUS_DATA_DIR": str(data)},
            ):
                store = AssessmentStore()
                self.assertEqual(store.base_dir, data / "evidence")
                self.assertTrue(store.assessments_dir.is_dir())

    def test_explicit_store_path_inside_toolkit_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _fake_toolkit(Path(tmp) / "CYBER_AI_TOOLKIT")
            with mock.patch.dict(os.environ, {"ARGUS_TOOLKIT_DIR": str(root)}):
                with self.assertRaises(usb_guard.USBWriteBlocked):
                    AssessmentStore(root / "evidence")


class IdentityMatchTests(unittest.TestCase):
    MANIFEST = {
        "identity": {
            "vendor": "SanDisk",
            "model": "SanDisk_3.2Gen1",
            "capacity_gb": 64,
            "capacity_tolerance_gb": 8,
            "filesystem": "exfat",
            "volume_label": "MYUSB",
            "known_serials": ["SERIAL-1"],
            "min_matching_characteristics": 2,
        }
    }

    def test_known_serial_is_strong(self):
        match = toolkit.match_identity(
            self.MANIFEST,
            {"serial": "SERIAL-1", "model": "x", "capacity_gb": 1, "filesystem": "ntfs", "label": ""},
        )
        self.assertTrue(match["trusted"])
        self.assertEqual(match["confidence"], "high")
        self.assertTrue(match["serial_match"])

    def test_model_and_capacity_are_medium(self):
        match = toolkit.match_identity(
            self.MANIFEST,
            {
                "serial": "",
                "model": "SanDisk 3.2Gen1",
                "capacity_gb": 61.5,
                "filesystem": "exfat",
                "label": "MYUSB",
            },
        )
        self.assertTrue(match["trusted"])
        self.assertEqual(match["confidence"], "medium")
        self.assertTrue(match["model_match"])
        self.assertTrue(match["capacity_match"])

    def test_unrelated_device_is_not_trusted(self):
        match = toolkit.match_identity(
            self.MANIFEST,
            {"serial": "OTHER", "model": "Generic", "capacity_gb": 8, "filesystem": "fat32", "label": "X"},
        )
        self.assertFalse(match["trusted"])
        self.assertEqual(match["confidence"], "low")


class ToolDetectionTests(unittest.TestCase):
    def test_detects_running_executable(self):
        definition = {
            "name": "python",
            "display": "Python",
            "kind": "executable",
            "required": True,
            "commands": [sys.executable],
            "version_args": ["-c", "print('Python 9.9.9')"],
            "version_regex": r"Python\s+(\d+\.\d+\.\d+)",
        }
        result = tool_detect.detect_tool(definition, {})
        self.assertEqual(result["status"], tool_detect.READY)
        self.assertEqual(result["version"], "9.9.9")

    def test_missing_executable(self):
        definition = {
            "name": "nope",
            "kind": "executable",
            "commands": ["argus-definitely-not-installed-xyz"],
        }
        result = tool_detect.detect_tool(definition, {})
        self.assertEqual(result["status"], tool_detect.MISSING)

    def test_dependency_gate(self):
        definition = {
            "name": "child",
            "kind": "executable",
            "commands": [sys.executable],
            "requires": ["docker"],
        }
        result = tool_detect.detect_tool(definition, {"docker": {"status": tool_detect.MISSING}})
        self.assertEqual(result["status"], tool_detect.DEPENDENCY_MISSING)


class ProviderTests(unittest.TestCase):
    def test_unreachable_providers_are_reported_not_raised(self):
        # Port 1 is closed and requires no external network.
        ollama = providers.check_ollama("http://127.0.0.1:1")
        freellmapi = providers.check_freellmapi("http://127.0.0.1:1")
        self.assertFalse(ollama["available"])
        self.assertFalse(freellmapi["available"])
        self.assertTrue(ollama["error"])
        self.assertTrue(freellmapi["error"])

    def test_policy_is_free_only(self):
        report = providers.check_providers("http://127.0.0.1:1", "http://127.0.0.1:1")
        self.assertTrue(report["policy"]["free_only"])
        self.assertFalse(report["policy"]["auto_download"])
        self.assertFalse(report["policy"]["store_weights_on_usb"])


@unittest.skipIf(os.name == "nt", "POSIX shell wrapper cannot execute on Windows")
class HermesWrapperDetectionTests(unittest.TestCase):
    def test_detects_spiderfoot_wrapper_without_a_clone(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            wrapper = bin_dir / "spiderfoot"
            wrapper.write_text('#!/usr/bin/env sh\necho "SpiderFoot 4.0.0: wrapper"\n', encoding="utf-8")
            wrapper.chmod(0o755)

            env = dict(os.environ)
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env.pop("ARGUS_SPIDERFOOT_HOME", None)
            env.pop("ARGUS_SPIDERFOOT_BIN", None)
            with mock.patch.dict(os.environ, env, clear=True):
                adapter = HermesIntegration({}, store=None)
                self.assertIsNone(adapter.sf_script())
                self.assertIsNotNone(adapter.cli())
                result = adapter.detect()
                self.assertTrue(result["installed"])
                self.assertTrue(result["ready"])
                self.assertIn("4.0.0", result["version"])


if __name__ == "__main__":
    unittest.main()
