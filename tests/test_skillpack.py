#!/usr/bin/env python3
"""Fast regression tests for the declarative skill-pack layer."""
from __future__ import annotations

import base64
import unittest

from argus.safety import shell_refusal
from argus.skillpack import catalog_stats, extract_flags, load_skills, validate_pack_argv


class SkillPackTests(unittest.TestCase):
    def test_flag_extraction_direct(self):
        self.assertIn("ICSS{abc_123}", extract_flags("prefix ICSS{abc_123} suffix"))

    def test_flag_extraction_base64(self):
        blob = base64.b64encode(b"THM{nested_layer}").decode()
        self.assertIn("THM{nested_layer}", extract_flags(f"loot {blob} end"))

    def test_flag_extraction_ignores_config_macros(self):
        self.assertEqual(extract_flags("ENV{PERL_USE_UNSAFE_INC}"), [])

    def test_catalog_has_100_plus_unique_skills(self):
        stats = catalog_stats()
        self.assertGreaterEqual(stats["skills"], 100)
        ids = [spec.id for spec in load_skills()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_pack_argv_validation(self):
        self.assertIsNone(validate_pack_argv(["nmap", "-sV", "127.0.0.1"]))
        self.assertIsNotNone(validate_pack_argv(["bash", "-c", "id"]))
        self.assertIsNotNone(validate_pack_argv([]))

    def test_shell_guard(self):
        self.assertIsNotNone(shell_refusal("rm -rf /"))
        self.assertIsNotNone(shell_refusal("dd if=/dev/zero of=/dev/sda"))
        self.assertIsNone(shell_refusal("rm -rf /tmp/argus-test"))
        self.assertIsNone(shell_refusal("find / -name 'flag*' 2>/dev/null | head"))


if __name__ == "__main__":
    unittest.main()
