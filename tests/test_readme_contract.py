#!/usr/bin/env python3
"""Docs contract: front README stays short & links the technical README;
every command shown in the front README must exist in the real CLI."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONT = ROOT / "README.md"
TECH = ROOT / "README_TECHNICAL.md"


class ReadmeContractTests(unittest.TestCase):
    def test_both_readmes_exist(self):
        self.assertTrue(FRONT.is_file())
        self.assertTrue(TECH.is_file())

    def test_front_readme_is_short_and_links_technical(self):
        text = FRONT.read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 160,
                             "front README must stay short")
        self.assertIn("README_TECHNICAL.md", text)
        for needle in ("ARGUS_LLM_BASE_URL", "Claude Code", "Codex", "Gemini", "OpenCode"):
            self.assertIn(needle, text)

    def test_coding_agent_integration_is_documented_and_wired(self):
        text = FRONT.read_text(encoding="utf-8")
        for needle in ("git clone", "claude", "codex", "gemini", "opencode",
                       "CLAUDE.md", "AGENTS.md", "GEMINI.md", "LAB-TEST-001"):
            self.assertIn(needle, text)
        for stub in ("CLAUDE.md", "GEMINI.md", "AGENTS.md"):
            self.assertTrue((ROOT / stub).is_file(), stub)
            self.assertIn("AGENTS.md", (ROOT / stub).read_text(encoding="utf-8"))

    def test_technical_readme_covers_architecture_and_safety(self):
        text = TECH.read_text(encoding="utf-8")
        for needle in ("coordinator", "ATHENA", "hash", "scope", "approval",
                       "unittest discover", "skillpack"):
            self.assertIn(needle, text)

    def test_front_readme_commands_exist(self):
        main = (ROOT / "main.py").read_text(encoding="utf-8")
        text = FRONT.read_text(encoding="utf-8")
        for cmd in sorted(set(re.findall(r"main\.py (\w+)", text))):
            pattern = '"' + cmd + '"'
            self.assertIn(pattern, main,
                          f"README advertises nonexistent command: {cmd}")


if __name__ == "__main__":
    unittest.main()
