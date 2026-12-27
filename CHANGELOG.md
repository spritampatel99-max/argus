# Changelog

All notable changes to Argus. Format based on [Keep a Changelog](https://keepachangelog.com/).

## [4.1.0] - 2026-12-27

### Added
- **VIGIL signed-template guard** (Nuclei >= 3.11): unsigned `code:`/`javascript:` templates are blocked by default (`vigil.require_signed_templates=true`, passes `-dut`); per-template signed/protocol scan recorded in command metadata. Sign custom templates with `nuclei -sign -t <file>`.
- **ECHO**: Sherlock >= 0.16 `--no-txt` by default (`echo.no_txt=true`, task-overridable) — no stray `.txt` side-output in evidence.
- **VANGUARD** (Strix >= 1.8): `--instruction-file` handoff with ATHENA capability-map checklists (`instruction_file_categories`), safe fallback to inline `--instruction`; `--target-list` from task setting; `strix view` command recorded in metadata.
- **README** inventory counts (5 specialists, 15 operations, 8/14 profiles, 11 packs / 156 skills, 11 ATHENA categories, 10 target types, 4 report formats).

### Fixed
- **Scope**: IP/CIDR allow-list entries now authorize URL/hostname targets whose host is that IP literal (DNS names still not authorized by a CIDR).
- **Base**: `parse_json()` accepts JSON Lines/NDJSON (SpiderFoot-style output).
- **VANGUARD detect**: Docker/LLM checks treated as optional when `require_docker`/`require_llm_env` are false.

### Verified
- 173 tests pass (5 skipped), 5 consecutive full-suite passes; ruff + mypy clean; GitHub Actions green on Ubuntu + Windows (Python 3.10/3.11/3.12).

## [4.0.0] - 2026-12-15

- Multi-specialist integration layer (ATHENA/HERMES/ECHO/VIGIL/VANGUARD), packaging + `argus` console script, GitHub Actions CI, triage, SARIF/HTML reports, assessment diff, hash-chained audit log, per-task cancellation, evidence retention.
