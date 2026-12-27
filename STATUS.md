# Argus Build Status

Last updated: 2026-12-27

## Implemented

### Original toolkit (unchanged behavior)
- Phase 1: `protocol.py` (Task/Result JSON) + `evidence.py` (logs, screenshots, findings, queue/results)
- Phase 2: `brain.py` allow-listed runner; every run persists Task + Result JSON
- Phase 3: `gui_agent.py` desktop screenshot, browser screenshot + page text, OCR, approval-gated click/type
- Phase 4: `main.py` CLI (`status`, `ping`, `nmap`, `curl`, `ffuf`, `sqlmap`, `screenshot`, `browser`, `ocr`, `click`, `type`, `report`, `demo`)
- Phase 5: `skills/` wrappers (recon, enum, web, privesc, report)
- Phase 6: approval gate for `sqlmap`, `hydra`, `msf`, `msfvenom`, `linpeas`, `winpeas`, `click`, `type`

### Specialist integration layer (new)
- `argus/core/`: shared models/enums, strict scope, audit log with redaction,
  assessment store, config loader, correlation, report builder.
- `argus/integrations/`: adapter contract and process runner, five adapters
  (ATHENA, HERMES, ECHO, VIGIL, VANGUARD), registry, profiles, orchestrator, CLI.
- Additive CLI: `integrations list|detect|capabilities|test|config`,
  `specialists`, and `assessment run|list|status|show|cancel|findings|evidence|audit|report|triage|compare|prune`.
- Packaging (`pyproject.toml`, `argus` console script, version 4.1.0),
  GitHub Actions CI (Ubuntu+Windows), and ruff/mypy configuration.
- Finding triage (`assessment triage`), SARIF export, styled HTML reports,
  cross-assessment diff (`assessment compare`), hash-chained audit log
  (`assessment audit --verify`), per-task process cancellation, and
  evidence retention (`assessment prune`).
- Scope/authorization/approval enforcement before any adapter runs; blocked
  tasks are persisted with the refusal reason.
- Durable layout under `evidence/assessments/<id>/` with raw output, normalized
  findings, SHA-256 evidence records, append-only audit log, Markdown/JSON/HTML
  reports.
- Profiles: `methodology`, `osint`, `recon`, `web`, `external`, `full`,
  `validate`, `custom`.
- Background runs with `--background`, `run.pid`, and per-task cancellation
  (the running subprocess is killed, not only stopped between tasks).
- Config: `config/integrations.yaml`, `config/policies.yaml`; env overrides.
- Docs: `docs/INTEGRATIONS.md`, `docs/ARCHITECTURE.md`, `docs/LICENSING.md`,
  `docs/ADAPTERS.md`, `CONTRIBUTING.md`; updated `README.md` and `SECURITY.md`.

## Verified

- [x] `python3 -m unittest discover -s tests -q` → 173 tests pass (5 skipped) (incl. 5-round specialist ladder, 14 new API/LLM + hardening tests in `tests/test_api_security.py`; loopback smoke of new skills verified)
- [x] `ruff check argus main.py tests` and `mypy argus/core argus/integrations` clean;
      `pip wheel .` builds an installable wheel with the `argus` console script
- [x] `python main.py integrations list --detect` lists all five specialists
- [x] `python main.py integrations capabilities VIGIL --json`
- [x] End-to-end methodology assessment against `127.0.0.1` produced tasks,
      evidence, audit log and `reports/report.md`
- [x] Scope refusal, approval gate, missing tool, timeout, malformed output,
      CSV/JSONL parsing, VANGUARD normalization, correlation, evidence hashing and
      CLI smoke tests are covered by the suite

## Not verified on this host

The following upstream tools are **not installed**, so their adapters have only
been exercised with a fake process runner and against documented output formats:

- `sherlock` (ECHO)
- `nuclei` + templates (VIGIL)
- SpiderFoot clone (HERMES)
- `strix` + Docker + LLM provider (VANGUARD)

No real external target was tested. Argus does not install these tools.

## Environment notes

- Python 3.12.10; PyYAML 6.0.3; `pytest` absent (tests use `unittest`).
- ATHENA found 28 skill files from the local skills roots, so its knowledge path
  is really exercised.
- **Windows Defender/AVG quarantine:** AVG Antivirus on this host repeatedly
  deletes `argus/payloads.py` (it contains webshell/reverse-shell templates).
  `main.py` now imports that library lazily, so all other commands work, but the
  `payload` command will report the missing library until the repo folder is
  added to the antivirus exclusion list and the file is restored with
  `git checkout -- argus/payloads.py`.
- `scope.json` is absent; `scope.example.json` is the template.
- Original checklists: `scrot`/`gnome-screenshot` absent; Playwright driver
  broken; `pyautogui`/`pytesseract` absent; those paths fail gracefully.

## Next steps (honest backlog)

- Install and smoke-test each external tool on a disposable lab VM, then record
  real command/output fixtures.
- Add a scheduled assessment wrapper if continuous monitoring is wanted.
- Consider signed/pinned Nuclei template bundles (per-template SHA-256 hashes
  are already recorded in each VIGIL run's command metadata).
- Parallel task execution under `policies.limits.max_concurrency`.
