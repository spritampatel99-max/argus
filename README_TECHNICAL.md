# Argus — Technical README

Deep dive for engineers. For the friendly front page see [`README.md`](README.md).

## Architecture at a glance

```
┌──────────────────────────────────────────────────────────────┐
│ CLI (main.py) ── HUD (tkinter) ── coding agents (AGENTS.md)  │
├──────────────────────────────────────────────────────────────┤
│ ARGUS-as-head coordinator  argus/core/coordinator.py         │
│   config/coordinator.yaml · plans passive→active→destructive │
│   populates scope.permitted_operations (fail-closed)         │
├──────────────────┬────────────────────┬──────────────────────┤
│ Autonomous agent │ Specialist layer   │ Shared core          │
│ argus/planner.py │ argus/integrations/│ argus/core/          │
│ skills/ packs/   │ ATHENA HERMES ECHO │ scope·audit·store·   │
│ shell-skills/    │ VIGIL  VANGUARD    │ report·models·config │
├──────────────────┴────────────────────┴──────────────────────┤
│ Tool registry argus/registry.py → brain/http/browser/ssh/win │
│ Safety argus/safety.py · Evidence argus/evidence.py          │
│ Memory (SQLite lessons+solves) argus/memory.py               │
└──────────────────────────────────────────────────────────────┘
```

Two execution planes share one safety core:

1. **Autonomous agent** (`main.py agent`): a deterministic planner runs
   skill state-machines (`propose → dispatch → observe → done`) against a
   typed tool registry. Skills are Python classes (`argus/skills/*.py`),
   declarative YAML packs (`argus/packs/*.yaml` → `argus/skillpack.py`), or
   shell scripts (`argus/shell-skills/*.sh` → `argus/shell_skill_runner.py`).
   An optional LLM advisor (`argus/skills/advisor.py`) may propose
   **read-only** tools only, with params rebuilt server-side and pinned to the
   run target — LLM output is never trusted as validated input.
2. **Specialist orchestrator** (`main.py assessment run`): the coordinator
   distributes work to five adapters (ATHENA methodology, HERMES SpiderFoot
   OSINT, ECHO Sherlock usernames, VIGIL Nuclei templates, VANGUARD Strix),
   each behind a process-runner contract with normalised findings
   (`argus/integrations/base.py`, one module per specialist).

## Safety model (the part that matters)

- **Scope first.** `argus/core/scope.py` requires an authorization reference,
  an allow-list, optional exclusions and a time window. The coordinator fills
  `permitted_operations` from the plan when empty, so anything outside the
  plan fails closed. Direct CLI subcommands (`nmap`, `curl`, `ffuf`, …) are
  scope-checked too — the registry is not the only gate.
- **Approvals.** `argus/safety.py:DESTRUCTIVE_ACTIONS` gates sqlmap, hydra,
  upload, webshell/SSH/WinRM exec, HTTP POST, self-upgrade installs, etc.
  Specialist tasks carry risk tiers; active needs `--approve active`,
  destructive needs `--approve destructive`. Refusals are persisted as
  blocked tasks with reasons.
- **Tool execution.** `argus/brain.py` runs an argv allow-list (no shell).
  Skill-pack argv is validated by binary allow-list plus per-binary dangerous
  options in `skillpack.validate_pack_argv`; bare binary names only (no paths).
- **Self-upgrade** (`install_tool`): allow-listed packages only, approved runs
  only, never triggered by unvalidated LLM output — recovery re-validates
  learned install lessons against the same allow-list.
- **Secrets.** Audit redaction (`argus/core/audit.py`), header redaction in
  HTTP evidence, credential values never written to facts/reports (only
  `password_redacted` markers). No guessed default credentials are injected
  into templates — missing placeholders fail closed.
- **LLM egress.** API keys are refused over cleartext `http://` to
  non-loopback hosts; response shapes are validated before use.

## Evidence, audit, memory

- Per-assessment layout under the host data root (never on USB):
  `tasks/ executions/ raw/ findings/ evidence/ reports/ audit.jsonl`.
  Writes are atomic (tmp + `os.replace`); raw suffixes are validated.
- **Audit log** is an append-only, hash-chained JSONL (`prev_hash`/`hash` per
  record). Writes serialise through a per-path lock shared across instances;
  `assessment audit --verify` replays the chain. Legacy unhashed records are
  reported as such, not silently trusted.
- **Memory** (`argus/memory.py`, SQLite): runs, facts, failure *lessons*
  (signature → remedy; a proven remedy is never overwritten by "give up"),
  and canonical *solves*. The recovery engine (`argus/recovery.py`) diagnoses
  failures (missing tool, TLS scheme, auth, timeout), applies one bounded
  remedy and records the outcome as a lesson.
- **Findings** carry proof levels L0–L4 and verdicts
  (validated/potential/false-positive/duplicate) via the 7-question triage
  gate in `argus/validator.py`. Specialist output arrives *unverified*;
  only reproduced findings become confirmed.

## Reports

`argus/core/report.py` builds Markdown, styled HTML, JSON payloads and
SARIF 2.1.0 from one payload. Target-controlled text is escaped/capped in
Markdown (HTML always was). `assessment compare` diffs findings across runs;
`assessment prune` enforces retention; reports are also emitted per-run by the
autonomous agent (`argus/skills/report.py`).

## Configuration

| File / env | Purpose |
|---|---|
| `config/coordinator.yaml` | Specialist roles, tiers, operations, distribution order |
| `config/integrations.yaml` | Upstream tool binaries/settings per specialist |
| `config/policies.yaml` | Risk-by-operation, limits (tasks, concurrency, timeouts) |
| `scope.example.json` → `scope.json` | Authorization template for CLI runs |
| `ARGUS_LLM_BASE_URL` / `_MODEL` / `_API_KEY` | OpenAI-compatible LLM brain (optional) |
| `ARGUS_HUD_AUTO_APPROVE=1` | HUD-only `--yes` opt-in (off by default) |
| `ARGUS_BROWSER_NO_SANDBOX=1` | Force Chromium `--no-sandbox` (default: root only) |

Detect what you actually have — Argus never installs tools or models itself:

```bash
python3 main.py doctor                    # platform, toolkit, tools, providers
python3 main.py integrations list --detect
python3 main.py providers --json          # Ollama / FreeLLMAPI reachability
```

## Skill system

- **Native skills** implement `Skill.propose/observe/done` (`argus/planner.py`)
  and talk only to the typed registry — see `skills/web_probes.py` (XSS, LFI,
  IDOR, SSRF, SSTI, CORS, open-redirect), `skills/api_security.py` (headers,
  OpenAPI/GraphQL discovery, opt-in LLM01 probes), `skills/auth.py`,
  `skills/upload.py`, `skills/container.py`, `skills/ad.py`, …
- **Declarative packs**: `argus/packs/*.yaml` (~100+ skills). Placeholders
  expand from run facts; unresolved placeholders abort the step. Shell-like
  packs are quoted (`shlex.quote`) before execution.
- **Shell skills**: executable `*.sh` in `argus/shell-skills/`, TSV-parsed by
  `shell_skill_runner.py`; only `confirmed/ok/found` statuses become findings.
- Every new skill must be scope-gated through the registry, approval-gated if
  destructive, bounded (`max_steps`), and covered by a hermetic test.

## Testing

```bash
python3 -m unittest discover -s tests -q    # 168 tests, hermetic (no network)
```

- `test_agent_ladder.py` — five rounds of increasing difficulty across all
  five specialists (basics → parsing → orchestrated → scope/limits →
  resilience: timeouts, cancellation, corruption, path traversal).
- `test_integrations.py`, `test_specialist_matrix.py` — adapter contracts
  against documented upstream output formats with fake process runners.
- `test_api_security.py`, `test_skillpack.py`, `test_self_upgrade.py`,
  `test_kali_integration.py`, `test_readme_contract.py` (this docs pair).
- Upstream binaries (sherlock, nuclei+templates, SpiderFoot, strix+Docker)
  are **not** required: CI hosts exercise adapters hermetically. Live-tool
  smoke tests belong on a disposable lab VM; record fixtures when you add one.

## Development

```bash
pip install -e ".[dev]"        # provides the `argus` console script
python3 -m unittest discover -s tests -q
```

Python ≥3.9, deps in `pyproject.toml` (`requests`, `beautifulsoup4`, `PyYAML`;
OCR/browser extras under `[hands]`). Lint/type config (ruff line-length 120,
mypy py310) lives in `pyproject.toml`. Keep changes consistent with the
surrounding patterns; treat unfamiliar files as user work — investigate
before deleting. See `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`,
`docs/ADAPTERS.md` (writing an adapter), `docs/LICENSING.md`, `STATUS.md`.

## Known limits

- Chromium `--no-sandbox` is used only as root/opt-in; desktop GUI automation
  needs X11 + `xdotool` and fails closed without them.
- Missing specialists render as blocked tasks — output is never simulated.
- Windows Defender/AVG may quarantine `argus/payloads.py` (shell templates);
  it's imported lazily so the rest of Argus works regardless.
- No parallel task execution yet (`policies.limits.max_concurrency` is
  planned); the coordinator orders work but runs it sequentially.
