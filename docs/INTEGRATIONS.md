# Specialist integrations

Argus coordinates five external specialists. Each one is an **adapter**, not a
copy of the upstream project: Argus validates scope and approvals, runs the
upstream tool (or reads its knowledge files), then normalizes the output into
Argus findings, evidence and reports.

| Name | Component | Upstream | License | Role |
|------|-----------|----------|---------|------|
| ATHENA | Claude-BugHunter | https://github.com/elementalsouls/Claude-BugHunter | MIT (code) / CC-BY-4.0 (skill content) | Methodology, triage and reporting guidance |
| HERMES | SpiderFoot | https://github.com/smicallef/spiderfoot | MIT | OSINT and external attack-surface intelligence |
| ECHO | Sherlock | https://github.com/sherlock-project/sherlock | MIT | Username / public-profile discovery |
| VIGIL | Nuclei | https://github.com/projectdiscovery/nuclei | MIT | Template-driven vulnerability and exposure scanning |
| VANGUARD | Strix | https://github.com/usestrix/strix | Apache-2.0 | AI-assisted application assessment and validation |

Argus **never installs, downloads or updates** these tools, templates, or skill
bundles. Detection only reports what is already available.

## Quick start

```bash
# What is integrated, and which tools are on this host?
python main.py integrations list --detect

# One specialist in detail
python main.py integrations capabilities VIGIL

# Health check (detection + config validation)
python main.py integrations test HERMES

# Effective configuration with secrets redacted
python main.py integrations config --json
```

## Running an assessment

Every assessment needs a written authorization reference and an explicit
allow-list. There is no "trust me" flag.

```bash
# Passive methodology only: no target traffic.
python main.py assessment run 127.0.0.1 \
  --profile methodology \
  --authorization LAB-2026-001 \
  --allow 127.0.0.1

# Active web assessment. Active steps stay blocked until --approve active.
python main.py assessment run https://lab.example.test \
  --type url --profile web \
  --authorization LAB-2026-002 \
  --allow lab.example.test \
  --approve active --approved-by "A. Tester"

# Detached run for long tools (Strix, SpiderFoot, Nuclei)
python main.py assessment run https://lab.example.test \
  --profile web --authorization LAB-2026-002 --allow lab.example.test \
  --approve active --background
python main.py assessment status latest
python main.py assessment cancel latest
```

Scope can also live in `scope.json` (copy `scope.example.json`). Entries:

```json
{
  "authorization_id": "LAB-2026-001",
  "authorization_note": "SOW section 4.2; window 2026-01-10..2026-01-20",
  "allow": ["lab.example.test", "10.10.10.0/24"],
  "exclude": ["billing.lab.example.test"],
  "permitted_operations": [],
  "window_start": "2026-01-10T00:00:00Z",
  "window_end": "2026-01-20T23:59:59Z"
}
```

`allow` is matched strictly: a domain entry authorizes its subdomains, an IP
entry authorizes only that address, and a CIDR entry authorizes addresses inside
the range. Excluded entries always win.

## Profiles

| Profile | Steps |
|---------|-------|
| `methodology` | ATHENA only; no target traffic |
| `osint` | ATHENA, HERMES passive, ECHO |
| `recon` | ATHENA, HERMES passive, VIGIL tech |
| `web` | ATHENA, HERMES passive, VIGIL exposure, VANGUARD |
| `external` | ATHENA, HERMES active, VIGIL exposure, VANGUARD |
| `full` | All applicable specialists |
| `validate` | ATHENA triage, VIGIL exposure, VANGUARD exploit validation |
| `custom` | Explicit `--specialists A,B,...` list |

Steps whose target type is unsupported remain in the plan as **blocked** tasks
with the refusal reason recorded; they are never silently dropped. If **no**
step supports the target, Argus refuses the assessment before creating it.

## Approvals and risk

Policies live in `config/policies.yaml`:

- `passive` – no approval flag required once scope is authorized.
- `active` – blocked until `--approve active` (or `SPECIALIST:operation`).
- `destructive` – blocked until `--approve destructive`.

Blocked tasks are still recorded with the refusal reason in the task file,
audit log and report. They are never silently skipped.

## Reading results

```bash
python main.py assessment list
python main.py assessment status latest
python main.py assessment findings latest --severity high,critical
python main.py assessment evidence latest
python main.py assessment audit latest
python main.py assessment audit latest --verify
python main.py assessment report latest --format markdown --out report.md
python main.py assessment report latest --format sarif --out report.sarif
python main.py assessment report latest --format html --out report.html
```

Confirm or reject findings after manual review (audited, reports regenerated):

```bash
python main.py assessment triage latest <finding_id> --status confirmed --note "reproduced on lab host"
python main.py assessment triage latest <finding_id> --status false_positive --note "banner only"
```

Diff two runs (added / still-present / resolved) and retention:

```bash
python main.py assessment compare <old_id> <new_id>
python main.py assessment prune --keep 10 --dry-run
python main.py assessment prune --keep 10 --yes
```

Each assessment is stored under
`evidence/assessments/<assessment_id>/` with:

```
assessment.json     request.json        tasks/        executions/
raw/                evidence/           evidence.jsonl
findings/           findings.json       reports/report.md
reports/report_*.json                   audit.jsonl
methodology.json    run.pid             run.log
```

Raw tool output is preserved separately from normalized findings. Every stored
evidence file records a SHA-256 hash. The audit log is append-only JSONL, redacts
values under secret-looking keys, and new records form a SHA-256 hash chain
(`prev_hash`/`hash`); verify with `assessment audit --verify` (pre-chain records
are reported as legacy).

## Specialist details

### ATHENA (knowledge layer)

- Reads `SKILL.md` frontmatter from an operator-provided Claude-BugHunter
  install. Point `ARGUS_ATHENA_SKILLS` (or `integrations.athena.skills_path`) at
  the upstream `skills/` directory.
- Falls back to `~/.claude/skills`, `~/.agents/skills` and
  `~/.config/agent-skills`.
- Never executes upstream slash commands or scripts.
- With no skills installed, Argus-authored checklists are still returned and the
  report says the upstream bundle was unavailable.

### HERMES (SpiderFoot)

- Requires a local SpiderFoot clone: set `ARGUS_SPIDERFOOT_HOME` (or
  `integrations.hermes.home`). Argus runs `sf.py` with the configured module
  list; it does not download modules.
- Passive modules (DNS, certificate transparency, page metadata) and active
  modules (port scans, DNS brute force) are separate lists. Third-party API
  modules are disabled by default.
- Target types accepted: domain, hostname, IP, CIDR, ASN, email.

### ECHO (Sherlock)

- Requires `sherlock` on `PATH` (`pipx install sherlock-project`).
- Runs `sherlock <username> --csv --folderoutput <dir>` and parses
  `<username>.csv`.
- A match means the username exists on a platform, **not** that a person owns
  it. Argus emits one low-severity, `requires_manual_validation` finding listing
  the claimed sites.
- Sherlock contacts dozens of third-party sites. Only run it for usernames you
  are authorized to investigate.

### VIGIL (Nuclei)

- Requires `nuclei` on `PATH`; templates must be managed by the operator.
- Runs with `-jsonl -o <file>`, explicit `-tags` and severity limits, rate and
  concurrency caps, `-no-color`, `-disable-update-check`, and `-no-interactsh`
  unless OAST is explicitly enabled.
- Custom templates are refused unless `integrations.vigil.templates_dir` is set
  and the requested path stays inside it. A full-template run is refused.
- Matches are unverified signals: findings start as
  `requires_manual_validation`.

### VANGUARD (Strix)

- Requires the `strix` CLI, a working Docker engine, and LLM provider
  environment (`STRIX_LLM`, plus `LLM_API_BASE`/`LLM_API_KEY` as needed).
  Argus checks Docker and the required environment names, never their values.
- Invokes the non-interactive CLI with an explicit scope reminder instruction,
  a scan mode and a turn cap.
- Reads `strix_runs/<run>/vulnerabilities.json`, `run.json` and Markdown
  reports. Findings are imported as AI-assisted and
  `requires_manual_validation`.
- Exit code 2 in headless mode means "findings were produced" and is treated as
  success when reports exist.

## Environment variables

| Variable | Purpose |
|----------|---------|
| `ARGUS_CONFIG_DIR` | Directory holding `integrations.yaml` and `policies.yaml` |
| `ARGUS_INTEGRATIONS_CONFIG` | Exact path to `integrations.yaml` |
| `ARGUS_POLICIES_CONFIG` | Exact path to `policies.yaml` |
| `ARGUS_SCOPE_FILE` | Default scope file (else `scope.json`) |
| `ARGUS_ATHENA_SKILLS` | Claude-BugHunter skills root |
| `ARGUS_SPIDERFOOT_HOME` | SpiderFoot clone directory |
| `ARGUS_SPIDERFOOT_PYTHON` | Python interpreter for SpiderFoot |
| `STRIX_LLM` | Strix model identifier (required by default) |
| `LLM_API_BASE`, `LLM_API_KEY` | Strix provider endpoint and key (never logged) |

## Testing

```bash
python -m unittest discover -s tests -v
```

The integration tests use a fake process runner: they never install tools and
never contact a target. They cover scope refusal, approval gates, missing tools,
timeouts, malformed CSV/JSONL, unsafe selectors, normalization, correlation,
evidence hashing, audit redaction, orchestration and CLI smoke tests.
