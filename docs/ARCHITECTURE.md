# Architecture

Argus keeps the original toolkit and adds a coordination layer around five
external specialists. The layer is deliberately split into four parts:

```
main.py
  └── argus/integrations/cli.py          CLI commands (additive)
        ├── registry.py                  one adapter per specialist
        ├── plans.py                     profiles -> (specialist, operation)
        └── orchestrator.py              scope + approval + execution + reports
              ├── core/scope.py          strict authorization checks
              ├── core/config.py         defaults + YAML + env overrides
              ├── core/store.py          durable assessment storage
              ├── core/correlation.py    cross-tool grouping
              ├── core/report.py         Markdown / JSON report builder
              └── core/models.py         shared enums and data classes
```

## Request flow

1. **CLI** parses the target, scope file/flags, profile or `--specialists`,
   approvals, and per-specialist settings.
2. **`Orchestrator.prepare`** validates the target structurally
   (`core/scope.py`), checks the allow-list and authorization window, builds the
   step list from `plans.py`, verifies each specialist and target type, then
   creates the assessment directory and writes `request.json`.
3. **`run_assessment`** materializes one `TaskSpec` per step. Each task is
   individually checked for:
   - known specialist and operation,
   - adapter enabled,
   - target type support,
   - scope and permitted operations,
   - risk policy and approval.
   Failed checks become `BLOCKED` tasks with the reason recorded; they are never
   silently dropped.
4. **Execution** runs one task at a time. Before running any external tool the
   orchestrator calls the adapter's `detect()`. A missing tool becomes a blocked
   task, not a crash. Adapters receive a time-limited `TaskSpec` and return an
   `IntegrationResult` with normalized findings and raw artifacts.
5. **Persistence** writes raw artifacts under `raw/<specialist>/`, copies them
   to `evidence/` with a SHA-256 hash and links them to findings.
6. **Correlation** annotates findings that share an asset and similar titles,
   and links OSINT discoveries to application findings. Nothing is deleted.
7. **Reporting** writes `reports/report.md` and a machine-readable
   `reports/report_<timestamp>.json` that distinguish confirmed findings from
   unverified ones and list limitations and missing specialists.

## Data model

All adapters share `argus/core/models.py`:

- `Target(type, value)` with `TargetType` enum.
- `Scope` with authorization id, allow/exclude lists, permitted operations and
  an optional time window.
- `TaskSpec` with risk, approval state, timeout and settings.
- `Finding` with enum severity, confidence, verification status, false-positive
  status, evidence references, provenance and correlation metadata.
- `EvidenceRecord` with path and SHA-256.
- `ExecutionRecord` with command (redacted) and exit code.
- `Assessment` with target, scope, profile, status and id lists.

Enum values are the only accepted values for security-relevant fields; loading a
corrupt file falls back to a safe default rather than trusting the text.

## Adapter contract

`argus/integrations/base.py` defines:

- `detect()` – installation, version, runtime dependencies, readiness.
- `capabilities()` – operations, target types, risk by operation, interfaces,
  limitations.
- `validate_config()` – configuration errors and warnings.
- `execute(task)` – run the tool and normalize output.

Adapters never apply scope or approvals themselves; the orchestrator does that
before calling them. Adapters do enforce their own operation/target-type contract
and refuse unsafe task settings (for example Nuclei template paths outside the
configured directory).

Process execution uses `subprocess` with `shell=False`, an explicit argv array,
a timeout, and redaction of secret-looking arguments. A test hook
(`runner=callable(argv, timeout, cwd, env)`) lets the test suite simulate tools
without installing them.

## Storage layout

```
evidence/assessments/<assessment_id>/
  assessment.json        request.json         run.pid
  cancel.requested       run.log
  tasks/                 <task_id>.json
  executions/            <execution_id>.json
  raw/<specialist>/      timestamp_<name>_<nonce>.<ext>
  evidence/              <evidence_id>__<file>
  evidence.jsonl         one record per line
  findings/              <finding_id>.json
  findings.json          normalized snapshot
  methodology.json       ATHENA pack saved for resume
  reports/report.md      reports/report_<stamp>.json
  audit.jsonl            append-only, hash-chained events
  reports/report.sarif   SARIF 2.1.0 export
```

`cancel.requested` is checked between tasks and watched during a task: the
orchestrator asks the running adapter to cancel (keyed by `task_id`), which
kills its subprocess. Knowledge-only adapters (ATHENA) finish their current
in-memory step and are then reported cancelled.

## Compatibility

The original commands (`status`, `agent`, `nmap`, `curl`, `sqlmap`, `report`,
`hud`, `payload`, ...) and `argus/safety.py` are unchanged. The integration layer
adds new subcommands instead of modifying legacy behavior. `scope.json` keeps the
legacy `allow` key and also accepts `authorization_id`, `allowed_targets`,
`excluded_targets`, `permitted_operations` and window fields.

The `payload` command imports its payload library lazily so the rest of the CLI
still runs if a local antivirus quarantines `argus/payloads.py` (see
`STATUS.md`).
