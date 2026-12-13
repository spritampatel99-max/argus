# Writing a specialist adapter

Every specialist is a thin adapter in `argus/integrations/<name>/adapter.py`
subclassing `BaseIntegration`. Adapters never own scope, approvals, evidence,
or reporting — the orchestrator and `argus/core/` do.

## Contract

Implement the three abstract methods from `argus/integrations/base.py`:

- `detect()` → dict with at least `name`, `installed`, `ready`, `message`
  (plus `path`/`version`/`action` where useful). Detection must never raise.
- `capabilities()` → dict with `operations`, `target_types`,
  `risk_by_operation`, `requires_authorization`, `executes_commands`,
  `interfaces`, and `limitations`.
- `execute(task)` → `IntegrationResult(status, summary, findings, raw, metadata)`.

Optionally override `validate_config()` for config errors/warnings.

## Execution rules

- Call `self.prepare_task(task)` first — it enforces operation and target type.
- Resolve executables with `self._resolve_argv([binary])` and run through
  `self.run_process(argv, timeout=..., cwd=..., execution_id=task.task_id)`.
  Never use a shell; argv is always a list.
- Pass `execution_id=task.task_id` so operator cancellation
  (`adapter.cancel(task.task_id)`) can kill the process mid-task.
- Refuse unsafe settings with `IntegrationNotAvailable` (becomes a blocked
  task): arbitrary paths, unconfigured modules/templates, unbounded limits.
- Clamp every numeric setting to a documented range.

## Findings

- Build findings with `self.make_finding(...)`; provenance (`source_specialist`,
  `source_tool`) is filled in automatically.
- Tool output is a signal, not proof: start unverified or
  `requires_manual_validation` unless your adapter genuinely reproduced the
  issue. Operators confirm later with `assessment triage`.
- Put the redacted command in `metadata["command"]` via `redact_argv(...)` and
  keep raw upstream output in `RawArtifact`s.

## Wiring

1. Add the adapter class to `ADAPTERS` / `SPECIALIST_INFO` in
   `argus/integrations/registry.py` and defaults to `DEFAULT_INTEGRATIONS` in
   `argus/core/config.py` plus `config/integrations.yaml`.
2. Add its operations/risks to `config/policies.yaml` and
   `DEFAULT_POLICIES`.
3. Add a profile step in `argus/integrations/plans.py` if it belongs in a named profile.
4. Add an `__init__.py` and offline tests (fake `runner=`) to
   `tests/test_integrations.py`.
5. Document it in `docs/INTEGRATIONS.md` and `docs/LICENSING.md` (upstream URL,
   license, what Argus uses — and does not copy).
