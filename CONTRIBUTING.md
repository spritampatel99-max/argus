# Contributing to Argus

Thanks for helping improve Argus. Keep changes small, tested, and scoped —
especially anything that touches scope checks, approvals, or process execution.

## Development setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

Or with the flat requirements file: `pip install -r requirements.txt`.

## Before you push

Run all of these — CI (`.github/workflows/tests.yml`) runs the same gates on
Ubuntu and Windows:

```bash
python -m compileall -q argus main.py tests
ruff check argus main.py tests
python -m unittest discover -s tests -q
python main.py integrations list --json
```

## Rules

- **Authorized use only.** Never add features that contact targets outside the
  scope/approval gates in `argus/core/scope.py` and `argus/integrations/orchestrator.py`.
- **No silent installs or downloads.** Adapters invoke operator-installed tools;
  they never pip-install, download templates, or fetch skills.
- **No shell execution of tool output.** Processes run with `shell=False` and an
  argv list; findings are data, never commands.
- **No secrets in the repo.** Keys come from environment variables; audit and
  evidence writes go through the redaction in `argus/core/audit.py` /
  `argus/integrations/base.py:redact_argv`.
- **Tests are offline.** Use the fake `runner=` hook in `argus/integrations/base.py`;
  never contact a real target from the test suite.
- New CLI surface belongs in `argus/integrations/cli.py` (additive commands),
  mirroring existing conventions (`--json`, exit code 2 for refusals).

See `docs/ADAPTERS.md` for adding a specialist and `docs/ARCHITECTURE.md` for the
request flow.
