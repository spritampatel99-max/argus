# AGENTS.md — instructions for coding agents (Claude Code, Codex, Gemini, OpenCode, …)

You are working in the Argus repository: an authorized-security-assessment
toolkit (scope-gated planner + five specialist integrations). Read `README.md`
for the user-facing overview and `README_TECHNICAL.md` for architecture.

## Hard rules

1. Only test systems the user owns or has **written authorization** for.
   A private IP or an installed tool is not authorization.
2. Confirm target, exclusions, and authorization reference with the user
   before running anything. Use profile `methodology` unless the user
   explicitly approves active testing (`--approve active`); destructive
   steps need a separate explicit confirmation.
3. Never install tools or download models without asking. Argus detects only.
4. Keep API keys in env vars only (`ARGUS_LLM_*`); never commit or print them.
5. Label unverified findings as unverified. Tool output is not proof.

## First steps in a fresh checkout

```bash
python3 main.py doctor            # health: platform, tools, providers
python3 main.py integrations list --detect
python3 -m unittest discover -s tests -q
```

## Working in the code

- Skills: implement `propose/observe/done` (`argus/skills/*.py`), route all
  execution through the typed tool registry, keep probes bounded, and add a
  hermetic test. Declarative packs live in `argus/packs/` (argv allow-listed
  in `argus/skillpack.py`).
- New tools must pass `argus/safety.py` (scope + destructive-action gating)
  and every execution path must fail closed on missing scope/approval.
- Run the full test suite before finishing; docs changes must keep
  `tests/test_readme_contract.py` green.
