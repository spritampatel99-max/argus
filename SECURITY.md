# Security Policy

Argus is a penetration-testing toolkit. It is powerful by design - use it only
on systems you own or have written authorization to test.

## Intended use
- Authorized penetration tests, CTFs, and your own lab machines.
- The built-in scope guard only allows private/lab addresses unless a target
  is explicitly listed in `scope.json`. It is a safety net, not a license.
- The approval gate requires confirmation for destructive or intrusive
  actions unless `--yes` is passed on an authorized run.

## Handling of data
- API keys and credentials are read from environment variables or CLI flags;
  they are never stored in the repository.
- Run evidence (logs, screenshots, dumps, cookies) is written to `evidence/`,
  which is git-ignored. Do not commit engagement data.
- `scope.json` is git-ignored; only `scope.example.json` is published.

## Reporting a vulnerability in Argus
If you find a security issue in Argus itself (e.g. a way to escape the scope
guard, inject commands through tool output, or leak credentials), please
report it privately to the project owner instead of opening a public issue.
Include:
- a short description,
- steps to reproduce,
- the affected file/version.

## Hardening checklist for users
- Keep the repository private if it contains engagement notes.
- Rotate any lab credentials you have used.
- Run Argus in a disposable VM or container for untrusted targets.
- Review commands before approving them; `--yes` skips the human check.
