---
name: ARGUS Cybersecurity Orchestrator
description: Use ARGUS for authorized security assessments — scope validation, specialist routing (ATHENA/HERMES/ECHO/VIGIL/VANGUARD), evidence, and reports. Load when the user asks to scan, assess, triage, or report on a system they own or are authorized to test.
---

# ARGUS

ARGUS is the execution-control layer. **You (OpenCode) choose the model and interpret
the request; ARGUS validates scope/authorization, runs specialists, and owns evidence.**
Never invoke a specialist tool directly around ARGUS.

## Hard rules

1. Only test systems the user owns or has **written authorization** for.
2. Every assessment needs an authorization reference and an explicit allow-list.
3. Active steps need `--approve active`; destructive steps need `--approve destructive`.
4. A private IP, a reachable service, or an installed tool is **not** authorization.
5. Keep all evidence, reports, logs, and working files on the host — never on the USB.
6. Never install tools or download models automatically. Ask first.

## Locate ARGUS

Run from the ARGUS repository (the one containing `main.py`). If unsure:

```
python main.py platform --json
```

If `main.py` is not in the current directory, ask the user for the ARGUS path.

## Standard workflow

1. **Environment check** (read-only):
   ```
   python main.py platform --json
   python main.py toolkit status --json
   python main.py providers --json
   ```
2. **Confirm authorization** with the user: target, exclusions, time window, and
   authorization reference. Do not proceed on assumptions.
3. **Submit the assessment** with an allow-list:
   ```
   python main.py assessment run <target> --profile <profile> \
     --authorization "<ref>" --allow <target> [--exclude ...] --json
   ```
   Profiles: `methodology`, `osint`, `recon`, `web`, `external`, `full`, `validate`, `custom`.
4. **Check status / findings**:
   ```
   python main.py assessment status <id> --json
   python main.py assessment findings <id> --json
   ```
5. **Report**:
   ```
   python main.py assessment report <id> --format markdown --out <host-path>
   ```

## Specialist routing (let ARGUS decide; do not fan out blindly)

- Methodology / triage / reporting → ATHENA
- Domain/IP/ASN/email OSINT → HERMES
- Username footprint → ECHO
- Template vulnerability checks → VIGIL
- Deeper authorized app testing → VANGUARD

Do not run ECHO during unrelated app assessments, do not run every VIGIL
template, and do not launch VANGUARD for a simple information request.

## Interpreting results

- A scanner match is **not** a confirmed vulnerability. Distinguish confirmed,
  potential, unverified, informational, and false-positive findings.
- Preserve provenance: specialist, tool, version, template ID, timestamps.
- Never upload evidence to third-party services automatically.
- State honestly what ran, what was skipped, and what is blocked.

## Output style

Prefer `--json` and summarize structured results. Never fabricate findings; if a
specialist is missing or a step is blocked, say so plainly.
