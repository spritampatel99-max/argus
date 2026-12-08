# Argus 3.0 - AI Pentest Agent (Security Update)

Argus is a **pentesting toolkit for AI agents**. It gives an AI assistant real
hands for security testing: running tools, sending web requests, driving a
browser, taking screenshots, and keeping notes and evidence in one place.

> Only use Argus on systems you own or have written permission to test.

---

## First: you need a CLI AI agent

Argus is the *toolkit*, not the *brain*. To get the full autonomous
experience it must be connected to a **CLI AI agent** - for example
[OpenCode](https://opencode.ai), Claude Code, Codex CLI or any similar
terminal-based agent.

Think of it like this:

| Part | Role |
|---|---|
| **CLI AI agent** | The brain: it reads the situation, decides what to do next |
| **Argus** | The hands: it runs the tools and records what happened |

The agent reads this project (its README and code), then runs Argus commands
and tools for you. You talk to the agent in plain English:

> "Scan 10.0.0.5, find the web app, and check it for common vulnerabilities."

The agent plans the work, calls Argus, reads the results, and keeps going.

### How to connect them

1. Install a CLI AI agent, e.g. OpenCode (`opencode` in a terminal).
2. Open this project folder in that agent.
3. Ask it to use Argus (the README and code are its instructions).

That's the integration: the agent + this project in the same folder.
If you only want to run single commands, you can also use Argus' CLI directly
(see below) without an AI agent.

---

## Quick start (beginner friendly)

```bash
# 0. Install dependencies (audits your device first, then installs)
bash scripts/install.sh          # asks before installing
bash scripts/install.sh --yes    # install without asking
bash scripts/install.sh --ollama # also install Ollama + a model that fits your hardware

# 1. Go to the project
cd argus

# 2. Check what tools are available
python3 main.py status

# 3. Run a full automated test against a lab machine
python3 main.py agent 10.0.0.5 --yes
```

`--yes` means "I confirm this is my own authorized lab".

Other useful commands:

```bash
python3 main.py hud       # a small always-on-top control panel
python3 main.py memory    # what Argus learned before
python3 main.py lessons   # fixes it learned from past failures

# Build a reverse-shell payload for YOUR lab machines:
python3 main.py payload --platform android --lhost <YOUR-IP> --lport 4444
python3 main.py payload --platform windows --lhost <YOUR-IP> --lport 4444
```

---

## What Argus can do

- **Recon** - port scans, web fingerprinting, directory discovery
- **Web attacks** - SQL injection, XSS, LFI, IDOR, SSRF, file upload, auth/JWT probes
- **DVWA labs** - logs in, sets security low, extracts flags
- **SSH boxes** - privilege-escalation enumeration (sudo, SUID, cron, writable files...)
- **Active Directory** - SMB/LDAP enumeration, Kerberoasting help
- **Windows privesc** - WinRM enumeration (`--win-creds`): token privileges, AlwaysInstallElevated, unquoted service paths, stored creds (red team)
- **Blue team** - defensive audit over SSH: listening services, SSH hardening, firewall gaps, auth anomalies, world-writable files
- **Cloud enumeration** - AWS/GCP/Azure env vars, CLI credential files, instance metadata (IMDS), Kubernetes service-account tokens
- **GUI control** - opens apps, types, clicks and screenshots on your desktop
- **Self-healing** - when a step fails it tries another tool, installs what's missing, and remembers the fix
- **Reports** - a Markdown report + SARIF file for every run
- **Payload builder** - Android APK, Windows EXE, Linux ELF and macOS payloads with msfvenom, plus the matching listener command; a payload library with multi-function PHP/JSP webshells and bash/python/php/powershell reverse shells
- **Webshell console** - `python3 main.py webshell <url>` gives you an interactive command line on a compromised host over HTTP (works when the VPN blocks reverse shells)

---

## Safety (built in)

- **Scope guard**: only private/lab addresses, or targets you explicitly list in
  `scope.json`, can be touched.
- **Approval guard**: risky actions (sqlmap, hydra, form posts, clicks, typing,
  uploading, installing) need your approval or `--yes`.
- **No secrets in the repo**: API keys stay in environment variables.

See [SECURITY.md](SECURITY.md) for the full security notes.

## What is kept out of the repository

To keep your data safe, Argus never commits engagement data:

| Not in the repo | Where it stays |
|---|---|
| `evidence/` - logs, screenshots, cookies, hashes, dumps | Your machine only |
| `scope.json` - your real target list | Your machine only (only `scope.example.json` is published) |
| Session notes, handoff files, archives | Your machine only |

API keys are read from environment variables, never from files in the repo.
If you fork this project, keep it private while it contains engagement notes.

---

## Want the technical details?

- [SKILLS_RESEARCH.md](SKILLS_RESEARCH.md) - the skills and agent designs Argus is built from
- [STATUS.md](STATUS.md) - what is implemented and tested
- `argus/` - the source code (start with `planner.py` and `skills/`)

---

## License

Released under the [MIT License](LICENSE).
