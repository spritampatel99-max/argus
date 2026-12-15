# 🛡️ Argus — the security tester that thinks before it clicks

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests: 168 passing](https://img.shields.io/badge/Tests-168%20passing-brightgreen.svg)](#)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-yellow.svg)](#)
[![5 specialist agents](https://img.shields.io/badge/Specialists-5%20agents-orange.svg)](#the-five-specialists)

> **Point Argus at a lab you own. It scans, probes, learns from failures,
> remembers past engagements — and hands you a report you can actually trust.**
> Every finding is labelled *candidate* until it's reproduced. No hype, no
> invented vulnerabilities.

> ⚠️ **Authorized use only.** Test only systems you own or have written
> permission to test. Argus enforces scope and approvals before it acts.

## ✨ Why Argus?

| | |
|---|---|
| 🎯 **Guard-railed** | Scope, authorization window and per-action approvals checked *before* anything runs. Out-of-scope = refused, with the reason on record. |
| 🧠 **Remembers** | Every run, lesson and validated solve is stored locally and reused next time. |
| 🔁 **Self-healing** | A failed step is diagnosed, remedied (e.g. switch `http→https`, install an allow-listed tool on approved runs) and retried once. |
| 📋 **Evidence-first** | Hash-chained audit log, SHA-256 evidence records, Markdown / HTML / JSON / SARIF reports. |
| 🤖 **Any LLM — or none** | Deterministic core runs fully offline. Add any LLM brain you like (below). |

## At a glance

| Area | Count | Details |
|------|------:|---------|
| Multi-specialist agents | **5** | ATHENA, HERMES, ECHO, VIGIL, VANGUARD |
| Specialist operations | **15** | `methodology`, `triage_guidance`, `report_guidance`, `passive_intel`, `active_intel`, `username_lookup`, `template_scan`, `tech_scan`, `exposure_scan`, `misconfig_scan`, `cve_scan`, `tls_scan`, `network_scan`, `app_assessment`, `exploit_validation` |
| Assessment profiles | **8** | `methodology`, `osint`, `recon`, `web`, `external`, `full`, `validate`, `custom` |
| Native agent profiles | **14** | `recon`, `web`, `api`, `ad`, `creds`, `privesc`, `cloud`, `wireless`, `blue`, `network`, `payload`, `shell`, `owasp`, `full` |
| Native skill packs | **11** | `ad` (16), `blue` (11), `cloud` (13), `creds` (14), `network` (11), `payload` (8), `privesc` (17), `recon` (18), `shell` (14), `web` (25), `wireless` (9) |
| Native skills | **156** | Runnable skills across the 11 packs (`python main.py skills`) |
| ATHENA capability categories | **11** | 48 mapped Claude-BugHunter skill refs + 44 Argus-authored checklist items |
| Supported target types | **10** | `domain`, `hostname`, `url`, `ip`, `cidr`, `asn`, `email`, `username`, `repo`, `path` |
| Report formats | **4** | Markdown, JSON, styled HTML, SARIF 2.1.0 |

## 🚀 Quick start (2 minutes)

```bash
git clone https://github.com/spritampatel99-max/argus.git
cd argus
pip install -r requirements.txt        # or: bash scripts/install.sh --yes
python3 main.py doctor                 # health check: platform, tools, providers
```

Run your first test against **your own lab** (e.g. a local VM):

```bash
python3 main.py agent 127.0.0.1 --yes          # --yes = "this is my lab, approved"
# or a ready-made plan:
python3 main.py agent 127.0.0.1 --yes --agent web
```

That's it. Results land in `evidence/` on your machine — never uploaded anywhere.

## 🤖 Use Argus with *your* LLM / coding agent

Argus works three ways. Pick one:

### Path A — No LLM at all (works offline, zero cost)
The built-in skills (recon, web probes, auth, privesc, AD, cloud…) run
deterministically. `python3 main.py agent <target> --yes` just works.

### Path B — Bring your own LLM brain (any provider)
Argus's brain speaks the **OpenAI-compatible** chat API, so any compatible
endpoint plugs in — local Ollama/LM Studio, OpenRouter, Groq, DeepSeek, OpenAI…

```bash
export ARGUS_LLM_BASE_URL="http://localhost:11434/v1"   # your endpoint
export ARGUS_LLM_MODEL="qwen2.5:14b"                     # your model
export ARGUS_LLM_API_KEY="…"                             # only if your endpoint needs one
python3 main.py agent 127.0.0.1 --yes
python3 main.py providers --json                         # check what's reachable
```

**Keys stay in your shell env — never commit them, never paste them into issues.**

### Path C — Drive Argus from your coding agent (Claude Code, Codex, Gemini, OpenCode…)

**1. Clone, then open the folder in your agent:**

```bash
git clone https://github.com/spritampatel99-max/argus.git
cd argus
pip install -r requirements.txt
```

| Your agent | Start it in this folder | How it learns Argus's rules |
|---|---|---|
| **Claude Code** | `claude` | Reads `CLAUDE.md` automatically |
| **OpenAI Codex** | `codex` | Reads `AGENTS.md` automatically |
| **Gemini CLI** | `gemini` | Reads `GEMINI.md` automatically |
| **OpenCode** | `opencode` | Reads `AGENTS.md`; bundle installs via `bash scripts/integrate-kali.sh --yes` (skill + commands + `argus` on PATH) |
| **Cursor / others** | open the folder | Open `AGENTS.md` and paste the test task below |

**2. Give it this simple first task** (copy-paste, works in any of them):

```text
You are in the Argus repo. Read AGENTS.md and follow its hard rules.
Task 1 (read-only): run `python3 main.py doctor` and
`python3 main.py integrations list --detect`, then summarize what is ready.
Task 2 (my own lab): run a methodology assessment of 127.0.0.1 with
authorization LAB-TEST-001 and allow-list 127.0.0.1 only — no active or
destructive steps. Summarize findings by severity, labelling unverified
results clearly, and show me the report path.
```

**3. Check what your agent did:**

```bash
python3 main.py assessment list                       # your runs
python3 main.py assessment report latest --format markdown
```

Argus enforces scope/approvals itself — whichever model drives it, an
out-of-scope or unapproved action is refused and logged, not executed.

## 🧭 The five specialists

Argus coordinates five specialist tools; missing ones show as *blocked* with a
clear message — never a crash, never silently simulated.

| Agent | Job |
|---|---|
| **ATHENA** | Methodology, triage & reporting guidance |
| **HERMES** | OSINT / attack-surface intel (SpiderFoot) |
| **ECHO** | Username & public-profile lookup (Sherlock) |
| **VIGIL** | Template vulnerability scanning (Nuclei) |
| **VANGUARD** | AI-assisted app assessment & validation (Strix) |

```bash
python3 main.py integrations list --detect
python3 main.py assessment run 127.0.0.1 --profile web \
  --authorization LAB-2026-001 --allow 127.0.0.1
python3 main.py assessment report latest --format html --out report.html
```

## ⌨️ Cheat sheet

| I want to… | Command |
|---|---|
| Check everything's healthy | `python3 main.py doctor` |
| Run a full test | `python3 main.py agent <target> --yes` |
| See what's tested / learned | `python3 main.py memory` · `python3 main.py lessons` |
| List skill packs & agent plans | `python3 main.py skills` · `python3 main.py agents` |
| Compare two assessments | `python3 main.py assessment compare <old> <new>` |
| Run the test suite | `python3 -m unittest discover -s tests -q` |

## 🔒 Safety, in one breath

Own-or-authorized targets only · scope allow-list enforced before execution ·
risky actions need approval · secrets redacted from logs/reports · Argus
never installs tools or downloads models on its own · all data stays local.

## 📚 Go deeper

- **Technical README** — architecture, safety model, skill system, testing, contributing: [`README_TECHNICAL.md`](README_TECHNICAL.md)
- [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`SECURITY.md`](SECURITY.md) · [`STATUS.md`](STATUS.md)

## 📄 License

MIT — see [`LICENSE`](LICENSE). Scrapers, templates and third-party tools keep
their own licenses, credited in [`docs/LICENSING.md`](docs/LICENSING.md).
