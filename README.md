# Argus — Simple Security Testing Toolkit

Argus helps you test the security of computers and websites **that you own or have permission to test**. It runs security tools, checks websites for common problems, saves notes, and creates reports — all in one place.

> ⚠️ Only use Argus on systems you own or have written permission to test.

---

## What Argus does (in plain English)

- **Scan** a computer to find open doors (ports)
- **Check websites** for common problems like weak logins or unsafe file uploads
- **Try safe attacks** to see if a website or computer can be tricked
- **Find hidden flags** (secret text used in practice labs)
- **Save everything** so you can review what you found

---

## Quick start

### 1. Install
```bash
bash scripts/install.sh --yes
```

### 2. Check that tools are ready
```bash
python3 main.py status
```

### 3. Run a test on your lab machine
Replace `10.0.0.5` with your lab's IP address:
```bash
python3 main.py agent 10.0.0.5 --yes
```

The `--yes` flag means: *"I confirm this is my own lab and I have permission to test it."*

### Use ARGUS from any Kali user account (no sudo, no downloads)

```bash
git clone https://github.com/spritampatel99-max/argus.git ~/Projects/argus
cd ~/Projects/argus
bash scripts/integrate-kali.sh          # preview
bash scripts/integrate-kali.sh --yes    # add ~/.local/bin/argus + OpenCode assets
argus doctor                            # detect-only health check
```

Full guide: [`docs/kali-integration.md`](docs/kali-integration.md). The
integration reuses installed Python packages, refuses to install tools or
models silently, and keeps all evidence on the host (never on the toolkit USB).

---

## Simple commands

| What you want to do | Command |
|---------------------|---------|
| See available tools | `python3 main.py status` |
| Run a full test | `python3 main.py agent <IP> --yes` |
| See past results | `python3 main.py memory` |
| See learned fixes | `python3 main.py lessons` |

---

## Ready-made test plans (agent profiles)

Instead of picking tools one by one, you can choose a ready-made plan:

```bash
python3 main.py agent <IP> --yes --agent web        # test a website
python3 main.py agent <IP> --yes --agent recon      # scan a computer
python3 main.py agent <IP> --yes --agent full       # try everything
```

Available plans: `recon`, `web`, `api`, `ad`, `creds`, `privesc`, `cloud`, `wireless`, `blue`, `network`, `payload`, `shell`, `owasp`, `full`.

---

## Shell skills (simple bash scripts)

These are small scripts you can add to any test:

| Skill | What it checks |
|-------|----------------|
| `recon` | Open doors (ports), website names, folders |
| `web_probes` | Website tricks like fake logins or hidden files |
| `privesc` | Ways to get higher access on a computer |
| `flag_hunter` | Hidden secret text (flags) |
| `upload_rce` | Unsafe file uploads on websites |
| `ssh_privesc` | Access over SSH |
| `polyglot` | Tools written in C, Go, Rust, and more |

Example:
```bash
python3 main.py agent <IP> --yes --shell-skills recon,web_probes,flag_hunter
```

---

## Specialist integrations (ATHENA, HERMES, ECHO, VIGIL, VANGUARD)

Argus can coordinate five external security tools. Argus does **not** install or
download them. Check what is present, then run an assessment with a written
authorization reference and an explicit allow-list:

```bash
python main.py integrations list --detect
python main.py assessment run 127.0.0.1 --profile methodology \
  --authorization LAB-2026-001 --allow 127.0.0.1
python main.py assessment report latest --format markdown --out report.md
python main.py assessment triage latest <finding_id> --status confirmed --note "reproduced"
python main.py assessment compare <old_id> <new_id>
```

Reports also export as styled HTML (`--format html`) and SARIF
(`--format sarif`) for CI/code-scanning. Install as a package with
`pip install -e ".[dev]"` (provides the `argus` command), or run
`python main.py ...` straight from the repo root.

| Name | Tool | What it adds |
|------|------|--------------|
| ATHENA | Claude-BugHunter | Methodology, triage and reporting checklists |
| HERMES | SpiderFoot | OSINT and attack-surface intelligence |
| ECHO | Sherlock | Username / public-profile discovery |
| VIGIL | Nuclei | Template-based vulnerability and exposure checks |
| VANGUARD | Strix | AI-assisted application assessment (Docker + LLM) |

Active steps stay blocked until you add `--approve active`; destructive steps
need `--approve destructive`. Missing tools appear as blocked tasks with a clear
message instead of crashing the run.

- Full guide: `docs/INTEGRATIONS.md`
- Architecture: `docs/ARCHITECTURE.md`
- Licensing and attribution: `docs/LICENSING.md`
- Writing an adapter: `docs/ADAPTERS.md` · Contributing: `CONTRIBUTING.md`

---

## Safety rules

1. **Only test systems you own or have permission to test.**
2. **Risky actions need your approval.** Argus will ask before doing something that could change or break something.
3. **No secrets are saved in this project.** Keys and passwords stay on your computer only.
4. **Your test data stays private.** Logs, screenshots, and notes are saved on your machine, not uploaded anywhere.

---

## Where your data stays

| What | Where |
|------|-------|
| Logs and screenshots | Your computer only (`evidence/` folder) |
| Your target list | Your computer only (`scope.json`) |
| Notes and archives | Your computer only |

---

## Learn more

- `GITHUB_RESEARCH.md` — ideas for adding more tools later
- `SECURITY.md` — full safety rules
- `argus/` — the code (if you want to look under the hood)

---

## License

Released under the [MIT License](LICENSE).
