# Argus 4.0 - AI Pentest Agent (Skill Packs)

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
- **Skill packs** - 156 declarative skills across 11 packs (recon, web, creds, AD, privesc, cloud, wireless, blue, network, payload, shell)
- **Agent profiles** - 14 ready-made agents (`recon`, `web`, `api`, `ad`, `creds`, `privesc`, `cloud`, `wireless`, `blue`, `network`, `payload`, `shell`, `owasp`, `full`)
- **Flag hunter** - bounded, multi-vector flag search through a webshell or SSH foothold, with base64 peeling
- **Container audit** - capability, mount, socket, device and namespace triage for containerized labs

---

## Skill packs and agent profiles

Argus core skills are Python state machines. The 4.0 catalog adds a
declarative layer: YAML packs describe small skills (an allow-listed CLI tool,
an HTTP probe, an SSH check) and agent profiles choose which packs a run loads.
Everything still dispatches through the same scope guard and approval gate.

```bash
python3 main.py skills                      # whole catalog
python3 main.py skills --pack web --limit 20
python3 main.py skills --show web-lfi-passwd
python3 main.py agents                      # agent profiles
python3 main.py agent 10.0.0.5 --yes --agent web
python3 main.py agent 10.0.0.5 --yes --packs ad,creds --skill-tags kerberos
```

| Pack | Skills | Focus |
|---|---|---|
| recon | 18 | host discovery, nmap, DNS, web fingerprinting |
| web | 25 | OWASP probes, LFI, SQLi, XSS, upload, API |
| creds | 14 | anonymous access, hydra, SSH/HTTP logins |
| ad | 16 | SMB/LDAP/Kerberos, BloodHound, Kerberoast |
| privesc | 17 | Linux privesc enumeration over SSH |
| cloud | 13 | AWS/GCP/Azure/Kubernetes + IMDS |
| wireless | 9 | Wi-Fi/Bluetooth reconnaissance |
| blue | 11 | defensive audit and log triage |
| network | 11 | services, SNMP, NFS, discovery, capture |
| payload | 8 | msfvenom payload generation |
| shell | 14 | approval-gated shell post-exploitation and local pipelines |

### Bash shell skills (`argus/shell-skills/`)

In addition to declarative YAML pack skills, Argus loads **Bash shell skills**
from `argus/shell-skills/`. They run through the same approval-gated
`local_shell` tool (never a raw shell on the target), substitute `{target}`,
`{base_url}`, `{wordlist}`, `{lhost}`, `{lport}` placeholders with `shlex.quote`,
and refuse catastrophic host-wide commands.

| Shell skill | Focus |
|-------------|-------|
| `recon` | ping, nmap top/full ports, DNS, whois, whatweb, nikto, ffuf fuzzing |
| `web_probes` | SQLi error/UNION, XSS reflection, LFI /etc/passwd & flag file, command injection, open redirect, CORS |
| `privesc` | identity, sudo NOPASSWD, SUID, capabilities, cron, writable auth files, Docker sockets, kernel |
| `flag_hunter` | bounded flag search (ICSS{...}, THM{...}, etc.) incl. base64 peeling through a foothold |
| `upload_rce` | DVWA-style PHP webshell upload + execution proof |
| `ssh_privesc` | SSH privesc enumeration + flag hunt |

Run shell skills with:

```bash
python3 main.py agent 10.0.0.5 --yes --shell-skills recon,web_probes,privesc,flag_hunter
python3 main.py agent 10.0.0.5 --yes --shell-skills upload_rce  # needs DVWA login/upload URLs
```

Pack commands run from a fixed binary allow-list with argv arrays by default.
Exploit-tagged skills require `--yes` or approval. Add your own pack by dropping
a YAML file in `argus/packs/` and a profile in `argus/agents/agents.yaml`. Add
your own shell skill by dropping an executable `.sh` in `argus/shell-skills/`.

## Polyglot pentest toolkit (`argus/polyglot/`)

Argus now includes language-specific modules showing when to use each language in
cybersecurity:

| Language | Role | Example |
|----------|------|---------|
| Python | Malware analysis, security tools, automation, network scanning, AI/ML threat detection | Core Argus (`main.py`, `argus/skills/`) |
| Bash/Shell | Linux sysadmin, automation, Unix incident response | `argus/shell-skills/*.sh` |
| C/C++ | Exploit dev, reverse engineering, memory-vuln research | `polyglot/c/bof_detect.c` (buffer-overflow offset finder) |
| Assembly | Reverse engineering, shellcode writing | `polyglot/asm/execve_sh.nasm` (x86_64 `/bin/sh` shellcode) |
| JavaScript | Web app security, XSS, browser attacks | `polyglot/javascript/xss_payloads.js` |
| SQL | Database security, SQLi, SIEM/log queries | `polyglot/sql/sqli_payloads.sql` |
| PowerShell | Windows, Active Directory, enterprise IR | `polyglot/powershell/ad_enum.ps1` |
| Go / Rust | Modern security tools, CLI tools, systems programming | `polyglot/go/port_scanner.go`, `polyglot/rust/port_scanner.rs` |

Run the compiled polyglot tools through a shell skill:

```bash
python3 main.py agent 10.0.0.5 --yes --shell-skills polyglot
```

See `argus/polyglot/README.md` and `GITHUB_RESEARCH.md` for details.

## Future integrations (see GITHUB_RESEARCH.md)

- **LinPEAS** (`carlospolop/PEASS-ng`) — bundle as `shell-skills/linpeas.sh`
- **LinEnum-ng** (`strikoder/LinEnum-ng`) — alternative privesc enumerator
- **arrow** (`dpereowei/arrow`) — bash-first web PoC probes (XSS/SQLi/cmd-injection)
- **Recon-tool** (`st4ns3c/Recon-tool`) — additional recon checks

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
