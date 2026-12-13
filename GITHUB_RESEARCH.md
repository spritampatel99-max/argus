# GitHub Research — Powerful Scripts for Future Argus Integration

This document lists high-value open-source shell / Python security scripts discovered via GitHub research
that can be bundled into Argus as `argus/shell-skills/` or wrapped as Argus skill packs in future releases.

All are for **authorized lab use only**.

---

## 1. Privilege Escalation Enumeration (Linux)

| Script | Repo | What it gives | Argus integration idea |
|--------|------|---------------|------------------------|
| **LinPEAS** | `carlospolop/PEASS-ng` (linPEAS) | The most widely used Linux privesc enumerator; colors misconfigurations, checks kernel, SUID, sudo, cron, Docker, paths | Download `linpeas.sh` into `shell-skills/`, run via `local_shell`, parse output for privesc facts + flags |
| **LinEnum-ng** | `strikoder/LinEnum-ng` | OSCP-oriented, stable; detects kernel exploits, GTFOBins, K8s misconfigs | Alternative lightweight privesc enumerator |
| **linux-smart-enum** | Various forks of `diego-treitos/linux-smart-enum` | Detailed privilege escalation checks, multiple verbosity levels | Complement to LinPEAS |
| **pspy** | `DominicBreuker/pspy` | Monitor Linux processes without root; detects cron jobs and scheduled tasks | Long-running cron/vector discovery over a foothold |

**Priority:** LinPEAS first — it is the single most useful privesc script and already present on this Kali host at `/usr/share/peass/linpeas/linpeas.sh`.

---

## 2. Web Application Testing (Shell / Bash-first)

| Script | Repo | What it gives | Argus integration idea |
|--------|------|---------------|------------------------|
| **arrow** | `dpereowei/arrow` | Bash-first toolkit for rapid recon + PoC testing; XSS, SQLi, command-injection probes with optional sqlmap handoff | Merge arrow's XSS/SQLi/command-injection probe logic into `web_probes.sh` |
| **Recon-tool** | `st4ns3c/Recon-tool` | Single-file Bash recon pipeline: passive OSINT → vuln discovery | Source for additional recon.sh checks (Wayback, gau, subdomain enum) |
| **Recon_Bug_Bounty** | `Ranga428/Recon_Bug_Bounty` | Subdomain enum, URL harvesting, tech fingerprinting, dir fuzzing, screenshots, markdown report | Reporting template ideas for Argus findings.md |

---

## 3. Reconnaissance & Network

| Script | Repo | What it gives | Argus integration idea |
|--------|------|---------------|------------------------|
| **Recon** | `dirsoooo/Recon` | Full recon using common tools (nmap, nikto, dirb, etc.) | Additional nmap/nikto flags for recon.sh |
| **masscan** | Various | Extremely fast TCP/UDP port scanner | Faster alternative to `nmap -p-` for large scopes |

---

## 4. Credentials / Password Attacks

| Script | Repo | What it gives | Argus integration idea |
|--------|------|---------------|------------------------|
| **hashcat / john examples** | Various | Rule-based cracking | Extend `creds` pack with rule files |

---

## 5. Suggested Argus Shell-Skill Roadmap

1. **Phase 1 (immediate):** Bundle `linpeas.sh` → `shell-skills/linpeas.sh`; run via `local_shell`, parse privesc facts.
2. **Phase 2:** Add `arrow`-style XSS/SQLi/command-injection probes to `web_probes.sh`.
3. **Phase 3:** Add `pspy`-style cron monitoring over a webshell foothold.
4. **Phase 4:** Wrap LinEnum-ng as an alternative privesc pack skill.

---

## How to add a script to Argus

1. Drop the script (executable) into `argus/shell-skills/<name>.sh`.
2. It is auto-discovered by `argus/shell_skill_runner.py` (`load_shell_skills`).
3. Run it with: `python3 main.py agent <TARGET> --yes --shell-skills <name>`.
4. Findings flow through the same validator / memory / report pipeline as Python skills.
