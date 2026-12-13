# argus/polyglot/README.md
# Argus Polyglot Pentest Toolkit

This directory holds **language-specific security modules** demonstrating when to use
each language in cybersecurity, mapped to Argus skill categories.

| Language | Cybersecurity role | Files |
|----------|-------------------|-------|
| **Python** | Malware analysis, writing security tools, automation, network scanning, AI/ML threat detection | Core Argus (`main.py`, `argus/skills/`) |
| **C / C++** | Exploit development, reverse engineering, memory-vuln research, OS internals | `c/bof_detect.c` — cyclic pattern generator for buffer-overflow offset finding |
| **Assembly** | Reverse engineering, malware analysis, shellcode writing | `asm/execve_sh.nasm` — null-free x86_64 `execve("/bin/sh")` shellcode |
| **JavaScript** | Web app security, XSS, browser attacks, Node.js tooling | `javascript/xss_payloads.js` — reflected/stored/DOM XSS payloads |
| **SQL** | Database security, SQL injection, SIEM/log querying | `sql/sqli_payloads.sql` — auth bypass, UNION, blind, time-based, second-order, SIEM queries |
| **Bash / Shell** | Linux sysadmin, automation, incident response on Unix | `argus/shell-skills/*.sh` — recon, web probes, privesc, flag hunter, upload RCE |
| **PowerShell** | Windows, Active Directory, enterprise incident response | `powershell/ad_enum.ps1` — domain users, groups, GPOs, SPN accounts, DCs |
| **Go / Rust** | Modern security tools, CLI tools, secure systems programming | `go/port_scanner.go`, `rust/port_scanner.rs` — concurrent TCP port scanners |

## How Argus uses them

1. **Python** remains the orchestrator — planner, validator, memory, reports, and the skill registry.
2. **Shell skills** run through the approval-gated `local_shell` tool (`--shell-skills` flag).
3. **Polyglot files** are reference implementations. Compile/use them manually in your authorized lab:
   ```bash
   gcc argus/polyglot/c/bof_detect.c -o bof_detect
   ./bof_detect 2000 0x41424344

   nasm -f bin argus/polyglot/asm/execve_sh.nasm -o execve_sh.bin

   # SQLi: paste payloads from sql/sqli_payloads.sql into a vulnerable parameter
   # PowerShell: run ad_enum.ps1 from a domain-joined lab host
   # Go/Rust: go build / rustc the port scanner and scan your lab target
   ```

## Safety

All files are for **authorized lab use only**. No real credentials, targets, or engagement data
are stored here. See the root `SECURITY.md` for Argus safety rules.
