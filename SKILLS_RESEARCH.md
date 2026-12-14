# Argus Skills Research — GitHub Deep Dive

Researched: 2026-12-07. Purpose: find the best skill libraries and agent patterns to grow Argus into a full autonomous pentest agent.

## 1. Sources studied

### Agent-native pentest frameworks
| Repo | What it is | Best idea to take |
|---|---|---|
| `silicon-works/opensploit-plugin` | OpenCode-native pentest plugin. 11 agents (orchestrator + recon, enum, exploit, post-ex, reporting, research, build, captcha, validator, tool-runner), TVAR reasoning, engagement state, MCP tools in Docker. | Hierarchical sub-agents + shared engagement state injected into every prompt; validated-engagement memory (`save_solve` / `solve_search`). |
| `usestrix/strix` | The leading open-source autonomous pentest agent (~74k stars). Docker Kali sandbox, Caido proxy, browser, shell, Python exploit runtime, SARIF + report output. | Proof-of-concept validation: never report a finding without a working PoC; per-run artifacts (`run.json`, `vulnerabilities.json`, `findings.sarif`, report). |
| `GreyDGL/PentestGPT` | USENIX'24 research ancestor; v1.0 is agentic (multi-stage pipeline, session persistence, Docker). | Pentesting Task Tree (PTT): explicit task tree that the agent updates as it learns; stage pipeline recon → exploit → walkthrough. |
| `aliasrobotics/cai` (archived) | Cybersecurity AI framework: Agent/Tool/Pattern abstraction, ReACT loop, 6 kill-chain tool categories, guardrails, HITL. | Agent = sensors (tools) + reasoning + actuators; patterns (swarm, hierarchical, chain-of-thought); input/output guardrails. |
| `AxeForce/strix-pentest` (skill) | Strix-inspired SKILL.md workflow: intake → auth preflight → route → coverage ledger → parallel discovery workers → ONE batch validator → report. | Workers return *candidates*, never confirmed vulns; exactly one validator after discovery; proof levels L0-L4; "no findings" only reportable with coverage. |

### Skill libraries for coding agents
| Repo | Size | Notable |
|---|---|---|
| `hardw00t/ai-security-arsenal` | 12 skills | Thin router SKILL.md (150-250 lines) + lazy-loaded `workflows/ methodology/ payloads/ references/ examples/ templates/ schemas/finding.json`. |
| `ajtazer/heckit` | 314 skills/agents | 239 skills: web 101, AD 17, wireless 15, exploitation 14, privesc 13, network 11, cloud 10, methodology 9, evasion 8, post-ex 7, recon 7, reporting 7, supply-chain 6, credential 4, ai-llm 3, crypto 3, mobile 3, ctf 1. |
| `26zl/cybersec-toolkit` | 880 skills + MCP | 670+ tools installer, MCP server in Kata VM sandbox, authorization-gated execution, 754 skills from Anthropic-Cybersecurity-Skills. |
| `NoorQureshi/security-skills` | 206 skills / 23 domains | Scope-ROE gate first, attack-scenario planning, evidence hygiene, reporting. |
| `thenothing0/security-skills-collection` | 198 skills | Built from 2,750+ disclosed HackerOne/GitHub bounty reports; per-skill grading rules + false-positive filters + volume limits. |
| `transilienceai/communitytools` | 26 skills | 100% (104/104) on a CTF benchmark via pure markdown skills; coordinator/executor/validator roles. |
| `buanakeling12/bug-bounty-agent-skills` | 86 skills | Scoping → recon → hunting → validation → triage → reporting phases. |
| `murrtada/bug-bounty-agent-skills` | 93 skills | 7-question verify-or-kill triage gate. |
| `0x0pointer/skills` (agent-smith) | chained skills | `/pentester` → `/api-security` → `/ai-redteam` self-chaining; methodology-first (OWASP/ASVS/ATT&CK). |
| `humaidhahm/opencode-pentester` | 12 agents, 90 attack categories | SQLite findings DB with cross-session correlation, 8-section report. |
| `H-mmer/pentest-agents` | 50 agents, 26 commands | Autonomous hunt loops, A→B exploit-chain builder, 7-question gate, persistent brain. |
| `frendysanusi/agent-pentest-skills` | 18 vuln classes | 6-gate validation, OWASP WSTG mapping, per-engagement state dir. |
| `zyphr-labs/bounty-harness` | 48 skill packages | Thin harness/fat skills; tool registry with risk tiers; autonomous campaign `bb-hunt`. |

### MCP tool servers (tool layer)
- `tidynest/raven-nest-mcp` (Rust): 46 typed tools over 22 tools + Metasploit; the key idea is **typed fields instead of a shell** so the model cannot invent flags.
- `openbashok/pentest-mcp`, `parrotsec/mcpwn`, `halilkirazkaya/pentester-mcp` (235 tools), `sudohakan/kali-mcp-server` (36 tools), `hackersatyamrastogi/pentesting-cyber-mcp` (50 servers).

## 2. Patterns worth adopting in Argus

1. **Thin router + lazy content** (hardw00t): keep each skill playbook short; load payloads/references only when needed.
2. **Candidates vs validated findings** (strix-pentest, strix, transilience): discovery workers produce candidates; a single validator confirms with reproduction. Proof levels L0-L4.
3. **Coverage ledger**: track what was tested; never claim "no findings" without coverage.
4. **Engagement state** (opensploit, CAI): one blackboard (hosts, ports, creds, findings) shared across skills and injected into context.
5. **Validated-engagement memory** (opensploit): store canonical solves and search them for similar future targets.
6. **Scope gate first** (NoorQureshi, frendysanusi): refuse anything outside authorized scope before the first request.
7. **Verify-or-kill triage** (murrtada, H-mmer): 7-question gate before writing a finding.
8. **Task tree** (PentestGPT): maintain a PTT of open/blocked/solved tasks rather than a flat history.
9. **Typed tool calls over raw shell** (raven-nest): parameters validated by the registry.
10. **Evidence hygiene**: redact secrets, keep reproducible requests/responses per finding.

## 3. Argus skill catalog (proposed)

### P0 — core loop (already partly implemented)
- `recon` ✅ nmap ports
- `web_detect` ✅ fingerprint
- `http_session` ✅ cookie-preserving hands
- `browser_session` ✅ selenium/http fallback
- `report` ✅ markdown report
- `findings_validate` ⬜ reproduce every candidate before reporting (proof level L2+)

### P1 — web app exploitation (next to build)
- `sqli` — error/union/blind/time-based probes (DVWA + generic params)
- `xss` — reflected/stored/DOM payload canaries
- `command_injection` ✅ (inside `dvwa_exploit`; generalize)
- `file_upload` — extension/content-type/polyglot bypass
- `lfi_rfi` — traversal payloads
- `csrf` — token absence checks
- `idor` — sequential id sweep on discovered objects
- `auth_probe` — default creds, weak session ids, JWT none/alg confusion
- `dir_enum` — ffuf/gobuster with per-status filtering

### P2 — depth and platform
- `privesc_linux` / `privesc_windows` (linpeas/winpeas, SUID, sudo, cron)
- `credential_attack` (hydra, john, hashcat)
- `ad_enum` (enum4linux, netexec, impacket)
- `sqlmap_deep` (approval-gated)
- `cloud_misconfig`, `container_security`
- `api_security` (BOLA/BFLA/mass assignment)
- `llm_security` (prompt injection surface)
- `mobile` (apk pipeline)

## 4. Implementation notes for Argus

- Add `skills` as data: each `argus/skills/<name>.py` exposes a `Skill` subclass with `propose/observe/done`. The planner already supports this.
- Add a `Validator` component before `report`: takes every candidate fact, re-runs the minimal reproduction, marks `validated / potential / false_positive / duplicate`.
- Extend `Memory` with a `solves` table (canonical solve docs) and `solve_search`.
- Keep every new skill scope-gated through `ToolRegistry` and approval-gated through `safety.DESTRUCTIVE_ACTIONS`.

## 6. What was actually integrated into Argus (this session)

| Pattern / skill | Source | Where it lives in Argus |
|---|---|---|
| Proof levels L0-L4 + verdicts (validated/potential/false_positive/duplicate) | strix-pentest, strix | `argus/validator.py` |
| 7-question triage gate | murrtada / H-mmer skill libs | `argus/validator.py` (`TRIAGE_QUESTIONS`) |
| Pentesting Task Tree | PentestGPT (PTT) | `argus/tasktree.py`, wired into the planner |
| Validated-engagement memory (`save_solve` / `solve_search`) | opensploit-plugin | `argus/memory.py` (`solves` table) |
| Thin skill state machines (`propose/observe/done`) | hardw00t, transilience | `argus/planner.py` + `argus/skills/*` |
| Content discovery (ffuf) | strix sandbox, heckit web skills | `argus/skills/web_enum.py` (`DirEnumSkill`) |
| Union/error SQLi probing + row extraction | opencode-pentester, PentestGPT | `argus/skills/web_enum.py` (`SqliSkill`) |
| Command-injection flag extraction | DVWA methodology | `argus/skills/dvwa.py` |
| Scope gate + approval gate | NoorQureshi, frendysanusi | `argus/safety.py`, `argus/registry.py` |
| CVSS v3.1 base scoring | pentestkit, ptai | `argus/cvss.py` |
| SARIF 2.1.0 export | strix, pentestkit | `argus/validator.py` |
| Out-of-band callbacks (OAST) | pentestkit, Oihk | `argus/oast.py` |
| Surface mapping (links/forms -> endpoint inventory) | strix, heckit | `argus/skills/web_probes.py` (`SurfaceSkill`) |
| XSS / LFI / IDOR / SSRF probes | heckit web skills, 0x0pointer | `argus/skills/web_probes.py` |
| Nuclei integration | strix sandbox, cybersec-toolkit | registry tool `nuclei` (`--nuclei`) |
| File-upload RCE (extension + polyglot bypass) | pentestkit, heckit | `argus/skills/upload.py` |
| Default-credential probing | ptai authenticated flow | `argus/skills/auth.py` (`AuthProbeSkill`) |
| JWT decode / alg=none / HS256 cracking | heckit web skills | `argus/jwt_tools.py`, `argus/skills/auth.py` (`JwtSkill`) |
| Privesc enumeration over a foothold | hackt00t, Oihk privesc catalog | `argus/skills/privesc.py` |
| AD/SMB anonymous enumeration | heckit AD skills, raven-nest | `argus/skills/ad.py` |

## 7. Selected reading order
1. `silicon-works/opensploit-plugin` (closest to Argus' native stack)
2. `usestrix/strix` (gold standard for PoC-validated agentic pentesting)
3. `hardw00t/ai-security-arsenal` (skill file architecture)
4. `murrtada/bug-bounty-agent-skills` (triage discipline)
5. `tidynest/raven-nest-mcp` (typed tool layer)

## 8. Second research pass (2026-12-08)

New sources reviewed for gaps (XXE, API, OSINT, deserialization, race, CORS, open redirect):

| Repo | What it offers | Argus use |
|---|---|---|
| `smartworldarafath/REA_Skill` | 63 PayloadsAllTheThings payload skills (XXE, deserialization, smuggling, CORS, open redirect, race...) | Payload reference for upcoming probes |
| `akashrpatil/awesome-offensive-security-skills` | 191+ offensive skills incl. XXE OOB, CSRF bypasses, race conditions, host header, cache poisoning | Next probe batch |
| `six2dez/burp-ai-agent` | Burp-driven agent with a severity-class table (SQLi/CMDI/SSTI/XXE/NoSQL/LDAP...) | Classification vocabulary |
| `semgrep/skills` | Secure-code patterns per vuln class | Defensive review (blue team) |
| `smixs/osint-skill`, `frangelbarrera/osint-agent-skills` | OSINT methodology, 5-phase intelligence cycle | Future OSINT skill |
| `farmage/opencode-skills`, `composio-community/opencode-skills` | OpenCode SKILL.md layout and installers | Packaging conventions |
| `qyb156/PoisonedSkills` | 1,070 adversarial skill samples (supply-chain poisoning) | Why third-party skills must be vetted |

Integrated from this pass: SSTI probe (`{{7*7}}` canary), CORS/open-redirect probes pending,
blue-team audit (`blue_audit`), cloud enumeration (`cloud_enum`), Windows privesc (`windows_privesc`),
and the msfvenom payload builder (Android/Windows/Linux/macOS).

## 9. Third research pass (2026-12-14) — API, headers, LLM01

Live GitHub pass (methodology adapted, no third-party code copied):

| Source | What it offers | Argus use |
|---|---|---|
| `todordev/pentesting-skills` / `yaklang/hack-skills` | 101-102 skill indexes; `api-sec` router, `api-recon-and-docs`, `api-authorization-and-bola` | New `ApiDocsSkill`: OpenAPI/Swagger discovery + GraphQL introspection (GET, bounded, L1) |
| `briiirussell/cybersecurity-skills` (`prompt-injection`) | Direct/indirect injection probes, confirmed vs needs-validation split, MCP tool-poisoning checks | New `PromptInjectionSkill` (OWASP LLM01): operator-opt-in only (`llm_chat_endpoint` fact + approved run), L1-only candidates |
| `GenAI-Security-Project/GenAI-LLM-Top10` (2026) | LLM01 Prompt Injection … LLM10 Improper Output Handling | LLM01 probe taxonomy; LLM06 excessive agency already mitigated by advisor allow-list + target pinning |
| `OWASP/secure-agent-playbook`, `LLMSecurity/awesome-agent-skills-security` | Agent/skill supply-chain risks (AST01/AST02), SkillGuard/skillwall scanners | Roadmap: vet skill packs before load (allow-list already in `skillpack.validate_pack_argv`); pin tool definitions |
| `projectdiscovery/subfinder`, `katana`, `nuclei-templates` | Passive subdomain enum; JS-aware crawler; 12k templates | `subfinder` added to recon pack + binary allow-list (guarded, fails closed if absent). katana/dalfox not installed on this host — roadmap only |
| `TerminalSkills/skills` (`ai-pentesting`), `brovar/10x-pentest`, `ahmdobeidat/pentest-skills` | Lifecycle pipelines, file-driven chained stages, scope-kickoff hooks | Already Argus-shaped: scope gate → task tree → validator → report; coverage ledger remains backlog |
| `hahwul/dalfox`, `n4uu/snitch` | DOM/AST-verified XSS; chained recon with dedup + diff alerts | Roadmap: dalfox pack once binary present; snitch-style diff is covered by `assessment compare` |

Also integrated this pass (completed hardening backlog):
- `SecurityHeadersSkill` (CSP/framing/nosniff/HSTS/Referrer/Permissions, one grouped L1 candidate).
- Planner exception safety: raising `propose/done/observe/dispatch` degrades to a failed step,
  malformed proposals validated, recovery retries count against `max_steps`.
- Audit hash-chain: per-path cross-instance lock (fresh `AuditLog` per store call used to fork the chain).
- Store: atomic JSON writes, raw-suffix validation, corrupt-line logging, evidence append lock.
- Providers: 1 MiB response cap, clamped timeout, model-list cap.
- Reports: Markdown cell/heading escaping + length caps (HTML was already escaped).
- `hash_crack`: full-hash digest filenames (prefix collisions cross-mapped passwords), input caps, john failures handled.
- `HttpSession.post`: JSON-body + headers support (GraphQL/LLM probes), backward compatible.

Verified: `python3 -m unittest discover -s tests -q` → 164 tests OK
(150 prior + 14 new in `tests/test_api_security.py`), plus a live loopback
smoke run of the three new skills against a local HTTP fixture.
