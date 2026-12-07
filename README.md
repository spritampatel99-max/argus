# Pentest Argus (Kali)

Argus is an autonomous pentest agent scaffold:
- **Planner/Executor** (`argus/planner.py`) - skills propose one action at a time, results are observed and recorded, failures are recovered from. Every step is tracked in a **Task Tree** (`argus/tasktree.py`) and candidates pass a **Validator** (`argus/validator.py`) with proof levels L0-L4 and a 7-question triage gate before they can be reported.
- **Tool registry** (`argus/registry.py`) - every capability is dispatched through one table that enforces scope and approval centrally.
- **Brain** (`argus/brain.py`) - allow-listed CLI runner (`ping`, `nmap`, `curl`, `ffuf`, `sqlmap`).
- **Browser hands** (`argus/browser.py`) - Selenium/Chromium with an automatic HTTP fallback; navigate, read, click, type, screenshot, cookies.
- **HTTP hands** (`argus/http_client.py`) - cookie-preserving requests session used by web skills.
- **GUI agent** (`argus/gui_agent.py`) - desktop screenshots, OCR, approval-gated click/type.
- **Memory** (`argus/memory.py`) - SQLite facts, run history, and validated solves (`save_solve` / `solve_search`).
- **Validator** (`argus/validator.py`) - proof levels L0-L4, 7-question triage gate, CVSS v3.1 scoring and SARIF export.
- **Recovery engine** (`argus/recovery.py`) - self-healing: diagnoses a failed step (missing tool, timeout, refused connection, denied access...), retries with an alternative tool or installs the missing one, and stores the lesson in memory so later runs reuse it (`python3 main.py lessons`).
- **OAST** (`argus/oast.py`) - out-of-band callback listener that proves blind SSRF/XXE/RCE.
- **LLM brain** (`argus/llm.py` + `argus/skills/advisor.py`) - optional reasoning layer over any OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, Groq, OpenRouter...). The advisor can only pick read-only tools; approvals stay with the registry. Without an endpoint the agent runs on its deterministic skills.
- **Safety gate** (`argus/safety.py`) - scope enforcement (private/lab ranges or `scope.json`) and approval for destructive actions.
- **Evidence store** (`argus/evidence.py`) - logs, screenshots, task/result JSON, `findings.md`.
- **Skills** (`argus/skills/`) - `recon`, `web_detect`, `dir_enum`, `dvwa_exploit`, `sqli_probe`, plus report generation. Roadmap in `SKILLS_RESEARCH.md`.

## Quick start
```bash
cd /home/kali/Desktop/opencode/pentest-argus
python3 main.py status
python3 main.py agent <LAB-IP> --yes --max-steps 40   # autonomous run
python3 main.py memory                               # past runs + facts

# With an LLM brain (any OpenAI-compatible endpoint):
python3 main.py agent <LAB-IP> --yes \
  --llm-url http://localhost:11434/v1 --llm-model qwen2.5:14b
# or export ARGUS_LLM_BASE_URL / ARGUS_LLM_MODEL / ARGUS_LLM_API_KEY
```

Classic single actions still work:
```bash
python3 main.py ping 127.0.0.1
python3 main.py nmap 127.0.0.1
python3 main.py screenshot --label test
python3 main.py demo 127.0.0.1
```

## How a run works
1. `recon` nmaps the target and records open ports.
2. `web_detect` fingerprints the web app.
3. `dir_enum` fuzzes for hidden paths.
4. `surface` maps links/forms into an endpoint + parameter inventory.
5. App-specific skills (e.g. `dvwa_exploit`, `sqli_probe`) log in, exploit, and extract flags.
6. Per-class probes (`xss_probe`, `lfi_probe`, `idor_probe`, `ssrf_probe` with OAST callbacks, optional `nuclei`) test the discovered parameters and feed the validator.
7. If an LLM endpoint is configured, `llm_advisor` reasons over the facts and picks further read-only actions.
8. A Markdown report and a SARIF file are written to `evidence/` and flags go to `evidence/findings.md`.

### Local LLM brain with Ollama
```bash
ollama serve &                 # OpenAI-compatible API on :11434
ollama pull qwen2.5:7b
python3 main.py agent <LAB-IP> --yes \
  --llm-url http://localhost:11434/v1 --llm-model qwen2.5:7b
```

## Safety
- Targets must be private/lab addresses or listed in `scope.json` (copy `scope.example.json`).
- Destructive actions (sqlmap, hydra, form posts, clicks...) require `--yes` or interactive approval.
- Use only on authorized targets.
