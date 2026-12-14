---
description: Show ARGUS platform, toolkit, provider and specialist health
---

Run these read-only commands from the ARGUS repository and summarize the output:

1. `python main.py platform --json`
2. `python main.py toolkit status --json`
3. `python main.py providers --json`
4. `python main.py integrations list --detect`

Report, in plain language:
- the operating system, version, architecture and user context;
- whether the Cyber AI Toolkit USB was detected and validated;
- Ollama / FreeLLMAPI availability and configured models (free-only);
- which specialists are ready, missing, or need configuration.

Do not install anything. Do not start any scan.
