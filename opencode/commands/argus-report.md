---
description: Render the latest ARGUS assessment report on the host
---

Run from the ARGUS repository:

```
python main.py assessment report latest --format markdown --out <host-path>
```

Use a path under the host data directory (for example
`$XDG_DATA_HOME/cyber-ai-toolkit/reports/` on Kali, or
`%LOCALAPPDATA%\CyberAIToolkit\reports\` on Windows). Never write the report to
the toolkit USB.

Then present the report. Make sure it clearly separates:
- confirmed vulnerabilities,
- potential findings,
- unverified results,
- informational observations,
- false positives.
