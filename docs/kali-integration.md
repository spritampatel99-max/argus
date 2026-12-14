# Use ARGUS on any Kali system

This is the user-space integration path. It needs **no sudo**, installs **no
security tools**, downloads **no models**, and runs **no scans**. It links this
checkout into your Kali account so `argus` works from any terminal.

## 1. Get the repository

```bash
sudo apt-get update && sudo apt-get install -y git   # only if git is missing
git clone https://github.com/spritampatel99-max/argus.git ~/Projects/argus
cd ~/Projects/argus
```

If you already have a checkout, just `cd` into it. Keep it updated with
`git pull`.

## 2. Preview, then integrate

```bash
bash scripts/integrate-kali.sh            # plan only — prints every change
bash scripts/integrate-kali.sh --yes      # applies changes under $HOME
```

What `--yes` does:

| Action | Location |
|---|---|
| Writes an `argus` launcher | `~/.local/bin/argus` |
| Reuses system Python packages (no downloads) | system Python |
| Installs the OpenCode skill + 3 commands | `~/.config/opencode/` |
| Creates the host data root | `${XDG_DATA_HOME:-$HOME/.local/share}/cyber-ai-toolkit/` |
| Runs a detect-only health check | read-only |

Make sure `~/.local/bin` is on your `PATH` (Kali usually adds it after a
re-login; otherwise add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc`).

If a core Python module is missing, the script stops and prints the exact
`pip install` command for you to review. Only if you explicitly approve it:

```bash
bash scripts/integrate-kali.sh --yes --pip
```

## 3. Verify

```bash
argus doctor
argus integrations list --detect
argus toolkit status
```

`doctor` is detect-only. It exits non-zero when optional tools or AI providers
are absent — that is a health report, not a failure of the integration.

Version checks have a generous timeout (90 s by default). On a busy machine you
can raise it, e.g. `ARGUS_DETECT_TIMEOUT=180 argus doctor`. Tools whose version
query times out are reported as detected with a warning, not as missing.

## 4. Optional: Cyber AI Toolkit USB

Plug in a toolkit USB (the root contains `CYBER_AI_TOOLKIT/manifest/toolkit.yaml`).
Detection is by marker and device characteristics, not by drive letter:

```bash
argus toolkit status --json
bash /media/$USER/MYUSB/CYBER_AI_TOOLKIT/scripts/start-kali.sh --argus "$HOME/Projects/argus"
```

The USB holds configuration only. All assessment data goes to the host data
root; writes to the toolkit USB are refused.

## 5. Use with OpenCode

After integration, restart OpenCode. Available commands:

- `/argus-status` — health and readiness
- `/argus-scan` — guided, authorized assessment
- `/argus-report` — render a saved assessment report

OpenCode chooses the model; ARGUS owns scope, authorization, approvals,
execution, evidence and reporting.

## 6. Remove the integration

```bash
bash scripts/integrate-kali.sh --uninstall          # preview
bash scripts/integrate-kali.sh --uninstall --yes    # remove launcher/venv/assets
```

Host data (evidence/reports/config) is intentionally kept.

## Safety rules

- Only test systems you own or have written authorization for.
- Active steps require `--approve active`; destructive steps require
  `--approve destructive`.
- ARGUS never installs tools or downloads models by itself.
- Free-only AI policy: Ollama / FreeLLMAPI are detected, never subscribed.
