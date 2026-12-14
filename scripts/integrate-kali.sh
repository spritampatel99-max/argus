#!/usr/bin/env bash
# Integrate this ARGUS checkout into a Kali user account.
#
# Defaults to PLAN mode: it only prints what would change. `--yes` applies the
# changes in user space only (no sudo, no tool/model downloads, no scans).
# Optional Python packages are reused from the system installation. If any
# core module is missing, the exact pip command is printed and the script
# stops unless `--pip` was explicitly given.
set -uo pipefail

MODE="plan"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
WITH_OPENCODE=1
WITH_PIP=0
UNINSTALL=0
CHECK_ONLY=0
TOOLKIT_DIR="${ARGUS_TOOLKIT_DIR:-}"

say() { printf '%s\n' "$*"; }
hr() { say "------------------------------------------------------------"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --plan) MODE="plan" ;;
    --yes|-y) MODE="apply" ;;
    --check) CHECK_ONLY=1 ;;
    --no-opencode) WITH_OPENCODE=0 ;;
    --pip) WITH_PIP=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --toolkit) TOOLKIT_DIR="${2:-}"; shift ;;
    --repo) REPO="${2:-}"; shift ;;
    -h|--help)
      say "Usage: bash scripts/integrate-kali.sh [options]"
      say ""
      say "  --plan            show planned changes (default, no writes)"
      say "  --yes             apply changes to \$HOME only"
      say "  --check           run the ARGUS health check only"
      say "  --pip             allow pip install of missing core Python modules"
      say "  --no-opencode     do not install OpenCode skill/commands"
      say "  --toolkit DIR     use a Cyber AI Toolkit root (auto-detected by default)"
      say "  --repo DIR        ARGUS repository (defaults to this checkout)"
      say "  --uninstall       remove the launcher/venv/OpenCode assets"
      exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

[ -f "$REPO/main.py" ] || die "not an ARGUS checkout (main.py missing): $REPO"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
PYVER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
case "$PYVER" in
  3.*) ;;
  *) die "Python 3.10+ is required (found $PYVER)" ;;
esac

DATA_ROOT="${ARGUS_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/cyber-ai-toolkit}"
BIN_DIR="$HOME/.local/bin"
VENV_DIR="$DATA_ROOT/venv"
LAUNCHER="$BIN_DIR/argus"
OPENCODE_DIR="$HOME/.config/opencode"
TOOLKIT_SOURCE=""

find_toolkit() {
  [ -n "$TOOLKIT_DIR" ] && [ -f "$TOOLKIT_DIR/manifest/toolkit.yaml" ] && { printf '%s' "$TOOLKIT_DIR"; return 0; }
  local base entry
  for base in "/run/media/$(id -un)" "/media/$(id -un)" /mnt /media; do
    [ -d "$base" ] || continue
    for entry in "$base"/*; do
      [ -d "$entry" ] || continue
      if [ -f "$entry/CYBER_AI_TOOLKIT/manifest/toolkit.yaml" ]; then
        printf '%s' "$entry/CYBER_AI_TOOLKIT"; return 0
      fi
    done
  done
  return 1
}

# ------------------------------------------------------------------ health
if [ "$CHECK_ONLY" -eq 1 ]; then
  hr; say "ARGUS health check (detect-only)"; hr
  ( cd "$REPO" && python3 main.py doctor ) || true
  exit 0
fi

# ------------------------------------------------------------------ uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  hr; say "Uninstall plan"; hr
  say "  remove launcher : $LAUNCHER"
  say "  remove venv     : $VENV_DIR"
  if [ "$WITH_OPENCODE" -eq 1 ]; then
    say "  remove OpenCode : $OPENCODE_DIR/skills/argus, $OPENCODE_DIR/commands/argus-*.md"
  fi
  say "  keep host data  : $DATA_ROOT (evidence/config are never deleted)"
  if [ "$MODE" = "plan" ]; then
    say ""; say "Plan only. Re-run with --yes to remove the files above."
    exit 0
  fi
  rm -f "$LAUNCHER"
  rm -rf "$VENV_DIR"
  if [ "$WITH_OPENCODE" -eq 1 ]; then
    rm -rf "$OPENCODE_DIR/skills/argus"
    rm -f "$OPENCODE_DIR"/commands/argus-*.md
  fi
  say "Uninstalled user-space launcher and optional assets. Host data kept."
  exit 0
fi

# ------------------------------------------------------------------ prerequisites
hr; say "ARGUS Kali integration"; hr
say "Repository    : $REPO"
say "Python        : $PYVER"
say "Launcher      : $LAUNCHER"
say "Host data     : $DATA_ROOT"
say "Network/tools : not installed, not scanned, no downloads"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) say "PATH warning  : $HOME/.local/bin is not on PATH; add: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

py_missing() {
  python3 - "$1" <<'PY'
import importlib.util
import sys
required = {"requests": "requests", "bs4": "beautifulsoup4", "PIL": "Pillow", "yaml": "PyYAML"}
optional = {"pytesseract": "pytesseract", "selenium": "selenium", "pyautogui": "pyautogui"}
mods = required if sys.argv[1] == "required" else optional
print(" ".join(pkg for mod, pkg in mods.items() if importlib.util.find_spec(mod) is None))
PY
}
MISSING="$(py_missing required)"
OPTIONAL_MISSING="$(py_missing optional)"
if [ -n "$OPTIONAL_MISSING" ]; then
  say "Optional modules not installed: $OPTIONAL_MISSING (OCR/browser features only)"
fi

if find_toolkit >/dev/null 2>&1; then
  TOOLKIT_SOURCE="$(find_toolkit)"
  say "Toolkit       : $TOOLKIT_SOURCE"
else
  say "Toolkit       : not mounted (vendored OpenCode assets will be used)"
fi

ASSET_ROOT="${TOOLKIT_SOURCE:+$TOOLKIT_SOURCE/opencode}"
[ -n "$ASSET_ROOT" ] || ASSET_ROOT="$REPO/opencode"
if [ "$WITH_OPENCODE" -eq 1 ]; then
  [ -f "$ASSET_ROOT/skills/argus/SKILL.md" ] || die "OpenCode assets missing from: $ASSET_ROOT"
fi

hr; say "Planned actions"; hr
say "  1. create $BIN_DIR (if missing)"
if [ -n "$MISSING" ]; then
  say "  2. Python modules missing: $MISSING"
  if [ "$WITH_PIP" -eq 1 ]; then
    say "     --pip given: install only these modules into $VENV_DIR"
  else
    say "     stop with the exact command for you to review and run"
  fi
else
  say "  2. core Python modules: all present (reuse system site-packages)"
fi
say "  3. write launcher $LAUNCHER (ARGUS_DATA_DIR=$DATA_ROOT)"
if [ "$WITH_OPENCODE" -eq 1 ]; then
  say "  4. install OpenCode skill/commands into $OPENCODE_DIR"
fi
say "  5. run a detect-only health check (never installs or scans)"
hr

if [ "$MODE" = "plan" ]; then
  say "Plan only — nothing was changed. Re-run with --yes to apply."
  if [ -n "$MISSING" ] && [ "$WITH_PIP" -eq 0 ]; then
    say ""; say "If you approve installing the missing Python modules:"
    say "  python3 -m pip install --break-system-packages $MISSING"
  fi
  exit 0
fi

# ------------------------------------------------------------------ apply
mkdir -p "$BIN_DIR" "$DATA_ROOT" || die "cannot create user directories"

PYTHON_BIN="python3"
if [ -n "$MISSING" ]; then
  if [ "$WITH_PIP" -eq 0 ]; then
    die "missing Python modules ($MISSING). Review and run: python3 -m pip install --break-system-packages $MISSING"
  fi
  say "Creating user venv with system site-packages: $VENV_DIR"
  python3 -m venv --system-site-packages "$VENV_DIR" || die "could not create venv"
  "$VENV_DIR/bin/python" -m pip install --disable-pip-version-check $MISSING || die "pip install failed"
  PYTHON_BIN="$VENV_DIR/bin/python"
elif [ ! -x "$VENV_DIR/bin/python" ]; then
  say "Reusing system Python; no packages downloaded"
else
  PYTHON_BIN="$VENV_DIR/bin/python"
fi

cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
# Generated by scripts/integrate-kali.sh — ARGUS user launcher.
set -euo pipefail
export ARGUS_DATA_DIR="\${ARGUS_DATA_DIR:-$DATA_ROOT}"
export ARGUS_PLATFORM_PROFILE="\${ARGUS_PLATFORM_PROFILE:-kali}"
export ARGUS_TOOLKIT_DIR="\${ARGUS_TOOLKIT_DIR:-$TOOLKIT_SOURCE}"
exec "$PYTHON_BIN" "$REPO/main.py" "\$@"
EOF
chmod 0755 "$LAUNCHER"
say "Launcher written: $LAUNCHER"

if [ "$WITH_OPENCODE" -eq 1 ]; then
  mkdir -p "$OPENCODE_DIR/skills" "$OPENCODE_DIR/commands" || die "cannot create OpenCode directories"
  cp -R "$ASSET_ROOT/skills/argus" "$OPENCODE_DIR/skills/" || die "could not install OpenCode skill"
  cp "$ASSET_ROOT"/commands/argus-*.md "$OPENCODE_DIR/commands/" || die "could not install OpenCode commands"
  say "OpenCode assets installed from: $ASSET_ROOT"
fi

hr; say "Verification (detect-only)"; hr
( cd "$REPO" && timeout 180 "$PYTHON_BIN" main.py doctor ) || true
say ""
say "Ready. Examples:"
say "  argus doctor"
say "  argus integrations list --detect"
say "  argus toolkit status"
say "  /argus-status  (inside OpenCode)"
