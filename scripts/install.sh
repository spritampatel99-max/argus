#!/usr/bin/env bash
# Argus installer: audit the device, suggest what to install, then install it.
# Usage:  bash scripts/install.sh [--yes] [--ollama] [--model NAME]
set -u

YES=0
WITH_OLLAMA=0
MODEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1 ;;
    --ollama) WITH_OLLAMA=1 ;;
    --model) MODEL="${2:-}"; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

say() { printf '%s\n' "$*"; }
hr() { say "------------------------------------------------------------"; }

# ---------------------------------------------------------------- audit
say "Argus device audit"
hr
[ -f /etc/os-release ] && . /etc/os-release && say "OS            : ${PRETTY_NAME:-unknown}"
say "Architecture  : $(uname -m)"
say "Kernel        : $(uname -r)"

MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo "?")
CORES=$(nproc 2>/dev/null || echo "?")
DISK_GB=$(df -BG / 2>/dev/null | awk 'NR==2 {gsub("G","",$4); print $4}' || echo "?")
say "CPU cores     : $CORES"
say "RAM           : ${MEM_MB} MB"
say "Free disk     : ${DISK_GB} GB"

GPU="none"
if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi >/dev/null 2>&1; then
  GPU="NVIDIA: $(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | head -1)"
elif lspci 2>/dev/null | grep -qi nvidia; then
  GPU="NVIDIA detected (driver not loaded)"
elif lspci 2>/dev/null | grep -qiE 'vga.*amd|radeon'; then
  GPU="AMD GPU detected"
fi
say "GPU           : $GPU"
say "Python        : $(python3 --version 2>&1)"

# ---------------------------------------------------------------- tools
# name:pkg pairs (command name : apt package)
SYSTEM_TOOLS=(
  nmap:nmap ffuf:ffuf curl:curl sqlmap:sqlmap hydra:hydra john:john
  hashcat:hashcat nuclei:nuclei nikto:nikto whatweb:whatweb
  gobuster:gobuster dirb:dirb enum4linux:enum4linux smbclient:smbclient
  ldapsearch:ldap-utils rpcclient:smbclient sshpass:sshpass ssh:openssh-client
  flameshot:flameshot import:imagemagick chromium:chromium tesseract:tesseract-ocr
  zstd:zstd git:git openvpn:openvpn pip3:python3-pip
)

MISSING_PKGS=()
MISSING_NAMES=()
for pair in "${SYSTEM_TOOLS[@]}"; do
  name="${pair%%:*}"
  pkg="${pair##*:}"
  if ! command -v "$name" >/dev/null 2>&1; then
    MISSING_NAMES+=("$name")
    case " ${MISSING_PKGS[*]-} " in *" $pkg "*) ;; *) MISSING_PKGS+=("$pkg") ;; esac
  fi
done

# tkinter is a module, not a command
if ! python3 -c 'import tkinter' >/dev/null 2>&1; then
  MISSING_NAMES+=("tkinter"); MISSING_PKGS+=("python3-tk")
fi

PY_MISSING=$(python3 - <<'PY'
mods = {"requests":"requests","bs4":"beautifulsoup4","PIL":"Pillow","pytesseract":"pytesseract","selenium":"selenium","pyautogui":"pyautogui"}
missing = [pkg for mod, pkg in mods.items() if __import__("importlib").util.find_spec(mod) is None]
print(" ".join(missing))
PY
)

# ---------------------------------------------------------------- suggestions
hr
say "Suggestions"
if [ ${#MISSING_NAMES[@]} -eq 0 ]; then
  say "  System tools  : all present"
else
  say "  System tools  : missing ${MISSING_NAMES[*]}"
  say "                  -> sudo apt-get install -y ${MISSING_PKGS[*]}"
fi
if [ -n "$PY_MISSING" ]; then
  say "  Python modules: missing $PY_MISSING"
  say "                  -> pip3 install --break-system-packages -r requirements.txt"
else
  say "  Python modules: all present"
fi

if [ "$MEM_MB" != "?" ] && [ "$MEM_MB" -ge 12000 ]; then
  SUGGEST_MODEL="qwen2.5:7b"
elif [ "$MEM_MB" != "?" ] && [ "$MEM_MB" -ge 7000 ]; then
  SUGGEST_MODEL="qwen2.5:7b"
else
  SUGGEST_MODEL="qwen2.5:1.5b"
fi
case "$GPU" in
  NVIDIA*) SUGGEST_MODEL="qwen2.5:7b" ;;
esac
say "  Local LLM     : suggested model '$SUGGEST_MODEL' for this hardware"
if command -v ollama >/dev/null 2>&1; then
  say "                  ollama: installed"
else
  say "                  ollama: not installed -> curl -fsSL https://ollama.com/install.sh | sh"
fi
hr

if [ "$YES" -ne 1 ]; then
  printf 'Install the missing pieces now? [y/N] '
  read -r ans
  case "$ans" in y|Y|yes|YES) ;; *) say "Nothing installed. Re-run with --yes to install non-interactively."; exit 0 ;; esac
fi

# ---------------------------------------------------------------- install
if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
  say ">>> Installing system packages: ${MISSING_PKGS[*]}"
  sudo apt-get update -qq
  sudo apt-get install -y "${MISSING_PKGS[@]}" || say "!! some system packages failed (optional tools can be skipped)"
fi

if [ -n "$PY_MISSING" ]; then
  say ">>> Installing Python requirements"
  pip3 install --break-system-packages -q -r requirements.txt || python3 -m pip install --break-system-packages -q -r requirements.txt
fi

if [ "$WITH_OLLAMA" -eq 1 ]; then
  if ! command -v ollama >/dev/null 2>&1; then
    say ">>> Installing Ollama"
    curl -fsSL https://ollama.com/install.sh | sh
  fi
  MODEL="${MODEL:-$SUGGEST_MODEL}"
  say ">>> Pulling model $MODEL (this can take a while)"
  (ollama serve >/dev/null 2>&1 &) ; sleep 3
  ollama pull "$MODEL"
fi

hr
say "Verification"
python3 -c "import requests, bs4, PIL, pytesseract, selenium; print('  Python core  : OK')" 2>&1 | head -3
for t in nmap ffuf curl sqlmap nuclei smbclient sshpass; do
  command -v "$t" >/dev/null 2>&1 && say "  $t: OK" || say "  $t: missing (optional)"
done
python3 main.py status 2>/dev/null | head -20
hr
say "Ready. Try: python3 main.py agent <LAB-IP> --yes"
