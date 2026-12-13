#!/usr/bin/env bash
# =============================================================================
# Argus Shell Skill: recon.sh
# Host discovery, port/service scanning, DNS and web fingerprinting.
# Pure bash + standard security tools (nmap, curl, dig, whois, host, ffuf).
# Outputs TSV/JSON-friendly lines prefixed with the skill name.
# Authorized labs only.
# =============================================================================
set -uo pipefail

TARGET="${1:-}"
BASE_URL="${2:-http://${TARGET}}"
WORDLIST="${3:-/usr/share/wordlists/dirb/common.txt}"

if [[ -z "$TARGET" ]]; then
    echo "usage: $0 <target> [base_url] [wordlist]" >&2
    exit 2
fi

say() { printf '%s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

echo "[recon] target=$TARGET base_url=$BASE_URL"

# ---------- ping ----------
if have ping; then
    if ping -c 2 -W 2 "$TARGET" >/dev/null 2>&1; then
        echo "recon.ping	up	$TARGET"
    else
        echo "recon.ping	down	$TARGET"
    fi
fi

# ---------- nmap top ports ----------
if have nmap; then
    NMAP_OUT="$(mktemp)"
    nmap -Pn -sV --top-ports 200 "$TARGET" -oN "$NMAP_OUT" >/dev/null 2>&1 || true
    grep -E '^[0-9]+/tcp' "$NMAP_OUT" | while IFS= read -r line; do
        echo "recon.nmap	open	$line"
    done
    rm -f "$NMAP_OUT"
fi

# ---------- nmap full TCP ----------
if have nmap; then
    NMAP_FULL="$(mktemp)"
    nmap -Pn -p- --min-rate 3000 "$TARGET" -oN "$NMAP_FULL" >/dev/null 2>&1 || true
    grep -E '^[0-9]+/tcp' "$NMAP_FULL" | while IFS= read -r line; do
        echo "recon.nmap.full	open	$line"
    done
    rm -f "$NMAP_FULL"
fi

# ---------- DNS ----------
if have dig; then
    for rec in A AAAA MX TXT NS CNAME; do
        dig +short "$rec" "$TARGET" 2>/dev/null | while IFS= read -r val; do
            [ -n "$val" ] && echo "recon.dns.$rec	found	$val"
        done
    done
fi

if have host; then
    host -a "$TARGET" 2>/dev/null | grep -E 'has address|mail is handled by|alias for' | while IFS= read -r line; do
        echo "recon.host	found	$line"
    done
fi

if have whois; then
    whois "$TARGET" 2>/dev/null | grep -iE 'orgname|country|created|expires|registrar' | head -10 | while IFS= read -r line; do
        echo "recon.whois	found	$line"
    done
fi

# ---------- web fingerprint ----------
if have whatweb; then
    whatweb -a 3 "$BASE_URL" 2>/dev/null | while IFS= read -r line; do
        [ -n "$line" ] && echo "recon.whatweb	info	$line"
    done
fi

if have nikto; then
    nikto -h "$BASE_URL" -maxtime 120s 2>/dev/null | grep -E '\+' | while IFS= read -r line; do
        echo "recon.nikto	finding	$line"
    done
fi

# ---------- directory fuzzing ----------
if have ffuf && have curl; then
    ffuf -u "$BASE_URL/FUZZ" -w "$WORDLIST" -s -mc 200,204,301,302,307,401,403 2>/dev/null | while IFS= read -r line; do
        echo "recon.ffuf	found	$line"
    done
fi

echo "[recon] done"
