#!/usr/bin/env bash
# =============================================================================
# Argus Shell Skill: polyglot.sh
# Compiles and runs the language-specific security tools under argus/polyglot/.
# Demonstrates each language's cybersecurity strength.
# Usage: polyglot.sh <target> [port-range]
#   target   - host to scan (Go/Rust port scanner)
#   port-range - e.g. 1-1024 (default)
# Authorized labs only.
# =============================================================================
set -uo pipefail

TARGET="${1:-127.0.0.1}"
PORTS="${2:-1-1024}"
POLY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/polyglot"

say() { printf '%s\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

echo "[polyglot] target=$TARGET ports=$PORTS dir=$POLY_DIR"

# ---------- C: buffer-overflow offset finder ----------
if have gcc; then
    C_BIN="$(mktemp -d)/bof_detect"
    if gcc -O2 -o "$C_BIN" "$POLY_DIR/c/bof_detect.c" 2>/dev/null; then
        echo "polyglot.c.bof_detect	compiled	$C_BIN"
        # Generate a 512-byte pattern for offset testing
        "$C_BIN" 512 >/dev/null 2>&1 && echo "polyglot.c.bof_detect	ok	pattern_generated"
        rm -f "$C_BIN"
    else
        echo "polyglot.c.bof_detect	failed	compile_error"
    fi
else
    echo "polyglot.c.bof_detect	skipped	gcc_not_found"
fi

# ---------- Go: port scanner ----------
if have go; then
    GO_BIN="$(mktemp -d)/port_scanner_go"
    if go build -o "$GO_BIN" "$POLY_DIR/go/port_scanner.go" 2>/dev/null; then
        echo "polyglot.go.scanner	compiled	$GO_BIN"
        "$GO_BIN" "$TARGET" "$PORTS" 2>/dev/null | while IFS= read -r line; do
            echo "polyglot.go.open	$line"
        done
        rm -f "$GO_BIN"
    else
        echo "polyglot.go.scanner	failed	compile_error"
    fi
else
    echo "polyglot.go.scanner	skipped	go_not_found"
fi

# ---------- Rust: port scanner ----------
if have rustc; then
    RS_BIN="$(mktemp -d)/port_scanner_rs"
    if rustc -o "$RS_BIN" "$POLY_DIR/rust/port_scanner.rs" 2>/dev/null; then
        echo "polyglot.rust.scanner	compiled	$RS_BIN"
        "$RS_BIN" "$TARGET" "$PORTS" 2>/dev/null | while IFS= read -r line; do
            echo "polyglot.rust.open	$line"
        done
        rm -f "$RS_BIN"
    else
        echo "polyglot.rust.scanner	failed	compile_error"
    fi
else
    echo "polyglot.rust.scanner	skipped	rustc_not_found"
fi

# ---------- Assembly: shellcode (assemble only, no exec) ----------
if have nasm; then
    SH_BIN="$(mktemp -d)/execve_sh.bin"
    if nasm -f bin "$POLY_DIR/asm/execve_sh.nasm" -o "$SH_BIN" 2>/dev/null; then
        SZ=$(wc -c < "$SH_BIN")
        echo "polyglot.asm.shellcode	assembled	$SH_BIN	size=$SZ bytes"
        rm -f "$SH_BIN"
    else
        echo "polyglot.asm.shellcode	failed	assemble_error"
    fi
else
    echo "polyglot.asm.shellcode	skipped	nasm_not_found"
fi

# ---------- JavaScript / SQL / PowerShell (reference, read-only) ----------
if [[ -f "$POLY_DIR/javascript/xss_payloads.js" ]]; then
    echo "polyglot.javascript.xss	ready	$(wc -l < "$POLY_DIR/javascript/xss_payloads.js") lines"
fi
if [[ -f "$POLY_DIR/sql/sqli_payloads.sql" ]]; then
    echo "polyglot.sql.sqli	ready	$(wc -l < "$POLY_DIR/sql/sqli_payloads.sql") lines"
fi
if [[ -f "$POLY_DIR/powershell/ad_enum.ps1" ]]; then
    echo "polyglot.powershell.ad_enum	ready	$(wc -l < "$POLY_DIR/powershell/ad_enum.ps1") lines"
fi

echo "[polyglot] done"
