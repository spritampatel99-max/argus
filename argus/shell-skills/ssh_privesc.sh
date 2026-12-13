#!/usr/bin/env bash
# =============================================================================
# Argus Shell Skill: ssh_privesc.sh
# SSH privilege-escalation enumeration + flag hunt over an existing SSH foothold.
# Usage: ssh_privesc.sh <user> <host> [password]
# Requires sshpass or ssh-agent. Authorized labs only.
# =============================================================================
set -uo pipefail

USER="${1:-}"
HOST="${2:-}"
PASS="${3:-}"
if [[ -z "$USER" || -z "$HOST" ]]; then
    echo "usage: $0 <user> <host> [password]" >&2
    exit 2
fi

SSH_CMD="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10"
if [[ -n "$PASS" ]] && command -v sshpass >/dev/null 2>&1; then
    SSH_CMD="sshpass -p '$PASS' $SSH_CMD"
fi

run() { $SSH_CMD "$USER@$HOST" "$1" 2>/dev/null; }

echo "[ssh_privesc] $USER@$HOST"

run 'id; uname -a; hostname' | while IFS= read -r line; do
    echo "ssh_privesc.identity	info	$line"
done

sudo_out="$(run 'sudo -n -l 2>&1')"
if echo "$sudo_out" | grep -qi 'NOPASSWD'; then
    echo "ssh_privesc.sudo	nopasswd	$sudo_out"
fi

suid_out="$(run 'find / -xdev -perm -4000 -type f 2>/dev/null')"
echo "$suid_out" | grep -iE '/(sudo|passwd|mount|find|vim|nano|less|more|awk|perl|python|bash|sh|cp|mv|tar|zip|gcc|xxd|nmap|env|pkexec)$' | \
    while IFS= read -r line; do
        echo "ssh_privesc.suid	interesting	$line"
    done

writable="$(run 'find / -xdev -writable -type f 2>/dev/null | grep -vE "^/(proc|sys|tmp)" | head -40')"
echo "$writable" | while IFS= read -r line; do
    [ -n "$line" ] && echo "ssh_privesc.writable	found	$line"
done

flags="$(run 'find / -xdev -iname "*flag*" 2>/dev/null | grep -vE "^/(proc|sys|usr/share|usr/lib)" | head -20; cat /root/flag.txt /home/*/user.txt /flag /flag.txt 2>&1')"
echo "$flags" | grep -E 'ICSS\{|THM\{|FLAG\{|flag\{|CTF\{' | while IFS= read -r f; do
    echo "ssh_privesc.flag	found	$f"
done

echo "[ssh_privesc] done"
