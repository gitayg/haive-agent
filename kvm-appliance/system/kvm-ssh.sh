#!/bin/bash
# SSH on this board is off. An admin can open it from the hub's terminal, for one key, until it is
# turned off, for at most 8 hours, and never across a restart:
#
#   kvm-ssh on 'ssh-ed25519 AAAA… me'     then: ssh root@<board>
#   kvm-ssh off
#   kvm-ssh                               says whether it is on
set -euo pipefail
KEY=/run/kvm/ssh/key # /run: gone at a restart
[ "$(id -u)" = 0 ] || { echo "kvm-ssh: run it as root" >&2; exit 1; }
case "${1:-status}" in
  on)
    k="${2:-}"
    # One plain public key: no options before it, nothing after its line.
    [[ "$k" != *$'\n'* && "$k" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)\ [A-Za-z0-9+/=]+(\ .*)?$ ]] && ssh-keygen -l -f /dev/stdin <<< "$k" >/dev/null 2>&1 \
      || { echo "kvm-ssh: give your public key in quotes: kvm-ssh on 'ssh-ed25519 AAAA… me'" >&2; exit 1; }
    systemctl stop kvm-ssh.service
    install -d -m0700 "$(dirname "$KEY")"
    (umask 077; printf '%s\n' "$k" > "$KEY")
    systemctl start kvm-ssh.service
    echo "kvm-ssh: on for this key, for 8 hours or until the board restarts; \`kvm-ssh off\` ends it" ;;
  off) systemctl stop kvm-ssh.service; echo "kvm-ssh: off" ;;
  status) if systemctl is-active -q kvm-ssh.service; then echo "kvm-ssh: on for $(ssh-keygen -l -f "$KEY")"; else echo "kvm-ssh: off"; fi ;;
  cleanup) rm -f "$KEY"; pkill -x sshd || true; pkill -x sshd-session || true ;; # open sessions too (kvm-ssh.service)
  *) echo "usage: kvm-ssh [on '<public key>' | off]" >&2; exit 1 ;;
esac
