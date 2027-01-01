#!/bin/bash
# Runs inside the started image (image/boot-test.sh): is it locked, and does what it is for work?
# Prints a line per check, and `selftest: ok` last if all of them held.
set -u
bad=0
ok() { if "${@:2}" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; bad=1; fi; }
not() { ! "$@"; }
listens() { ss -Hltn "sport = :$1" | grep -q .; }
within() { local _; for _ in $(seq "$1"); do "${@:2}" && return 0; sleep 1; done; return 1; }
KEY=/run/selftest-key
login() { ssh -n -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 "$@" 2>/dev/null; }
units() { systemctl list-units --plain --no-legend --type=service --state=active,activating "$@" | grep -q .; }

ok "no account but the system's" not awk -F: '($3 >= 1000 && $3 < 65000) {f=1} END {exit !f}' /etc/passwd
ok "no account has a password" not awk -F: '$2 !~ /^[!*]/ {f=1} END {exit !f}' /etc/shadow
ok "no sign-in on a screen or serial port" not units '*getty*' 'autovt*'
ok "no login program runs" not pgrep -x 'agetty|getty|login|sulogin'
ok "a sign-in cannot be started" not systemctl start getty@tty2.service
ok "keyboard restart is off" [ "$(systemctl is-enabled ctrl-alt-del.target)" = masked ]
ok "SSH is off" not listens 22
ok "the system's SSH cannot be started" not systemctl start ssh.service
ok "SSH does not start without a key" not within 2 eval 'systemctl start kvm-ssh.service; listens 22'

rm -f "$KEY" "$KEY.pub"; ssh-keygen -q -t ed25519 -N '' -C t -f "$KEY"
ok "kvm-ssh refuses what is no key" not kvm-ssh on 'command="x" ssh-ed25519 AAAA'
ok "kvm-ssh on" kvm-ssh on "$(cat "$KEY.pub")"
ok "  the key gets in" within 10 login true
ok "  passwords are not offered" not eval 'ssh -v -n -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 true 2>&1 | grep -q "can continue:.*\(password\|keyboard\)"'
login sleep 60 & sleep 2
ok "kvm-ssh off" kvm-ssh off
ok "  nothing listens, and the open session ended" within 5 eval '! listens 22 && ! pgrep -x sshd'
ok "  the key is gone" [ ! -e /run/kvm/ssh/key ]

if [ -x /opt/kvm/gateway/venv/bin/python ]; then
  ok "the board made an access code" grep -qE '^KVM_AUTH_TOKEN=.{16,}' /etc/kvm/gateway.env
  ok "the console answers" within 40 listens 8080
  ok "  and refuses without the code" eval 'c="$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8080/api/media)"; [ "$c" = 401 ]'
  ok "the agent runs" /usr/local/bin/it-ai --version
fi
[ "$bad" = 0 ] && echo "selftest: ok" || { awk -F: '$3 >= 1000' /etc/passwd; systemctl --failed --no-legend --plain; systemctl list-units --plain --no-legend '*getty*'; journalctl -u kvm-gateway -u kvm-firstboot --no-pager -n 30; echo "selftest: FAILED"; }
