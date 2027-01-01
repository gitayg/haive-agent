#!/bin/bash
# Lock the board as an appliance: whoever stands at it can do nothing with a screen and a keyboard,
# and nobody signs in over the network. It is managed from the hub, whose agent is a service of its
# own and does not need any of this. The image is built with it; on a board made from an image
# older than 1.1.0, run it once as root from the hub's terminal.
#
# What it does not stop: taking the memory card out, and a serial cable on the board's debug pins.
set -euo pipefail
R="${KVM_ROOT:-}" # the tests'
[ "$(id -u)" = 0 ] || { echo "kvm-lock: run it as root" >&2; exit 1; }

# No sign-in on a screen (tty1…6, made on demand) or a serial port, no root shell on tty9, no
# restart from the keyboard, no SSH. `kvm-ssh on` starts an SSH server of its own.
units="getty.target getty@.service autovt@.service serial-getty@.service console-getty.service container-getty@.service
debug-shell.service ctrl-alt-del.target ssh.service ssh.socket sshd.service"
mkdir -p "$R/etc/systemd/system"
for u in $units; do
  find "$R/etc/systemd/system" -name "$u" -type l -delete
  case "$u" in *@.service) find "$R/etc/systemd/system" -name "${u%.service}*.service" -type l -delete ;; esac
  ln -sfn /dev/null "$R/etc/systemd/system/$u"
done
install -d -m0755 "$R"/etc/systemd/{logind.conf.d,system.conf.d} "$R/etc/sysctl.d"
printf '[Login]\nNAutoVTs=0\nReserveVT=0\nHandlePowerKey=ignore\nHandlePowerKeyLongPress=ignore\nHandleRebootKey=ignore\nHandleSuspendKey=ignore\n' > "$R/etc/systemd/logind.conf.d/50-kvm-lock.conf"
printf '[Manager]\nCtrlAltDelBurstAction=none\n' > "$R/etc/systemd/system.conf.d/50-kvm-lock.conf"
# After the distribution's own file, which allows some of the SysRq keys.
printf 'kernel.sysrq = 0\n' > "$R/etc/sysctl.d/99-kvm-lock.conf"

# No account anyone could sign in to. Up to 1.0.0 `moorai` had the console's access code as its
# password, and sudo.
if [ -z "$R" ]; then
  if id moorai >/dev/null 2>&1; then
    [ ! -d /run/systemd/system ] || { loginctl terminate-user moorai 2>/dev/null || true; pkill -KILL -u moorai || true; sleep 1; }
    userdel -r moorai 2>/dev/null || userdel -f moorai
  fi
  passwd -l root >/dev/null
fi

# A running board: now, not at its next start.
if [ -z "$R" ] && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl stop 'getty@*.service' 'serial-getty@*.service' 'autovt@*.service' ssh.socket ssh.service 2>/dev/null || true
  sysctl -q -p /etc/sysctl.d/99-kvm-lock.conf || true
  systemctl kill -s HUP systemd-logind.service 2>/dev/null || true
fi
echo "kvm-lock: locked; no sign-in on the board, SSH off"
