#!/usr/bin/env bash
# Refuse an image that would not work as a KVM: `check-image.sh <root of the image>`, with the
# setup partition at mnt/setup. Everything here failed silently on a board once, or would.
set -euo pipefail
R="$1"; . "$R/etc/kvm/board.env"
bad=0; no() { echo "check-image: $*" >&2; bad=1; }

# The boot menu applies each overlay, and the result has the HDMI input on and USB-C as a device.
c="$R/boot/extlinux/extlinux.conf"
fdtdir="$(sed -n 's/^\s*fdtdir \(.*\)/\1/p' "$c" | head -n1)"
files=()
for o in $OVERLAYS; do
  p="$(grep -m1 fdtoverlays "$c" | tr ' ' '\n' | grep "/$o$" || true)"
  [ -n "$p" ] && [ -f "$R$p" ] && files+=("$R$p") || no "$o is not in the boot menu"
done
t="$(mktemp)"
if fdtoverlay -i "$R$fdtdir/$DTB" -o "$t" "${files[@]}"; then
  [ "$(fdtget "$t" /usbdrd3_0/usb@fc000000 dr_mode)" = peripheral ] || no "the USB-C port is not a device port"
  [ "$BOARD" = orangepi5 ] || [ "$(fdtget "$t" /hdmirx-controller@fdee0000 status)" = okay ] || no "the HDMI input is off"
else no "the overlays do not apply to $DTB"; fi
rm -f "$t"

for f in usr/bin/ustreamer usr/local/bin/it-ai opt/kvm/gateway/venv/bin/python usr/bin/mtype usr/sbin/sshd; do [ -e "$R/$f" ] || [ -L "$R/$f" ] || no "/$f is missing"; done
for s in kvm-gadget kvm-gateway kvm-firstboot kvm-enroll kvm-notice; do [ -L "$R/etc/systemd/system/multi-user.target.wants/$s.service" ] || no "$s.service is not enabled"; done
[ ! -s "$R/etc/machine-id" ] || no "it has a machine id: every board would be the same device"
! ls "$R"/etc/ssh/ssh_host_*_key >/dev/null 2>&1 || no "it has SSH host keys"
# No password that is the same on every board.
if awk -F: '$2 !~ /^[!*]/ {print $1; f=1} END {exit !f}' "$R/etc/shadow"; then no "an account above has a password or none at all"; fi
! grep -nE '^\s*(add_user|password:)|^\s*chpasswd:' "$R"/mnt/setup/before.txt "$R"/mnt/setup/user-data 2>/dev/null || no "the first start would set a known password"
# Locked: no account, no sign-in, no SSH, no way to a shell from the boot menu or a failed boot.
if awk -F: '($3 >= 1000 && $3 < 65000) || ($3 == 0 && $1 != "root") {print $1; f=1} END {exit !f}' "$R/etc/passwd"; then no "it has the accounts above"; fi
for u in getty.target getty@.service autovt@.service serial-getty@.service debug-shell.service ctrl-alt-del.target ssh.service ssh.socket; do
  [ "$(readlink "$R/etc/systemd/system/$u")" = /dev/null ] || no "$u is not masked"
done
[ -z "$(find "$R/etc/systemd/system" -path '*.wants/*' \( -name '*getty*' -o -name 'ssh*' -o -name 'kvm-ssh*' \))" ] || no "a sign-in or SSH starts by itself"
[ -z "$(find "$R/root/.ssh" "$R/home" -name authorized_keys -size +0 2>/dev/null)" ] || no "it has SSH keys"
! grep -rn SULOGIN_FORCE "$R/etc/systemd" || no "a rescue shell without a password"
! grep -nE '^\s*append.*(single|rescue|emergency)' "$c" || no "the boot menu has a rescue entry"
grep -qE '^\s*prompt 0' "$c" || no "the boot menu waits for a key"
grep -E '^\s*append' "$c" | grep -q 'panic=10 systemd.getty_auto=0' || no "a failed boot would end in a shell"
[ "$bad" = 0 ] && echo "check-image: $BOARD ok" || exit 1
