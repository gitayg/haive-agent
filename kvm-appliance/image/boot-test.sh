#!/usr/bin/env bash
# Start the finished system in a container and run selftest.sh in it: `boot-test.sh <root of the image>`.
# What it writes goes to a copy on top, so the image stays as it is. This is the system without the
# board: its kernel, HDMI input and USB are not tried.
set -euo pipefail
R="$1"; T="$(mktemp -d)"
trap 'umount "$T/root" 2>/dev/null || true; umount "$T"; rmdir "$T"' EXIT
mount -t tmpfs -o size=2G tmpfs "$T"
mkdir "$T/up" "$T/work" "$T/root"
mount -t overlay overlay -o "lowerdir=$R,upperdir=$T/up,workdir=$T/work" "$T/root"
S="$T/root/etc/systemd/system"
cat > "$S/selftest.service" <<'EOF'
[Unit]
After=kvm-gateway.service kvm-notice.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/opt/kvm/image/selftest.sh > /selftest.txt 2>&1'
ExecStopPost=/bin/systemctl --no-block poweroff
TimeoutStartSec=150
EOF
ln -s ../selftest.service "$S/multi-user.target.wants/selftest.service"
# There is no network in there to wait for.
for u in systemd-networkd-wait-online.service NetworkManager-wait-online.service; do ln -sfn /dev/null "$S/$u"; done
timeout -k 10 300 systemd-nspawn --quiet --boot --directory "$T/root" --register=no --keep-unit --timezone=off --resolv-conf=off --private-network --machine=kvmtest < /dev/null > "$T/console" 2>&1 || true
cat "$T/root/selftest.txt" || true
if ! tail -n1 "$T/root/selftest.txt" 2>/dev/null | grep -qx 'selftest: ok'; then tail -n 80 "$T/console"; echo "boot-test: FAILED" >&2; exit 1; fi
