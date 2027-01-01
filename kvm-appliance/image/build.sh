#!/usr/bin/env bash
# Build the KVM appliance image for one board, from the board's own base image (which has the
# kernel with the HDMI input driver).
#
#   sudo BOARD=orangepi5plus|orangepi5|rock5t bash build.sh
#
#   BASE_URL   another base image (.img.xz)
#   GROW_MB    space to add for our packages (default 1500)
#
# Leaves build/moorai-kvm-$BOARD.img.xz and its .sha256. Needs root (loop mounts, chroot). On an
# arm64 host the chroot runs natively; elsewhere through qemu-user-static, which is much slower.
set -euxo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"              # kvm-appliance/
BOARD="${BOARD:-orangepi5plus}"
[[ "$BOARD" =~ ^[a-z0-9]+$ ]] && [ -f "$HERE/boards/$BOARD.sh" ] || { echo "unknown BOARD: $BOARD (see image/boards)" >&2; exit 1; }
. "$HERE/boards/$BOARD.sh"
WORK="${WORK:-$HERE/build}"
OUT="$WORK/moorai-kvm-$BOARD.img"
GROW_MB="${GROW_MB:-1500}"

mkdir -p "$WORK"; cd "$WORK"
need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
for t in openssl xz losetup parted sgdisk e2fsck resize2fs rsync curl partprobe zerofree fdtoverlay fdtget systemd-nspawn; do need "$t"; done
QEMU=""
[ "$(uname -m)" = aarch64 ] || { need qemu-aarch64-static; QEMU="$(command -v qemu-aarch64-static)"; }

[ -f base.img.xz ] || curl -fL --retry 3 "$BASE_URL" -o base.img.xz
xz -T0 -dc base.img.xz > "$OUT"
truncate -s "+${GROW_MB}M" "$OUT"

MNT="$WORK/mnt"; mkdir -p "$MNT"
LOOP="$(losetup --find --show --partscan "$OUT")"
trap 'set +e; umount -R "$MNT" 2>/dev/null; losetup -d "$LOOP" 2>/dev/null' EXIT

# The GPT backup header is mid-disk now; move it to the end, then grow the last partition, which
# is the root file system on all of these images.
sgdisk -e "$LOOP"
partprobe "$LOOP" || true; sleep 2
LASTNUM="$(parted -ms "$LOOP" print 2>/dev/null | tail -n1 | cut -d: -f1)"
[ -n "$LASTNUM" ] || { echo "could not find root partition" >&2; exit 1; }
parted -s "$LOOP" resizepart "$LASTNUM" 100%
partprobe "$LOOP" || true; sleep 2
ROOTDEV="${LOOP}p${LASTNUM}"
e2fsck -fy "$ROOTDEV" || true
resize2fs "$ROOTDEV"
mount "$ROOTDEV" "$MNT"

# The first partition is a small FAT one that Windows and macOS open: the first start's settings
# are read from it (Ubuntu: cloud-init's CIDATA; Radxa: config).
mkdir -p "$MNT/mnt/setup"
mount "${LOOP}p1" "$MNT/mnt/setup"

# --- stage our tree into the rootfs ---
mkdir -p "$MNT/opt/kvm"
rsync -a --delete --exclude image/build "$REPO/" "$MNT/opt/kvm/"
install -D -m0644 -t "$MNT/etc/systemd/system" "$REPO"/system/*.service
bash "$HERE/fetch-agent.sh" "$MNT/usr/local/bin/it-ai"
rsync -a "$REPO/image/overlay/" "$MNT/"
chmod +x "$MNT"/opt/kvm/system/*.sh "$MNT"/opt/kvm/image/customize-rootfs.sh
printf 'BOARD=%s\nFAMILY=%s\nDTB=%s\nOVERLAYS="%s"\n' "$BOARD" "$FAMILY" "$DTB" "$OVERLAYS" > "$MNT/etc/kvm/board.env"

[ -z "$QEMU" ] || cp "$QEMU" "$MNT/usr/bin/"
for d in proc sys dev dev/pts; do mount --bind "/$d" "$MNT/$d"; done
# The base images point at a systemd-resolved stub, which does not answer in a chroot.
mv "$MNT/etc/resolv.conf" "$MNT/etc/resolv.conf.image" 2>/dev/null || true
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$MNT/etc/resolv.conf"
# No service starts in the chroot.
printf '#!/bin/sh\nexit 101\n' > "$MNT/usr/sbin/policy-rc.d"; chmod +x "$MNT/usr/sbin/policy-rc.d"

chroot "$MNT" /bin/bash /opt/kvm/image/customize-rootfs.sh

rm -f "$MNT/usr/sbin/policy-rc.d" "$MNT/etc/resolv.conf" "$MNT/usr/bin/qemu-aarch64-static"
mv "$MNT/etc/resolv.conf.image" "$MNT/etc/resolv.conf" 2>/dev/null || true
bash "$HERE/check-image.sh" "$MNT"
bash "$HERE/boot-test.sh" "$MNT"

# --- teardown + compress ---
sync
umount "$MNT/mnt/setup"; rmdir "$MNT/mnt/setup"
umount -R "$MNT"
zerofree "$ROOTDEV"
e2fsck -fy "$ROOTDEV" || true
trap - EXIT; losetup -d "$LOOP"

xz -T0 -6 -f "$OUT"
sha256sum "$(basename "$OUT").xz" > "$(basename "$OUT").xz.sha256"
chmod 0644 "$OUT.xz" "$OUT.xz.sha256"
# A GitHub release takes files under 2 GiB.
[ "$(stat -c %s "$OUT.xz")" -lt 2147483648 ] || { echo "$OUT.xz is too big to release" >&2; exit 1; }
ls -l "$OUT.xz"; cat "$OUT.xz.sha256"
