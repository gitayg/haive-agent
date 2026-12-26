#!/usr/bin/env bash
# Build the HaiveKVM appliance image by customizing a proven RK3588 base image
# (Ubuntu-Rockchip for orangepi-5-plus, which ships a working HDMI-RX + rkmpp
# kernel). Runs on an x86_64 host via qemu-user-static; intended for CI.
#
#   BASE_URL   base image .img.xz (override to pin a release)
#   OUT        output image path (default build/haive-kvm-orangepi5plus.img)
#   GROW_MB    extra rootfs space to add for our packages (default 1500)
#
# Produces $OUT and $OUT.xz. Must run as root (loop mounts, chroot).
set -euxo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"              # kvm-appliance/
WORK="${WORK:-$HERE/build}"
OUT="${OUT:-$WORK/haive-kvm-orangepi5plus.img}"
GROW_MB="${GROW_MB:-1500}"
BASE_URL="${BASE_URL:-https://github.com/Joshua-Riek/ubuntu-rockchip/releases/download/v2.4.0/ubuntu-24.04-preinstalled-server-arm64-orangepi-5-plus.img.xz}"

mkdir -p "$WORK"
cd "$WORK"

need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
for t in qemu-aarch64-static xz losetup parted mkfs.ext4 rsync curl; do need "$t"; done

base_xz="base.img.xz"; base_img="base.img"
[ -f "$base_xz" ] || curl -fL "$BASE_URL" -o "$base_xz"
[ -f "$base_img" ] || { xz -dkc "$base_xz" > "$base_img.tmp" && mv "$base_img.tmp" "$base_img"; }

# Grow the image file and the last (root) partition.
cp --reflink=auto "$base_img" "$OUT"
truncate -s "+${GROW_MB}M" "$OUT"
LOOP="$(losetup --find --show --partscan "$OUT")"
trap 'set +e; umount -R "$MNT" 2>/dev/null; losetup -d "$LOOP" 2>/dev/null' EXIT
ROOTPART="$(lsblk -ln -o NAME,FSTYPE "$LOOP" | awk '$2=="ext4"{print $1}' | tail -n1)"
ROOTNUM="${ROOTPART##*p}"
parted -s "$LOOP" resizepart "$ROOTNUM" 100%
partprobe "$LOOP" || true
e2fsck -fy "/dev/${ROOTPART}" || true
resize2fs "/dev/${ROOTPART}"

MNT="$WORK/mnt"; mkdir -p "$MNT"
mount "/dev/${ROOTPART}" "$MNT"
# boot partition (if separate) for extlinux/DT overlays
BOOTPART="$(lsblk -ln -o NAME,FSTYPE "$LOOP" | awk '$2=="vfat"{print $1}' | head -n1)"
[ -n "${BOOTPART:-}" ] && { mkdir -p "$MNT/boot/firmware"; mount "/dev/${BOOTPART}" "$MNT/boot/firmware" || true; }

# --- stage our tree into the rootfs ---
mkdir -p "$MNT/opt/kvm"
rsync -a --delete --exclude image/build "$REPO/" "$MNT/opt/kvm/"
install -D -m0644 "$REPO/system/kvm-gadget.service"  "$MNT/etc/systemd/system/kvm-gadget.service"
install -D -m0644 "$REPO/system/kvm-gateway.service" "$MNT/etc/systemd/system/kvm-gateway.service"
rsync -a "$REPO/image/overlay/" "$MNT/"            # /etc/kvm/*, modules-load, firstboot unit
chmod +x "$MNT"/opt/kvm/system/*.sh "$MNT"/opt/kvm/image/customize-rootfs.sh

# qemu for aarch64 chroot
cp "$(command -v qemu-aarch64-static)" "$MNT/usr/bin/"
for d in proc sys dev dev/pts; do mount --bind "/$d" "$MNT/$d"; done
cp /etc/resolv.conf "$MNT/etc/resolv.conf" || true

chroot "$MNT" /usr/bin/qemu-aarch64-static /bin/bash /opt/kvm/image/customize-rootfs.sh

# --- teardown + compress ---
sync
for d in dev/pts dev sys proc; do umount "$MNT/$d" 2>/dev/null || true; done
rm -f "$MNT/usr/bin/qemu-aarch64-static"
umount -R "$MNT"; trap - EXIT; losetup -d "$LOOP"

xz -T0 -f -k "$OUT"
echo "built: $OUT  (+ $OUT.xz)"
