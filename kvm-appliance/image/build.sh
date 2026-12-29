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
for t in openssl qemu-aarch64-static xz losetup parted sgdisk e2fsck resize2fs rsync curl partprobe; do need "$t"; done

base_xz="base.img.xz"; base_img="base.img"
[ -f "$base_xz" ] || curl -fL "$BASE_URL" -o "$base_xz"
[ -f "$base_img" ] || { xz -dkc "$base_xz" > "$base_img.tmp" && mv "$base_img.tmp" "$base_img"; }

# Grow the image file, then the last (root) partition.
cp --reflink=auto "$base_img" "$OUT"
truncate -s "+${GROW_MB}M" "$OUT"

MNT="$WORK/mnt"; mkdir -p "$MNT"
LOOP="$(losetup --find --show --partscan "$OUT")"
trap 'set +e; umount -R "$MNT" 2>/dev/null; losetup -d "$LOOP" 2>/dev/null' EXIT

# After enlarging, the GPT backup header is mid-disk; move it to the new end so
# partition tools will extend the last partition. (-e, non-interactive.)
sgdisk -e "$LOOP"
partprobe "$LOOP" || true; sleep 2

# Rootfs is the LAST GPT partition (Rockchip keeps u-boot at raw offsets and the
# ext4 root last so it can grow). Resolve it from the partition table, not lsblk.
LASTNUM="$(parted -ms "$LOOP" print 2>/dev/null | tail -n1 | cut -d: -f1)"
[ -n "$LASTNUM" ] || { echo "could not find root partition" >&2; exit 1; }
parted -s "$LOOP" resizepart "$LASTNUM" 100%
partprobe "$LOOP" || true; sleep 2

ROOTDEV="/dev/$(basename "$LOOP")p${LASTNUM}"
e2fsck -fy "$ROOTDEV" || true
resize2fs "$ROOTDEV"
mount "$ROOTDEV" "$MNT"

# Optional boot/firmware partition (first partition, vfat or ext4) — best effort.
BOOTNUM="$(parted -ms "$LOOP" print 2>/dev/null | awk -F: -v last="$LASTNUM" 'NR>1 && $1!=last {print $1; exit}')"
if [ -n "${BOOTNUM:-}" ]; then
  mkdir -p "$MNT/boot/firmware"
  mount "/dev/$(basename "$LOOP")p${BOOTNUM}" "$MNT/boot/firmware" 2>/dev/null || true
fi

# --- stage our tree into the rootfs ---
mkdir -p "$MNT/opt/kvm"
rsync -a --delete --exclude image/build "$REPO/" "$MNT/opt/kvm/"
install -D -m0644 "$REPO/system/kvm-gadget.service"  "$MNT/etc/systemd/system/kvm-gadget.service"
install -D -m0644 "$REPO/system/kvm-gateway.service" "$MNT/etc/systemd/system/kvm-gateway.service"
install -D -m0644 "$REPO/system/kvm-enroll.service"  "$MNT/etc/systemd/system/kvm-enroll.service"
bash "$HERE/fetch-agent.sh" "$MNT/usr/local/bin/it-ai"
rsync -a "$REPO/image/overlay/" "$MNT/"            # /etc/kvm/*, modules-load, firstboot unit
chmod +x "$MNT"/opt/kvm/system/*.sh "$MNT"/opt/kvm/image/customize-rootfs.sh

# qemu for aarch64 chroot
cp "$(command -v qemu-aarch64-static)" "$MNT/usr/bin/"
for d in proc sys dev dev/pts; do mount --bind "/$d" "$MNT/$d"; done
# The host uses a systemd-resolved stub (127.0.0.53) that is unreachable inside
# the chroot; give the chroot real resolvers so apt can fetch.
rm -f "$MNT/etc/resolv.conf"
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$MNT/etc/resolv.conf"

chroot "$MNT" /usr/bin/qemu-aarch64-static /bin/bash /opt/kvm/image/customize-rootfs.sh

# --- teardown + compress ---
sync
for d in dev/pts dev sys proc; do umount "$MNT/$d" 2>/dev/null || true; done
rm -f "$MNT/usr/bin/qemu-aarch64-static"
umount -R "$MNT"; trap - EXIT; losetup -d "$LOOP"

xz -T0 -f -k "$OUT"
( cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT").xz" > SHA256SUMS )
chmod 0644 "$OUT.xz" "$(dirname "$OUT")/SHA256SUMS"
echo "built: $OUT  (+ $OUT.xz)"
cat "$(dirname "$OUT")/SHA256SUMS"
