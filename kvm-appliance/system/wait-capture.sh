#!/bin/bash
# Pick the HDMI-RX capture node and export it for the gateway/ustreamer.
# RK3588's native HDMI input shows up as a V4L2 device; its name varies by
# kernel ("stream_cif_mipi_id0", "rk_hdmirx", "hdmirx"). Fall back to video0
# (a USB UVC dongle) so RK3588S / Pi boards still work.
set -euo pipefail
OUT=/run/kvm/capture.env
mkdir -p /run/kvm

dev=""
for v in /dev/video*; do
  [ -e "$v" ] || continue
  name=$(v4l2-ctl -d "$v" --info 2>/dev/null | awk -F': ' '/Card type/{print tolower($2)}')
  case "$name" in
    *hdmirx*|*hdmi*|*cif*) dev="$v"; break ;;
  esac
done
[ -n "$dev" ] || dev=$(ls /dev/video0 2>/dev/null || true)

if [ -z "$dev" ]; then
  echo "wait-capture: no capture device yet (HDMI-RX driver loaded? dongle plugged?)" >&2
  echo "KVM_CAPTURE_DEV=" > "$OUT"
  exit 0
fi
echo "KVM_CAPTURE_DEV=$dev" > "$OUT"
echo "wait-capture: capture device = $dev"
