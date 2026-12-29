#!/bin/bash
# Pick the capture device and export it for the gateway: the board's own HDMI input (rk_hdmirx)
# first, else a USB capture stick. The other /dev/video* of these boards are camera and codec
# nodes, which never have the target's picture.
set -euo pipefail
OUT="${KVM_CAPTURE_ENV:-/run/kvm/capture.env}"
mkdir -p "$(dirname "$OUT")"

pick() { # driver name pattern
  local v
  for v in ${KVM_VIDEO_NODES:-/dev/video*}; do
    [ -e "$v" ] || continue
    v4l2-ctl -d "$v" --info 2>/dev/null | grep -qiE "^\s*(Driver name|Card type)\s*:.*($1)" || continue
    # A USB stick also has a node for its metadata, which has no picture formats.
    v4l2-ctl -d "$v" --list-formats 2>/dev/null | grep -q '\[0\]' || continue
    echo "$v"; return
  done
}
# The HDMI input gives raw pictures; a stick has MJPEG, which USB has the room for.
dev="$(pick hdmirx)"; fmt=BGR24
[ -n "$dev" ] || { dev="$(pick uvcvideo)"; fmt=MJPEG; }
printf 'KVM_CAPTURE_DEV=%s\nKVM_CAPTURE_FORMAT=%s\n' "$dev" "$fmt" > "$OUT"
[ -n "$dev" ] && echo "wait-capture: $dev ($fmt)" || echo "wait-capture: no HDMI input and no USB capture stick found" >&2
