#!/bin/bash
# Bring up the USB-ethernet (NCM) gadget side as a live file-share path to the
# TARGET. The target sees a new USB network adapter; we hand it an IP over DHCP
# and expose a WebDAV/HTTP share so files move both ways without the
# mass-storage single-writer problem.
#
# Range is link-local and host-only; nothing is routed. Safe to skip if the NCM
# function was not composed (KVM_ENABLE_NCM=0).
set -euo pipefail

IFACE="${KVM_NCM_IFACE:-usb0}"
SELF_IP="${KVM_NCM_IP:-10.77.0.1}"
NET="${KVM_NCM_NET:-10.77.0.0/24}"
DHCP_RANGE="${KVM_NCM_DHCP:-10.77.0.10,10.77.0.50,255.255.255.0,1h}"
SHARE_DIR="${KVM_SHARE_DIR:-/var/lib/kvm/share}"

up() {
  # The NCM interface appears once the gadget is bound; wait briefly for it.
  for _ in $(seq 20); do ip link show "$IFACE" >/dev/null 2>&1 && break; sleep 0.25; done
  ip link show "$IFACE" >/dev/null 2>&1 || { echo "usb-net: $IFACE not present (NCM disabled?)"; exit 0; }
  mkdir -p "$SHARE_DIR"
  ip addr flush dev "$IFACE" 2>/dev/null || true
  ip addr add "$SELF_IP/24" dev "$IFACE" 2>/dev/null || true
  ip link set "$IFACE" up
  # Minimal DHCP for just this link so the target auto-configures.
  pkill -f "dnsmasq.*$IFACE" 2>/dev/null || true
  dnsmasq --interface="$IFACE" --bind-interfaces \
    --dhcp-range="$DHCP_RANGE" \
    --dhcp-option=3 --dhcp-option=6 \
    --pid-file=/run/kvm-dnsmasq-$IFACE.pid --except-interface=lo 2>/dev/null || \
    echo "usb-net: dnsmasq not started (install dnsmasq); static IP on target still works"
  echo "usb-net: $IFACE up at $SELF_IP, share=$SHARE_DIR (net $NET)"
}

down() {
  pkill -f "dnsmasq.*$IFACE" 2>/dev/null || true
  ip addr flush dev "$IFACE" 2>/dev/null || true
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 {up|down}" >&2; exit 2 ;;
esac
