#!/bin/bash
# Compose the KVM USB gadget on an RK3588 Orange Pi (USB-C in device/DRD mode).
#
# One composite USB device presents, to the TARGET computer:
#   hidg0  - boot keyboard
#   hidg1  - absolute-position mouse (web cursor maps 1:1)
#   hidg2  - relative mouse (games / pointer-lock / RDP)
#   mass_storage.usb0 - virtual media ("map as USB drive" / boot an ISO)
#   ncm.usb0 - USB-ethernet (live file share, optional)
#
# Idempotent: tear down then recreate. Run as root, before kvm-gateway.
set -euo pipefail

G=/sys/kernel/config/usb_gadget/kvm
MSD_IMG="${KVM_MSD_IMG:-/var/lib/kvm/media/blank.img}"
VID="${KVM_USB_VID:-0x1d6b}"   # Linux Foundation
PID="${KVM_USB_PID:-0x0104}"   # Multifunction composite
SERIAL="${KVM_USB_SERIAL:-$(cat /etc/machine-id 2>/dev/null | head -c 16 || echo kvm0001)}"
MANUF="${KVM_USB_MANUF:-HaiveControl}"
PRODUCT="${KVM_USB_PRODUCT:-HaiveKVM Connector}"

teardown() {
  [ -d "$G" ] || return 0
  echo "" > "$G/UDC" 2>/dev/null || true
  # remove function links from config, then functions, then strings/config, then gadget
  find "$G"/configs/*/ -maxdepth 1 -type l -exec rm -f {} + 2>/dev/null || true
  rmdir "$G"/configs/*/strings/0x409 2>/dev/null || true
  rmdir "$G"/configs/* 2>/dev/null || true
  rmdir "$G"/functions/* 2>/dev/null || true
  rmdir "$G"/strings/0x409 2>/dev/null || true
  rmdir "$G" 2>/dev/null || true
}

hidfunc() {  # $1=name $2=protocol $3=subclass $4=report_len $5=descriptor-hex
  local f="$G/functions/hid.$1"
  mkdir -p "$f"
  echo "$2" > "$f/protocol"
  echo "$3" > "$f/subclass"
  echo "$4" > "$f/report_length"
  echo -ne "$5" > "$f/report_desc"
}

main() {
  modprobe libcomposite 2>/dev/null || true
  teardown
  mkdir -p "$G"
  echo "$VID" > "$G/idVendor"
  echo "$PID" > "$G/idProduct"
  echo 0x0200 > "$G/bcdUSB"       # USB 2.0 reporting (works on USB3 UDC too)
  echo 0x0100 > "$G/bcdDevice"
  mkdir -p "$G/strings/0x409"
  echo "$SERIAL"  > "$G/strings/0x409/serialnumber"
  echo "$MANUF"   > "$G/strings/0x409/manufacturer"
  echo "$PRODUCT" > "$G/strings/0x409/product"

  # --- HID: keyboard (boot protocol, 8-byte report) ---
  hidfunc kbd 1 1 8 \
    '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x05\x75\x01\x05\x08\x19\x01\x29\x05\x91\x02\x95\x01\x75\x03\x91\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0'

  # --- HID: absolute mouse (buttons + X/Y 0..32767 + wheel), 6-byte report ---
  hidfunc mouseabs 0 0 6 \
    '\x05\x01\x09\x02\xa1\x01\x09\x01\xa1\x00\x05\x09\x19\x01\x29\x03\x15\x00\x25\x01\x95\x03\x75\x01\x81\x02\x95\x01\x75\x05\x81\x03\x05\x01\x09\x30\x09\x31\x16\x00\x00\x26\xff\x7f\x36\x00\x00\x46\xff\x7f\x75\x10\x95\x02\x81\x02\x09\x38\x15\x81\x25\x7f\x75\x08\x95\x01\x81\x06\xc0\xc0'

  # --- HID: relative mouse (buttons + dX/dY + wheel), 4-byte report ---
  hidfunc mouserel 0 0 4 \
    '\x05\x01\x09\x02\xa1\x01\x09\x01\xa1\x00\x05\x09\x19\x01\x29\x03\x15\x00\x25\x01\x95\x03\x75\x01\x81\x02\x95\x01\x75\x05\x81\x03\x05\x01\x09\x30\x09\x31\x09\x38\x15\x81\x25\x7f\x75\x08\x95\x03\x81\x06\xc0\xc0'

  # --- Mass storage (virtual media) ---
  mkdir -p "$(dirname "$MSD_IMG")"
  [ -f "$MSD_IMG" ] || { dd if=/dev/zero of="$MSD_IMG" bs=1M count=8 status=none; }
  local m="$G/functions/mass_storage.usb0"
  mkdir -p "$m"
  echo 1 > "$m/stall"
  echo 0 > "$m/lun.0/cdrom"
  echo 1 > "$m/lun.0/removable"
  echo 0 > "$m/lun.0/ro"
  echo 1 > "$m/lun.0/nofua"
  echo "$MSD_IMG" > "$m/lun.0/file"

  # --- USB ethernet (NCM) for a live file share (optional; usb0 on the host) ---
  if [ "${KVM_ENABLE_NCM:-1}" = "1" ]; then
    mkdir -p "$G/functions/ncm.usb0"
  fi

  # --- Config, bind the functions ---
  mkdir -p "$G/configs/c.1/strings/0x409"
  echo "HaiveKVM" > "$G/configs/c.1/strings/0x409/configuration"
  echo 250 > "$G/configs/c.1/MaxPower"
  ln -s "$G/functions/hid.kbd"      "$G/configs/c.1/" 2>/dev/null || true
  ln -s "$G/functions/hid.mouseabs" "$G/configs/c.1/" 2>/dev/null || true
  ln -s "$G/functions/hid.mouserel" "$G/configs/c.1/" 2>/dev/null || true
  ln -s "$G/functions/mass_storage.usb0" "$G/configs/c.1/" 2>/dev/null || true
  [ -d "$G/functions/ncm.usb0" ] && ln -s "$G/functions/ncm.usb0" "$G/configs/c.1/" 2>/dev/null || true

  # Bind to the first available UDC (override with KVM_UDC)
  local udc
  udc="${KVM_UDC:-$(ls /sys/class/udc 2>/dev/null | head -n1)}"
  if [ -z "$udc" ]; then
    echo "usb-gadget: no UDC found — is the USB-C port in device/DRD mode? (dr_mode=otg/peripheral)" >&2
    exit 1
  fi
  echo "$udc" > "$G/UDC"
  echo "usb-gadget: bound to UDC $udc; hidg0=kbd hidg1=mouseabs hidg2=mouserel"
}

case "${1:-up}" in
  up)   main ;;
  down) teardown ;;
  *)    echo "usage: $0 {up|down}" >&2; exit 2 ;;
esac
