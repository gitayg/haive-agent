#!/bin/bash
# Before the gateway starts: take over the settings file from the card's setup partition, and make
# sure the board has an access code. Runs at every start, so a settings file can be added later.
#
# moorai-kvm.txt has KEY=value lines (the hub makes it): KVM_HUB_URL, KVM_ENROLL_TOKEN,
# KVM_CONNECTOR_NAME, KVM_AUTH_TOKEN. It is deleted once read, as it holds an enrollment token.
# The access code opens the console and is the password of the `moorai` account.
set -euo pipefail
ENVF="${KVM_ENV_FILE:-/etc/kvm/gateway.env}"
USER_NAME="${KVM_USER:-moorai}"
mkdir -p "${KVM_STATE:-/var/lib/kvm}"/{media,share}
chmod 600 "$ENVF"

put() { # key value: values are checked below and hold no newline
  local t; t="$(mktemp "$ENVF.XXXX")"
  grep -v "^$1=" "$ENVF" > "$t" || true
  echo "$1=$2" >> "$t"
  chmod 600 "$t"; mv "$t" "$ENVF"
}

setup=""
if [ -n "${KVM_SETUP_DIR:-}" ]; then setup="$KVM_SETUP_DIR"; else
  for l in CIDATA config; do
    [ -e "/dev/disk/by-label/$l" ] || continue
    mkdir -p /run/kvm/setup
    mount -t vfat -o umask=077 "/dev/disk/by-label/$l" /run/kvm/setup && setup=/run/kvm/setup
    break
  done
fi

code=""
f="$setup/moorai-kvm.txt"
if [ -n "$setup" ] && [ -f "$f" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"; line="${line#$'\xef\xbb\xbf'}"
    k="${line%%=*}"; v="${line#*=}"
    case "$k" in
      KVM_HUB_URL)        [[ "$v" =~ ^https?://[A-Za-z0-9._:/-]+$ ]] || v="" ;;
      KVM_ENROLL_TOKEN)   [[ "$v" =~ ^htok_[A-Za-z0-9_-]+$ ]] || v="" ;;
      KVM_CONNECTOR_NAME) [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || v="" ;;
      KVM_AUTH_TOKEN)     [[ "$v" =~ ^[A-Za-z0-9-]{16,128}$ ]] || v=""; code="$v" ;;
      *) continue ;;
    esac
    if [ -n "$v" ]; then put "$k" "$v"; echo "firstboot: $k taken from the settings file"
    else echo "firstboot: $k in the settings file is not valid, ignored" >&2; fi
  done < "$f"
  rm -f "$f"
fi

if ! grep -qE '^KVM_AUTH_TOKEN=.+' "$ENVF"; then
  code="$(od -An -tx1 -N20 /dev/urandom | tr -d ' \n')"
  put KVM_AUTH_TOKEN "$code"
  echo "firstboot: made an access code"
  # Nobody has seen it, so leave it where the card's owner can read it.
  [ -z "$setup" ] || printf 'Access code of this board (console, and password of the account "%s"):\r\n%s\r\n' "$USER_NAME" "$code" > "$setup/kvm-access.txt"
fi
if [ -n "$code" ] && id "$USER_NAME" >/dev/null 2>&1; then echo "$USER_NAME:$code" | chpasswd; fi
sync
[ "$setup" != /run/kvm/setup ] || umount /run/kvm/setup
