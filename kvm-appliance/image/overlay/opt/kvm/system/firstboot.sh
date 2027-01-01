#!/bin/bash
# Before the gateway starts: take over the settings file from the card's setup partition, and make
# sure the board has an access code. Runs at every start, so a settings file can be added later.
#
# moorai-kvm.txt has KEY=value lines (the hub makes it): KVM_HUB_URL, KVM_ENROLL_TOKEN,
# KVM_CONNECTOR_NAME, KVM_AUTH_TOKEN. It is deleted once read, as it holds an enrollment token.
# The access code (KVM_AUTH_TOKEN) opens the web console ONLY. It is NOT an OS credential: the
# `moorai` account stays password-locked and SSH is keys-only, so a leaked console code can never
# be used to log in or gain root.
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
  echo "firstboot: made a web console access code"
  # First provisioning only: nobody has seen it yet, so leave the WEB CONSOLE code where the
  # card's owner can read it, then have them delete the file. It is not an OS/root credential
  # (the account is locked and SSH is keys-only), so a stolen card yields at most console access.
  [ -z "$setup" ] || printf 'HaiveKVM web console access code:\r\n%s\r\n\r\nThis opens the web console only (it is NOT an SSH/OS password).\r\nDelete this file once you have noted the code.\r\n' "$code" > "$setup/kvm-access.txt"
fi
# The `moorai` account stays password-locked (set in the image); the web console code is never
# used as an OS password, so there is nothing to chpasswd here.

# Self-signed TLS cert for the web console, so the access token and all HID/video/media control
# are encrypted on the wire rather than sent in cleartext. Generated once; key kept owner-only.
TLSDIR="${KVM_STATE:-/var/lib/kvm}/tls"
if [ ! -s "$TLSDIR/cert.pem" ] || [ ! -s "$TLSDIR/key.pem" ]; then
  if command -v openssl >/dev/null; then
    mkdir -p "$TLSDIR"; chmod 700 "$TLSDIR"
    if openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$TLSDIR/key.pem" -out "$TLSDIR/cert.pem" -days 3650 \
        -subj "/CN=moorai-kvm" >/dev/null 2>&1; then
      chmod 600 "$TLSDIR/key.pem"; chmod 644 "$TLSDIR/cert.pem"
      echo "firstboot: generated a self-signed TLS cert for the web console"
    else
      echo "firstboot: TLS cert generation failed; console will serve plaintext HTTP" >&2
      rm -f "$TLSDIR/key.pem" "$TLSDIR/cert.pem"
    fi
  else
    echo "firstboot: openssl not found; console will serve plaintext HTTP" >&2
  fi
fi
sync
[ "$setup" != /run/kvm/setup ] || umount /run/kvm/setup
