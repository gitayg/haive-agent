#!/bin/bash
# Enroll this appliance with a hub: `sudo kvm-enroll https://hub.example.com [name]` asks for the
# enrollment token (dashboard: Register a device). The board then shows up as a device of the
# account the token belongs to, with a KVM badge.
#
# `kvm-enroll --boot` (kvm-enroll.service) does the same from KVM_HUB_URL, KVM_ENROLL_TOKEN and
# KVM_CONNECTOR_NAME in /etc/kvm/gateway.env, for boards set up before they are first started. The
# token is taken out of the file once it is used.
set -euo pipefail
ENVF="${KVM_ENV_FILE:-/etc/kvm/gateway.env}"
AGENT="${KVM_AGENT:-/usr/local/bin/it-ai}"

setting() { sed -n "s/^$1=//p" "$ENVF" | tail -n1 | sed 's/^"\(.*\)"$/\1/'; }
die() { echo "kvm-enroll: $*" >&2; exit 1; }

if [ "${1:-}" = "--boot" ]; then
  url="$(setting KVM_HUB_URL)"; name="$(setting KVM_CONNECTOR_NAME)"; tok="$(setting KVM_ENROLL_TOKEN)"
  [ -n "$url" ] && [ -n "$tok" ] || exit 0
else
  url="${1:-$(setting KVM_HUB_URL)}"; name="${2:-$(setting KVM_CONNECTOR_NAME)}"
  [ -n "$url" ] || die "usage: kvm-enroll https://hub.example.com [name]"
  [ "$(id -u)" = 0 ] || [ -n "${KVM_AGENT:-}" ] || die "run it with sudo"
  read -rsp "Enrollment token (htok_…): " tok; echo
fi
case "$url" in https://*) ;; http://*) echo "kvm-enroll: warning: $url is not encrypted" >&2 ;; *) die "the hub address must start with https://" ;; esac
case "$tok" in htok_*) ;; *) die "that is not an enrollment token (they start with htok_)" ;; esac
[ -x "$AGENT" ] || die "$AGENT is missing"
[ -n "$name" ] || name="kvm-$(head -c 8 /etc/machine-id)"

# In the environment, not in the arguments, which every user of the board can read.
HIVE_RELAY_TOKEN="$tok" "$AGENT" --relay "$url" --name "$name" --install
sed -i 's/^KVM_ENROLL_TOKEN=.*/KVM_ENROLL_TOKEN=/' "$ENVF"
echo "kvm-enroll: $name is enrolling with $url; it shows up in the dashboard within a minute"
