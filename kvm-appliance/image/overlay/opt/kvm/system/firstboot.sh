#!/bin/bash
# First-boot setup, before the gateway starts: generate the console's access token if none was
# baked in. Enrollment with a hub is kvm-enroll.sh.
set -euo pipefail
ENVF="${KVM_ENV_FILE:-/etc/kvm/gateway.env}"
mkdir -p "${KVM_STATE:-/var/lib/kvm}"/{media,share}
chmod 600 "$ENVF"
if ! grep -qE '^KVM_AUTH_TOKEN=.+' "$ENVF"; then
  tok="$(od -An -tx1 -N20 /dev/urandom | tr -d ' \n')"
  sed -i '/^KVM_AUTH_TOKEN=/d' "$ENVF"
  echo "KVM_AUTH_TOKEN=$tok" >> "$ENVF"
  echo "firstboot: generated access token"
fi
