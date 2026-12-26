#!/bin/bash
# One-shot first-boot setup: generate an access token if none was baked in, and
# (optionally) register this appliance with a HaiveControl hub as a KVM connector.
set -euo pipefail
ENVF=/etc/kvm/gateway.env
mkdir -p /var/lib/kvm/media /var/lib/kvm/share

# 1) access token
if ! grep -qE '^KVM_AUTH_TOKEN=.+' "$ENVF"; then
  tok="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32)"
  sed -i "s|^KVM_AUTH_TOKEN=.*|KVM_AUTH_TOKEN=$tok|" "$ENVF"
  echo "firstboot: generated access token"
fi

# 2) hub registration (best-effort; the appliance also works standalone on the LAN)
. "$ENVF" 2>/dev/null || true
if [ -n "${KVM_HUB_URL:-}" ]; then
  name="${KVM_CONNECTOR_NAME:-haive-kvm-$(cat /etc/machine-id | head -c 8)}"
  # The HaiveControl agent (if baked in) performs the real signed enrolment; this
  # is a lightweight announce so the hub lists the connector immediately.
  curl -fsS --max-time 10 -X POST "$KVM_HUB_URL/relay/announce" \
    -H 'Content-Type: application/json' \
    --data "{\"kind\":\"kvm\",\"name\":\"$name\",\"port\":${KVM_HTTP_PORT:-8080}}" \
    >/dev/null 2>&1 && echo "firstboot: announced to hub as $name" || \
    echo "firstboot: hub announce failed (will retry via agent)"
fi

systemctl disable kvm-firstboot.service || true
