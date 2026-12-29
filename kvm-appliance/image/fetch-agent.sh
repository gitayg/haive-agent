#!/usr/bin/env bash
# Put the released arm64 agent (the headless build: this board has no desktop) at $1, and refuse it
# unless its release signature is good. The version is this repository's own; AGENT_REV overrides it.
set -euo pipefail
OUT="$1"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REV="${AGENT_REV:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)}"
URL="https://github.com/gitayg/haive-agent/releases/download/v$REV/it-ai-linux-arm64-headless"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
curl -fsSL --retry 3 "$URL" -o "$T/agent"
curl -fsSL --retry 3 "$URL.sig" -o "$T/agent.sig"
# The ed25519 key pinned in crates/agent/src/updatesig.rs, as DER.
key="$(sed -n '/^const ED25519_PUBKEY/,/^];/p' "$ROOT/crates/agent/src/updatesig.rs" | grep -oE '0x[0-9a-f]{2}' | sed 's/0x//' | tr -d '\n')"
[ "${#key}" = 64 ] || { echo "fetch-agent: no pinned key found" >&2; exit 1; }
printf "$(printf '302a300506032b6570032100%s' "$key" | sed 's/../\\x&/g')" > "$T/pub.der"
openssl pkeyutl -verify -pubin -inkey "$T/pub.der" -keyform DER -rawin -in "$T/agent" -sigfile "$T/agent.sig"
install -D -m0755 "$T/agent" "$OUT"
echo "fetch-agent: agent $REV in $OUT"
