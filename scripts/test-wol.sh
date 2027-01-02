#!/usr/bin/env bash
# The Wake-on-LAN packet leaves by every cable (wol.rs), against real interfaces: one with the
# default route, one without, where a computer listens on each. Needs root.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(cargo test -p it-ai-agent --bin it-ai --no-run --message-format=json 2>/dev/null | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d["target"]["name"]=="it-ai": print(d["executable"])' | tail -1)
ip netns add wlA; ip netns add wlB; ip netns add wlC
pids=(); out=$(mktemp -d)
trap 'kill "${pids[@]}" 2>/dev/null || true; ip netns del wlA; ip netns del wlB; ip netns del wlC; rm -r "$out"' EXIT
listen='
import socket,sys
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.settimeout(20)
want=b"\xff"*6+bytes.fromhex("38052531105f")*16
while True:
    f=s.recv(2000)
    if want in f: print(f[:6].hex(":"), socket.inet_ntoa(f[26:30]), flush=True); break'
for w in "wlB a0 b0 192.168.7.5 192.168.7.1" "wlC a1 c0 10.77.0.11 10.77.0.1"; do
  read -r ns ours theirs from to <<<"$w"
  ip link add "$ours" type veth peer name "$theirs"
  ip link set "$ours" netns wlA; ip link set "$theirs" netns "$ns"
  ip -n wlA addr add "$from/24" dev "$ours"; ip -n wlA link set "$ours" up
  ip -n "$ns" addr add "$to/24" dev "$theirs"; ip -n "$ns" link set "$theirs" up
  ip netns exec "$ns" python3 -c "$listen" > "$out/$ns" & pids+=($!)
done
ip -n wlA route add default via 192.168.7.1
sleep 2
ip netns exec wlA "$bin" --ignored --nocapture --exact wol::tests::on_real_interfaces | grep sent
sleep 1
grep -q '^ff:ff:ff:ff:ff:ff 192.168.7.5$' "$out/wlB" || { echo "nothing came by the cable with the default route"; exit 1; }
grep -q '^ff:ff:ff:ff:ff:ff 10.77.0.11$' "$out/wlC" || { echo "nothing came by the second cable"; exit 1; }
echo "passed: it came by both cables"
