#!/usr/bin/env bash
# Asking a device that is on our wire with an address of another subnet (netscan/beside.rs), against
# real interfaces: one behind a cable on which we have an address, one behind a cable without. Each
# answers only its own subnet, has no router, and speaks Modbus as a small Schneider controller does.
# 192.168.93.250 is taken. Needs root.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(cargo test -p it-ai-agent --bin it-ai --no-run --message-format=json 2>/dev/null | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d["target"]["name"]=="it-ai": print(d["executable"])' | tail -1)
ip netns add bsA; ip netns add bsB; ip netns add bsD
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; ip netns del bsA; ip netns del bsB; ip netns del bsD' EXIT
plc='
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self):
        q = self.request.recv(300)
        if len(q) < 11 or q[7] != 0x2b: return
        objs = [b"Schneider Electric", b"TM221CE24R", b"V1.6"] if q[9] == 1 else []
        pdu = bytes([0x2b, 0x0e, q[9], 1, 0, 0, len(objs)]) + b"".join(bytes([i, len(o)]) + o for i, o in enumerate(objs))
        self.request.sendall(q[:4] + (len(pdu) + 1).to_bytes(2, "big") + q[6:7] + pdu)
class S(socketserver.ThreadingTCPServer): allow_reuse_address = True
S(("", 502), H).serve_forever()'
wire() { # namespace, our end, its end, its hardware address, its addresses
  ip link add "$2" type veth peer name "$3"
  ip link set "$2" netns bsA; ip link set "$3" netns "$1"
  ip netns exec "$1" ip link set "$3" address "$4"
  for a in "${@:5}"; do ip netns exec "$1" ip addr add "$a" dev "$3"; done
  ip netns exec "$1" ip link set "$3" up; ip netns exec bsA ip link set "$2" up
  ip netns exec "$1" sysctl -qw "net.ipv4.conf.$3.arp_ignore=2"
  ip netns exec "$1" python3 -c "$plc" & pids+=($!)
}
wire bsB swa swb 00:00:54:6a:72:9d 192.168.93.85/24 192.168.93.250/24
wire bsD swc swd 00:00:54:6a:72:9e 192.168.94.85/24
ip netns exec bsA ip addr add 10.77.0.1/24 dev swa
sleep 1
ip netns exec bsA "$bin" of_another_subnet_is_asked --ignored --nocapture
