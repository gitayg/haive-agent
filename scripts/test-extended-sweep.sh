#!/usr/bin/env bash
# The extended (ARP) sweep against real devices: two network namespaces on one wire, in one of which
# there are a device on our subnet, one with an address of another subnet, and one on a passive network.
# Needs root. Takes less than a minute.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(cargo test -p it-ai-agent --bin it-ai --no-run --message-format=json 2>/dev/null | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d["target"]["name"]=="it-ai": print(d["executable"])' | tail -1)
ip netns add swA; ip netns add swB
trap 'ip netns del swA; ip netns del swB' EXIT
ip link add swa type veth peer name swb
ip link set swa netns swA; ip link set swb netns swB
ip netns exec swB ip link set swb address 00:00:54:6a:72:9d
ip netns exec swA ip addr add 10.77.0.1/24 dev swa; ip netns exec swA ip link set swa up
for a in 10.77.0.2/24 192.168.93.85/24 192.168.70.9/24; do ip netns exec swB ip addr add "$a" dev swb; done
ip netns exec swB ip link set swb up
ip netns exec swA "$bin" arp_on_a_real --ignored --nocapture
