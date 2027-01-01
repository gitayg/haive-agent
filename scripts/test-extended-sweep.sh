#!/usr/bin/env bash
# The extended (ARP) sweep against real devices: two network namespaces on one wire, in one of which
# there are a device on our subnet, one with an address of another subnet, and one on a passive network.
# One more is behind a second wire on which we have no address. Needs root. Takes two and a half minutes.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(cargo test -p it-ai-agent --bin it-ai --no-run --message-format=json 2>/dev/null | python3 -c 'import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d["target"]["name"]=="it-ai": print(d["executable"])' | tail -1)
ip netns add swA; ip netns add swB; ip netns add swD
trap 'ip netns del swA; ip netns del swB; ip netns del swD' EXIT
ip link add swa type veth peer name swb
ip link set swa netns swA; ip link set swb netns swB
ip netns exec swB ip link set swb address 00:00:54:6a:72:9d
ip netns exec swA ip addr add 10.77.0.1/24 dev swa; ip netns exec swA ip link set swa up
for a in 10.77.0.2/24 192.168.93.85/24 192.168.70.9/24; do ip netns exec swB ip addr add "$a" dev swb; done
ip netns exec swB ip link set swb up
# It answers only those of its own subnet and probes, as some industrial devices do.
ip netns exec swB sysctl -qw net.ipv4.conf.swb.arp_ignore=2
ip link add swc type veth peer name swd
ip link set swc netns swA; ip link set swd netns swD
ip netns exec swA ip link set swc up
ip netns exec swD ip addr add 192.168.93.86/24 dev swd; ip netns exec swD ip link set swd up
ip netns exec swA "$bin" arp_on_a_real --ignored --nocapture
