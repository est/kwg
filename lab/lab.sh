#!/bin/bash
# lab.sh - WireGuard + eBPF obfuscation lab built entirely out of network namespaces.
#
#   srv(netns) --s0--+                                  +--c0-- cli(netns)
#                     |                                  |
#                     +------------ rtr(netns) ----------+
#                        veth "vrs"        veth "vrc"
#
# rtr plays the role of an intermediate network: it forwards IPv6 between the two
# legs and applies a *per UDP flow* 1 Mbit/s policer, emulating a per-flow QoS
# cap.
#
# Everything runs as root; call it through:  sudo bash lab.sh <cmd> [args]
#
# commands:
#   up                 build the topology, generate keys, start WireGuard
#   down               tear everything down
#   qos  on|off        enable/disable the per-flow 1Mbit UDP policer
#   obfs on|off [if]   attach the tc-bpf obfuscator (default: srv on all links)
#   status             show interfaces, wg, tc filters
#
set -u

LABDIR=${LABDIR:-/run/wgobfs-lab}
REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}   # repo root (scripts live in lab/)
OBJ=${OBJ:-$REPO/ebpf/build/wg_obfs.o}
WGPORT=${WGPORT:-51820}

# IPv6 "internet" addressing
SRV6=2001:db8:1::2; RSRV6=2001:db8:1::1
CLI6=2001:db8:2::2; RCLI6=2001:db8:2::1
# inner tunnel addressing
WG6_SRV=fd00:9::1; WG6_CLI=fd00:9::2
WG4_SRV=10.9.0.1;  WG4_CLI=10.9.0.2

NS_SRV=wsrv
NS_CLI=wcli
NS_RTR=wrtr

msg() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }

nsexec() { ip netns exec "$1" "${@:2}"; }

# ---------------------------------------------------------------- topology --
cmd_up() {
	mkdir -p "$LABDIR"
	cmd_down >/dev/null 2>&1 || true

	msg "creating namespaces"
	ip netns add $NS_SRV
	ip netns add $NS_CLI
	ip netns add $NS_RTR

	ip link add vs type veth peer name s0 netns $NS_SRV
	ip link add vc type veth peer name c0 netns $NS_CLI
	ip link set vs netns $NS_RTR
	ip link set vc netns $NS_RTR
	ip link set lo up
	nsexec $NS_SRV ip link set lo up
	nsexec $NS_CLI ip link set lo up
	nsexec $NS_RTR ip link set lo up
	nsexec $NS_RTR ip link set vs up
	nsexec $NS_RTR ip link set vc up
	nsexec $NS_SRV ip link set s0 up
	nsexec $NS_CLI ip link set c0 up

	msg "addressing"
	nsexec $NS_SRV ip -6 addr add $SRV6/64 dev s0
	nsexec $NS_CLI ip -6 addr add $CLI6/64 dev c0
	nsexec $NS_RTR ip -6 addr add $RSRV6/64 dev vs
	nsexec $NS_RTR ip -6 addr add $RCLI6/64 dev vc
	nsexec $NS_SRV ip -4 addr add 192.168.101.2/24 dev s0
	nsexec $NS_CLI ip -4 addr add 192.168.102.2/24 dev c0
	nsexec $NS_RTR ip -4 addr add 192.168.101.1/24 dev vs
	nsexec $NS_RTR ip -4 addr add 192.168.102.1/24 dev vc

	# rtr acts as a router
	for n in $NS_SRV $NS_CLI $NS_RTR; do
		nsexec $n sysctl -qw net.ipv6.conf.all.forwarding=1
		nsexec $n sysctl -qw net.ipv6.conf.all.accept_ra=0
		nsexec $n sysctl -qw net.ipv4.ip_forward=1
	done
	nsexec $NS_SRV ip -6 route add default via $RSRV6
	nsexec $NS_CLI ip -6 route add default via $RCLI6
	nsexec $NS_SRV ip route add default via 192.168.101.1
	nsexec $NS_CLI ip route add default via 192.168.102.1

	msg "generating WireGuard keys"
	umask 077
	nsexec $NS_SRV wg genkey >"$LABDIR/srv.key"
	nsexec $NS_CLI wg genkey >"$LABDIR/cli.key"
	nsexec $NS_SRV wg pubkey <"$LABDIR/srv.key" >"$LABDIR/srv.pub"
	nsexec $NS_CLI wg pubkey <"$LABDIR/cli.key" >"$LABDIR/cli.pub"
	SRVPUB=$(cat "$LABDIR/srv.pub")
	CLIPUB=$(cat "$LABDIR/cli.pub")

	msg "starting WireGuard (server on [$SRV6]:$WGPORT)"
	nsexec $NS_SRV ip link add wg0 type wireguard
	nsexec $NS_SRV wg set wg0 listen-port $WGPORT private-key "$LABDIR/srv.key"
	nsexec $NS_SRV ip -6 addr add ${WG6_SRV}/128 dev wg0
	nsexec $NS_SRV ip -4 addr add ${WG4_SRV}/24 dev wg0
	nsexec $NS_SRV ip link set wg0 up

	nsexec $NS_CLI ip link add wg0 type wireguard
	nsexec $NS_CLI wg set wg0 private-key "$LABDIR/cli.key"
	nsexec $NS_CLI ip -6 addr add ${WG6_CLI}/128 dev wg0
	nsexec $NS_CLI ip -4 addr add ${WG4_CLI}/24 dev wg0
	nsexec $NS_CLI ip link set wg0 up

	# configure peers *after* the links are up so the allowed-ips routes stick
	nsexec $NS_SRV wg set wg0 peer "$CLIPUB" \
		allowed-ips ${WG6_CLI}/128,${WG4_CLI}/32
	nsexec $NS_CLI wg set wg0 peer "$SRVPUB" \
		allowed-ips ${WG6_SRV}/128,${WG4_SRV}/32 \
		endpoint "[$SRV6]:$WGPORT" persistent-keepalive 15

	# the bare "wg" tool does not install routes (wg-quick does), so do it here
	nsexec $NS_SRV ip -6 route replace ${WG6_CLI}/128 dev wg0
	nsexec $NS_SRV ip route     replace ${WG4_CLI}/32  dev wg0
	nsexec $NS_CLI ip -6 route replace ${WG6_SRV}/128 dev wg0
	nsexec $NS_CLI ip route     replace ${WG4_SRV}/32  dev wg0

	msg "lab up.  try: sudo bash $0 status"
}

cmd_down() {
	for n in $NS_SRV $NS_CLI $NS_RTR; do
		ip netns del $n 2>/dev/null
	done
	# ip link del vs/vc is implicit with the netns; clean stray links anyway
	ip link del vs 2>/dev/null
	ip link del vc 2>/dev/null
	return 0
}

# ------------------------------------------------------------------- qos ----
# Per-UDP-flow policer: drop UDP packets of a flow once it exceeds 1 Mbit/s.
cmd_qos() {
	local what=${1:-on}
	nsexec $NS_RTR nft delete table inet qos 2>/dev/null
	[ "$what" = off ] && { msg "QoS off"; return 0; }
	[ "$what" = on ] || die "qos: on|off"

	nsexec $NS_RTR nft add table inet qos
	nsexec $NS_RTR nft add chain inet qos lim \
		"{ type filter hook forward priority 0; policy accept; }"
	# 1 Mbit/s == 125 kbytes/s, per (src,dst,sport,dport) 5-tuple
	nsexec $NS_RTR nft add rule inet qos lim meta l4proto udp \
		meter udp_flow4 "{ ip saddr . ip daddr . udp sport . udp dport limit rate over 125 kbytes/second burst 32 kbytes }" counter drop
	nsexec $NS_RTR nft add rule inet qos lim meta l4proto udp \
		meter udp_flow6 "{ ip6 saddr . ip6 daddr . udp sport . udp dport limit rate over 125 kbytes/second burst 32 kbytes }" counter drop
	msg "QoS on: per-UDP-flow policed to 1 Mbit/s"
}

# ------------------------------------------------------------------ obfs ----
# attach the tc-bpf obfuscator to the WAN link of srv (default) or cli
cmd_obfs() {
	local what=${1:-on} who=${2:-srv}
	local ns iface
	case $who in
		srv|all) ns=$NS_SRV; iface=s0 ;;
		cli)     ns=$NS_CLI; iface=c0 ;;
		*) die "obfs: on|off [srv|cli|all]" ;;
	esac
	[ -f "$OBJ" ] || die "object file $OBJ not found (build it first)"

	if [ "$what" = off ]; then
		nsexec $ns tc filter del dev $iface egress 2>/dev/null
		nsexec $ns tc filter del dev $iface ingress 2>/dev/null
		msg "obfs off on $who/$iface"
		return 0
	fi

	nsexec $ns tc qdisc add dev $iface clsact 2>/dev/null
	nsexec $ns tc filter del dev $iface egress 2>/dev/null
	nsexec $ns tc filter del dev $iface ingress 2>/dev/null
	nsexec $ns tc filter add dev $iface egress  bpf da obj "$OBJ" sec tc/egress  || die "egress load failed"
	nsexec $ns tc filter add dev $iface ingress bpf da obj "$OBJ" sec tc/ingress || die "ingress load failed"
	msg "obfs on  on $who/$iface"
}

# ------------------------------------------------------------ rehandshake ---
# Force a brand new handshake by dropping the peer sessions and re-adding them.
cmd_flush() {
	[ -f "$LABDIR/srv.pub" ] || die "lab not up"
	local SRVPUB CLIPUB
	SRVPUB=$(cat "$LABDIR/srv.pub")
	CLIPUB=$(cat "$LABDIR/cli.pub")

	nsexec $NS_CLI wg set wg0 peer "$SRVPUB" remove
	nsexec $NS_SRV wg set wg0 peer "$CLIPUB" remove
	sleep 1
	nsexec $NS_SRV wg set wg0 peer "$CLIPUB" allowed-ips ${WG6_CLI}/128,${WG4_CLI}/32
	nsexec $NS_CLI wg set wg0 peer "$SRVPUB" allowed-ips ${WG6_SRV}/128,${WG4_SRV}/32 \
		endpoint "[$SRV6]:$WGPORT" persistent-keepalive 15
	nsexec $NS_SRV ip -6 route replace ${WG6_CLI}/128 dev wg0
	nsexec $NS_SRV ip route     replace ${WG4_CLI}/32  dev wg0
	nsexec $NS_CLI ip -6 route replace ${WG6_SRV}/128 dev wg0
	nsexec $NS_CLI ip route     replace ${WG4_SRV}/32  dev wg0
	msg "sessions flushed, next traffic triggers a fresh handshake"
}

cmd_status() {
	msg "netns interfaces"
	for n in $NS_SRV $NS_RTR $NS_CLI; do
		echo "--- $n"
		nsexec $n ip -br addr 2>/dev/null | sed 's/^/    /'
	done
	msg "WireGuard"
	nsexec $NS_SRV wg show 2>/dev/null | sed 's/^/  [srv] /'
	nsexec $NS_CLI wg show 2>/dev/null | sed 's/^/  [cli] /'
	msg "tc filters"
	for p in "$NS_SRV s0" "$NS_CLI c0"; do
		echo "--- $p"
		nsexec ${p% *} tc filter show dev ${p#* } egress 2>/dev/null | sed 's/^/    e /'
		nsexec ${p% *} tc filter show dev ${p#* } ingress 2>/dev/null | sed 's/^/    i /'
	done
}

case "${1:-}" in
	up)     cmd_up ;;
	down)   cmd_down ;;
	qos)    shift; cmd_qos "$@" ;;
	obfs)   shift; cmd_obfs "$@" ;;
	flush)  cmd_flush ;;
	status) cmd_status ;;
	*) sed -n '2,25p' "$0"; exit 1 ;;
esac
