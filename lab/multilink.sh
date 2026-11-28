#!/bin/bash
# multilink.sh - N WireGuard tunnels over IPv6 + the tc-bpf obfuscator, behind a
# per-UDP-flow 1 Mbit/s QoS.  Demonstrates three ways to beat the per-flow cap.
#
#   sudo bash multilink.sh up                 build topology + N tunnels
#   sudo bash multilink.sh mode off|ecmp|bond
#   sudo bash multilink.sh test [mode]        run throughput measurements
#   sudo bash multilink.sh down
#
# Modes:
#   off   - plain single tunnel (baseline, capped at 1 Mbit/s)
#   ecmp  - `ip route ... nexthop` equal-cost multipath: each *flow* picks one
#           tunnel, so N parallel flows get ~N Mbit/s (single flow still 1 Mbit)
#   bond  - gretap over each wgX, bonded with balance-rr: a *single* flow is
#           striped per packet across all N tunnels -> ~N Mbit/s
set -u

N=${N:-4}
LABDIR=${LABDIR:-/run/wgobfs-multilink}
REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}   # repo root (scripts live in lab/)
OBJ=${OBJ:-$REPO/ebpf/build/wg_obfs.o}
WGPORT=${WGPORT:-51820}          # wg0 port; tunnels use WGPORT..WGPORT+N-1

SRV6=2001:db8:1::2; RSRV6=2001:db8:1::1
CLI6=2001:db8:2::2; RCLI6=2001:db8:2::1
SVC_SRV=10.20.255.1              # service address, reachable over any tunnel
SVC_CLI=10.20.255.2

S=msrv; C=mcli; R=mrtr
msg() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }
x() { ip netns exec "$1" "${@:2}"; }
ports() { for i in $(seq 0 $((N-1))); do echo $((WGPORT+i)); done; }

# ------------------------------------------------------------------- setup --
cmd_up() {
	mkdir -p "$LABDIR"; chmod 700 "$LABDIR"
	cmd_down >/dev/null 2>&1 || true

	msg "namespaces + links"
	ip netns add $S; ip netns add $C; ip netns add $R
	ip link add vs type veth peer name s0 netns $S
	ip link add vc type veth peer name c0 netns $C
	ip link set vs netns $R; ip link set vc netns $R
	for n in $S $C $R; do x $n ip link set lo up; done
	x $R ip link set vs up; x $R ip link set vc up
	x $S ip link set s0 up; x $C ip link set c0 up
	x $S sysctl -qw net.ipv4.conf.all.rp_filter=0
	x $C sysctl -qw net.ipv4.conf.all.rp_filter=0
	x $R sysctl -qw net.ipv6.conf.all.forwarding=1
	x $R sysctl -qw net.ipv4.ip_forward=1
	x $S ip -6 addr add $SRV6/64 dev s0; x $S ip -6 route add default via $RSRV6
	x $C ip -6 addr add $CLI6/64 dev c0; x $C ip -6 route add default via $RCLI6
	x $R ip -6 addr add $RSRV6/64 dev vs; x $R ip -6 addr add $RCLI6/64 dev vc

	msg "key material"
	umask 077
	x $S wg genkey >$LABDIR/s.key; x $C wg genkey >$LABDIR/c.key
	x $S wg pubkey <$LABDIR/s.key >$LABDIR/s.pub
	x $C wg pubkey <$LABDIR/c.key >$LABDIR/c.pub

	msg "$N WireGuard tunnels on ports $(ports | tr '\n' ' ')"
	x $S ip link add dummy0 type dummy; x $S ip addr add $SVC_SRV/32 dev dummy0
	x $S ip link set dummy0 up
	x $C ip link add dummy0 type dummy; x $C ip addr add $SVC_CLI/32 dev dummy0
	x $C ip link set dummy0 up

	for i in $(seq 0 $((N-1))); do
		local p=$((WGPORT+i)) sv=10.20.$i.1 cv=10.20.$i.2
		x $S ip link add wg$i type wireguard
		x $S wg set wg$i listen-port $p private-key $LABDIR/s.key
		x $S ip addr add $sv/30 dev wg$i; x $S ip link set wg$i up mtu 1400
		x $C ip link add wg$i type wireguard
		x $C wg set wg$i listen-port $p private-key $LABDIR/c.key
		x $C ip addr add $cv/30 dev wg$i; x $C ip link set wg$i up mtu 1400
	done
	for i in $(seq 0 $((N-1))); do
		local p=$((WGPORT+i))
		x $S wg set wg$i peer "$(cat $LABDIR/c.pub)" \
			allowed-ips 10.20.$i.2/32,$SVC_CLI/32
		x $C wg set wg$i peer "$(cat $LABDIR/s.pub)" \
			allowed-ips 10.20.$i.1/32,$SVC_SRV/32 \
			endpoint "[$SRV6]:$p" persistent-keepalive 15
		x $S ip route replace 10.20.$i.2/32 dev wg$i
		x $C ip route replace 10.20.$i.1/32 dev wg$i
	done
	# the service address: on the server reply over any tunnel, on the client
	# we install the ECMP route only in "ecmp" mode
	x $S ip route replace $SVC_CLI/32 \
		nexthop dev wg0 weight 1 $(for i in $(seq 1 $((N-1))); do echo nexthop dev wg$i weight 1; done)
	x $C sysctl -qw net.ipv4.fib_multipath_hash_policy=1
	x $S sysctl -qw net.ipv4.fib_multipath_hash_policy=1
	msg "lab up  (try: mode/bond/ecmp + test)"
}

cmd_down() {
	for n in $S $C $R; do ip netns del $n 2>/dev/null; done
	ip link del vs 2>/dev/null; ip link del vc 2>/dev/null
	return 0
}

# ------------------------------------------------------------------- QoS ----
cmd_qos() {
	x $R nft delete table inet qos 2>/dev/null
	[ "${1:-on}" = off ] && { msg "QoS off"; return 0; }
	x $R nft add table inet qos
	x $R nft add chain inet qos lim "{ type filter hook forward priority 0; policy accept; }"
	x $R nft add rule inet qos lim meta l4proto udp \
		meter f4 "{ ip saddr . ip daddr . udp sport . udp dport limit rate over 125 kbytes/second burst 32 kbytes }" counter drop
	x $R nft add rule inet qos lim meta l4proto udp \
		meter f6 "{ ip6 saddr . ip6 daddr . udp sport . udp dport limit rate over 125 kbytes/second burst 32 kbytes }" counter drop
	msg "QoS on (1 Mbit/s per UDP flow)"
}

# ------------------------------------------------------------------ obfs ----
cmd_obfs() {
	[ -f "$OBJ" ] || die "build $OBJ first"
	if [ "${1:-on}" = off ]; then
		x $S tc filter del dev s0 egress 2>/dev/null
		x $S tc filter del dev s0 ingress 2>/dev/null
		x $C tc filter del dev c0 egress 2>/dev/null
		x $C tc filter del dev c0 ingress 2>/dev/null
		msg "obfs off"; return 0
	fi
	for p in "$S s0" "$C c0"; do
		x ${p% *} tc qdisc add dev ${p#* } clsact 2>/dev/null
		x ${p% *} tc filter del dev ${p#* } egress 2>/dev/null
		x ${p% *} tc filter del dev ${p#* } ingress 2>/dev/null
		x ${p% *} tc filter add dev ${p#* } egress  bpf da obj "$OBJ" sec tc/egress
		x ${p% *} tc filter add dev ${p#* } ingress bpf da obj "$OBJ" sec tc/ingress
	done
	msg "obfs on (both ends)"
}

# ----------------------------------------------------------- aggregation ----
cmd_mode() {
	local m=${1:-off}
	# clear ALL aggregation state on both ends first
	clear_agg
	# (re)install plain per-tunnel routes
	for i in $(seq 0 $((N-1))); do
		x $C ip route replace 10.20.$i.1/32 dev wg$i
		x $S ip route replace 10.20.$i.2/32 dev wg$i
	done
	# server always answers the service address with ECMP (works for all modes)
	x $S ip route replace $SVC_CLI/32 \
		nexthop dev wg0 weight 1 $(for i in $(seq 1 $((N-1))); do echo nexthop dev wg$i weight 1; done)

	case $m in
	off)
		x $C ip route replace $SVC_SRV/32 dev wg0
		;;
	ecmp)
		x $C ip route replace $SVC_SRV/32 \
			nexthop dev wg0 weight 1 $(for i in $(seq 1 $((N-1))); do echo nexthop dev wg$i weight 1; done)
		;;
	bond)
		setup_bond $S; setup_bond $C
		;;
	*) die "mode: off|ecmp|bond" ;;
	esac
	msg "mode=$m"
}

clear_agg() {
	for ns in $C $S; do
		x $ns ip route del $SVC_SRV/32 2>/dev/null
		x $ns ip route del $SVC_CLI/32 2>/dev/null
		x $ns ip route del 10.30.0.0/30 2>/dev/null
		x $ns ip link del bond0 2>/dev/null
		for i in $(seq 0 $((N-1))); do
			x $ns tc qdisc del dev tn$i clsact 2>/dev/null
			x $ns ip link del tn$i 2>/dev/null
		done
	done
	return 0
}

# pick an Ethernet-like overlay we can actually bond (wg itself cannot be a
# bond slave: it has no ndo_set_mac_address).  gretap if available, else vxlan.
TUNMODE=""
detect_tunmode() {
	[ -n "$TUNMODE" ] && return 0
	if x $C ip link add tnprobe type gretap local 10.20.0.2 remote 10.20.0.1 dev wg0 2>/dev/null; then
		x $C ip link del tnprobe; TUNMODE=gretap
	elif x $C ip link add tnprobe type vxlan id 9999 local 10.20.0.2 remote 10.20.0.1 dev wg0 dstport 4789 2>/dev/null; then
		x $C ip link del tnprobe; TUNMODE=vxlan
	else
		die "no overlay device (gretap/vxlan) available for bonding"
	fi
}

mk_overlay() { # $1=ns $2=idx  (client uses .2/.1, server .1/.2)
	local ns=$1 i=$2 l r
	if [ "$ns" = "$C" ]; then l=10.20.$i.2; r=10.20.$i.1; else l=10.20.$i.1; r=10.20.$i.2; fi
	detect_tunmode
	case $TUNMODE in
	gretap) x $ns ip link add tn$i type gretap local $l remote $r dev wg$i ttl 64 ;;
	vxlan)  x $ns ip link add tn$i type vxlan id $((4300+i)) local $l remote $r dev wg$i dstport 4789 ;;
	esac
	# the nominal auto MTU is too optimistic for wg-in-vxlan; cap it explicitly
	x $ns ip link set tn$i mtu "${OVERLAY_MTU:-1160}" 2>/dev/null || true
}

setup_bond() { # $1 = netns, $2 = local service addr (.1 srv / .2 cli)
	local ns=$1 i
	for i in $(seq 0 $((N-1))); do mk_overlay $ns $i; done
	x $ns ip link add bond0 type bond mode balance-rr miimon 0
	x $ns ip link set bond0 mtu "$(x $ns cat /sys/class/net/tn0/mtu)"
	for i in $(seq 0 $((N-1))); do x $ns ip link set tn$i master bond0; done
	x $ns ip link set bond0 up
	if [ "$ns" = "$S" ]; then
		x $ns ip addr add 10.30.0.1/30 dev bond0
		x $ns ip route replace $SVC_CLI/32 dev bond0
	else
		x $ns ip addr add 10.30.0.2/30 dev bond0
		x $ns ip route replace $SVC_SRV/32 dev bond0
	fi
}

# ------------------------------------------------------------------- test ---
run_iperf() { # $1 = label, $2 = extra iperf args
	local label=$1; shift
	local out d=${DUR:-6}
	out=$(x $C timeout $((d + 20)) iperf3 -c $SVC_SRV -B $SVC_CLI -t $d -f k "$@" 2>&1 | tr -d '\r')
	local rx=$(echo "$out" | awk '/receiver/{print $(NF-2),$(NF-1)}' | tail -1)
	printf '  %-28s %s\n' "$label" "$rx"
}

cmd_test() {
	[ -f "$LABDIR/s.pub" ] || die "lab not up"
	x $S pkill -x iperf3 2>/dev/null
	x $S iperf3 -s -D
	sleep 0.5
	echo "=== throughput ($N tunnels, QoS 1Mbit/UDP-flow) ==="
	echo "--- mode: single tunnel (off) ---"
	cmd_mode off >/dev/null
	run_iperf "1 flow" "-P 1"
	run_iperf "$N parallel flows" "-P $N"
	echo "--- mode: ecmp ---"
	cmd_mode ecmp >/dev/null
	run_iperf "1 flow" "-P 1"
	run_iperf "$N parallel flows" "-P $N"
	echo "--- mode: bond (balance-rr, overlay over wg) ---"
	if cmd_mode bond >/dev/null 2>&1; then
		sleep 2
		x $C ping -c2 -W2 10.30.0.1 >/dev/null 2>&1 && \
			run_iperf "1 flow (striped)" "-P 1" || echo "  bond path did not come up"
	else
		echo "  gretap/bond setup failed"
	fi
	cmd_mode off >/dev/null
}

# ------------------------------------------------------------------ status --
cmd_status() {
	x $S wg show all | grep -E "interface|handshake" | head -20
	echo "--- client routes ---"; x $C ip route | head
	echo "--- bond ---"; x $C ip -br link show type bond 2>/dev/null
	x $C cat /proc/net/bonding/bond0 2>/dev/null | head -30
}

case "${1:-}" in
	up)     cmd_up ;;
	down)   cmd_down ;;
	qos)    shift; cmd_qos "$@" ;;
	obfs)   shift; cmd_obfs "$@" ;;
	mode)   shift; cmd_mode "$@" ;;
	test)   shift; cmd_test "$@" ;;
	status) cmd_status ;;
	*) sed -n '2,20p' "$0"; exit 1 ;;
esac
