#!/bin/sh
# multilink.sh - N WireGuard tunnels over IPv6 + obfuscation + aggregation.
#
# Designed to be dropped on both the Ubuntu server and the OpenWrt client and
# driven by the same config file.  It builds N wg interfaces (one per outer UDP
# flow), optionally obfuscates them with the tc-bpf program, and aggregates them
# so that a per-UDP-flow QoS cap no longer limits total throughput.
#
#   multilink.sh [-c conf] wg-up        create the N WireGuard tunnels
#   multilink.sh [-c conf] obfs up|down attach/detach the tc-bpf obfuscator
#   multilink.sh [-c conf] agg MODE     MODE = off | ecmp | bond
#   multilink.sh [-c conf] status
#   multilink.sh [-c conf] down         remove aggregation + wg interfaces
#
# See multilink.conf.example for the configuration keys.
set -eu

CONF=${MULTILINK_CONF:-/etc/multilink.conf}
while [ $# -gt 0 ]; do
	case $1 in
	-c) CONF=$2; shift 2 ;;
	*) break ;;
	esac
done
[ -f "$CONF" ] || { echo "config $CONF not found (see multilink.conf.example)" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"

# ------------------------------ defaults -----------------------------------
N=${N:-4}
WGPORT=${WGPORT:-51820}
WAN_IF=${WAN_IF:-}
INNER=${INNER:-10.20}
SVC_SRV=${SVC_SRV:-10.20.255.1}
SVC_CLI=${SVC_CLI:-10.20.255.2}
BONDLINK=${BONDLINK:-10.30.0.0/30}
OVERLAY_MTU=${OVERLAY_MTU:-1160}
MODE=${MODE:-ecmp}
WG=${WG:-wg}
IP=${IP:-ip}
TC=${TC:-tc}
ROLE=${ROLE:?ROLE must be set to server or client}
WG_DIR=${WG_DIR:-/etc/wireguard}

log() { echo "multilink: $*" >&2; }
die() { echo "multilink: $*" >&2; exit 1; }
wgif() { echo "wg$1"; }
ports() { local i=0; while [ $i -lt "$N" ]; do echo $((WGPORT + i)); i=$((i + 1)); done; }

# My own /30 pair for tunnel i, and the peer's.
my_ip() { # $1 = index
	if [ "$ROLE" = server ]; then echo "${INNER}.$1.1"; else echo "${INNER}.$1.2"; fi
}
peer_ip() {
	if [ "$ROLE" = server ]; then echo "${INNER}.$1.2"; else echo "${INNER}.$1.1"; fi
}
svc_host() { if [ "$ROLE" = server ]; then echo "$SVC_CLI"; else echo "$SVC_SRV"; fi; }
svc_mine() { if [ "$ROLE" = server ]; then echo "$SVC_SRV"; else echo "$SVC_CLI"; fi; }

# ------------------------------ wg tunnels ---------------------------------
wg_up() {
	[ -n "${PRIVKEY_FILE:-}" ] || die "PRIVKEY_FILE not set"
	[ -f "$PRIVKEY_FILE" ] || die "private key $PRIVKEY_FILE not found"
	[ -n "${PEER_PUBKEY:-}" ] || die "PEER_PUBKEY not set"

	# a small helper address so the service IP is reachable over any tunnel
	$IP link add ml0 type dummy 2>/dev/null || true
	$IP addr add "$(svc_mine)/32" dev ml0 2>/dev/null || true
	$IP link set ml0 up

	i=0
	while [ $i -lt "$N" ]; do
		ifc=$(wgif $i); p=$((WGPORT + i))
		$IP link del "$ifc" 2>/dev/null || true
		$IP link add "$ifc" type wireguard
		$WG set "$ifc" private-key "$PRIVKEY_FILE" listen-port "$p"
		$IP addr add "$(my_ip $i)/30" dev "$ifc"
		$IP link set "$ifc" up mtu "${WG_MTU:-1400}"
		$WG set "$ifc" peer "$PEER_PUBKEY" \
			allowed-ips "$(peer_ip $i)/32,$(svc_host)/32"
	if [ "$ROLE" = client ]; then
		[ -n "${PEER_HOST:-}" ] || die "PEER_HOST not set for client"
		$WG set "$ifc" peer "$PEER_PUBKEY" endpoint "[$PEER_HOST]:$p"
		[ -n "${KEEPALIVE:-}" ] && \
			$WG set "$ifc" peer "$PEER_PUBKEY" persistent-keepalive "$KEEPALIVE"
	fi
		$IP route replace "$(peer_ip $i)/32" dev "$ifc"
		i=$((i + 1))
	done
	log "created $N tunnels ($ROLE, ports $(ports | tr '\n' ' '))"
}

# ------------------------- aggregation (per role) --------------------------
# client: choose the path to SVC_SRV.   server: answer SVC_CLI.
agg_clear() {
	$IP route del "$SVC_SRV/32" 2>/dev/null || true
	$IP route del "$SVC_CLI/32" 2>/dev/null || true
	$IP route del "$BONDLINK" 2>/dev/null || true
	$IP link del bond0 2>/dev/null || true
	i=0
	while [ $i -lt "$N" ]; do
		$IP link del "ml$i" 2>/dev/null || true
		i=$((i + 1))
	done
	return 0
}

nexthops() {
	i=0; out=""
	while [ $i -lt "$N" ]; do
		out="$out nexthop dev $(wgif $i) weight 1"
		i=$((i + 1))
	done
	echo "$out"
}

# Ethernet-like overlay over wgX so the bonding driver accepts it.
detect_overlay() {
	[ -n "${OVERLAY:-}" ] && return 0
	if $IP link add mlprobe type gretap local "$(my_ip 0)" remote "$(peer_ip 0)" dev "$(wgif 0)" 2>/dev/null; then
		OVERLAY=gretap
	else
		$IP link add mlprobe type gretap >/dev/null 2>&1 && $IP link del mlprobe 2>/dev/null
		$IP link add mlprobe type vxlan >/dev/null 2>&1 && $IP link del mlprobe 2>/dev/null
		OVERLAY=vxlan
	fi
	$IP link del mlprobe 2>/dev/null || true
	echo "multilink: overlay = $OVERLAY" >&2
}

mk_overlay() { # $1 = index
	i=$1
	case $OVERLAY in
	gretap) $IP link add "ml$i" type gretap local "$(my_ip $i)" remote "$(peer_ip $i)" dev "$(wgif $i)" ttl 64 ;;
	*)      $IP link add "ml$i" type vxlan id $((4300 + i)) local "$(my_ip $i)" remote "$(peer_ip $i)" dev "$(wgif $i)" dstport 4789 ;;
	esac
	$IP link set "ml$i" mtu "$OVERLAY_MTU"
}

agg_bond() {
	detect_overlay
	i=0
	while [ $i -lt "$N" ]; do mk_overlay $i; i=$((i + 1)); done
	$IP link add bond0 type bond mode balance-rr miimon 0
	$IP link set bond0 mtu "$OVERLAY_MTU"
	i=0
	while [ $i -lt "$N" ]; do $IP link set "ml$i" master bond0; i=$((i + 1)); done
	$IP link set bond0 up
	$IP addr add "${BONDLINK%.*}.$( [ "$ROLE" = server ] && echo 1 || echo 2)/${BONDLINK#*/}" dev bond0
	$IP route replace "$(svc_host)/32" dev bond0
	log "bond0 up (balance-rr over $OVERLAY/$N tunnels)"
}

agg_ecmp() {
	# equal-cost multipath: one tunnel per *flow*
	# NOTE: `src` is required or locally generated UDP replies (wildcard-bound
	# sockets) leave with the wrong source address and get dropped by the peer's
	# allowed-ips.  TCP happens to work without it; UDP does not.
	# shellcheck disable=SC2046
	$IP route replace "$(svc_host)/32" src "$(svc_mine)" $(nexthops)
	[ -n "${MULTIPATH_HASH:-}" ] && sysctl -qw net.ipv4.fib_multipath_hash_policy=1 || true
	log "ECMP over $N tunnels (per-flow)"
}

cmd_agg() {
	m=${1:-$MODE}
	agg_clear
	i=0
	while [ $i -lt "$N" ]; do
		$IP route replace "$(peer_ip $i)/32" dev "$(wgif $i)"
		i=$((i + 1))
	done
	case $m in
	off)  $IP route replace "$(svc_host)/32" dev "$(wgif 0)" ;;
	ecmp) agg_ecmp ;;
	bond) agg_bond ;;
	*) die "agg: off|ecmp|bond" ;;
	esac
	log "mode=$m"
}

# --------------------------------- obfuscation -----------------------------
cmd_obfs() {
	what=${1:-up}
	[ -n "$WAN_IF" ] || die "WAN_IF not set"
	WG_OBFS_PORT=$WGPORT WG_OBFS_PORT_HI=$((WGPORT + N - 1)) \
	WG_OBFS_KEY0=${OBF_KEY0:-0x37} WG_OBFS_MARK=${OBF_MARK:-0x5a} \
		"${WGOBFS:-/usr/local/sbin/wgobfs}" "$what" "$WAN_IF"
}

# --------------------------------- misc ------------------------------------
cmd_status() {
	echo "role=$ROLE mode=$MODE N=$N WAN_IF=$WAN_IF"
	$WG show all 2>/dev/null | grep -E 'interface|listening port|latest handshake|transfer|allowed ips' | head -40
	echo "--- routes ---"; $IP route | grep -E "$SVC_SRV|$SVC_CLI|${INNER}\."
	[ -e /proc/net/bonding/bond0 ] && grep -E 'Mode|Slave Interface|MII Status' /proc/net/bonding/bond0
}

cmd_down() {
	agg_clear
	i=0
	while [ $i -lt "$N" ]; do $IP link del "$(wgif $i)" 2>/dev/null || true; i=$((i + 1)); done
	$IP link del ml0 2>/dev/null || true
	log "down"
}

[ $# -ge 1 ] || { sed -n '2,18p' "$0"; exit 1; }
sub=$1; shift
case $sub in
	wg-up)  wg_up ;;
	agg)    cmd_agg "$@" ;;
	obfs)   cmd_obfs "$@" ;;
	status) cmd_status ;;
	down)   cmd_down ;;
	*) die "unknown command: $sub" ;;
esac
