#!/usr/bin/env bash
# End-to-end test: real XDP enforcement on a veth pair.
#
# Requirements: root (or CAP_BPF + CAP_NET_ADMIN), iproute2, and the bgpxdp,
# gobgp and netprobe binaries on PATH.  Run it inside a privileged container
# (see `make e2e`).
set -euo pipefail

IFACE=veth1
PEER_IFACE=veth2
NS=bgpxdp-sender
LOCAL_IP=10.200.0.1
PEER_IP=10.200.0.2
LOCAL_IP6=fd00::1
PEER_IP6=fd00::2
UDP_PORT=9999
GRPC=127.0.0.1:50051
HTTP=127.0.0.1:9900
WORKDIR=$(mktemp -d)

DAEMON_PID=""
SERVER_PID=""

log() { printf '\n==> %s\n' "$*"; }
fail() {
	echo "FAIL: $*" >&2
	[[ -f "$WORKDIR/daemon.log" ]] && sed 's/^/  daemon: /' "$WORKDIR/daemon.log" >&2
	exit 1
}

cleanup() {
	set +e
	[[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null
	[[ -n "$DAEMON_PID" ]] && kill "$DAEMON_PID" 2>/dev/null
	[[ -n "$DAEMON_PID" ]] && wait "$DAEMON_PID" 2>/dev/null
	ip netns del "$NS" 2>/dev/null
	ip link del "$IFACE" 2>/dev/null
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

[[ $(id -u) -eq 0 ]] || fail "must run as root (privileged container)"
command -v ip >/dev/null || fail "iproute2 is required"
command -v bgpxdp >/dev/null || fail "bgpxdp not on PATH"
command -v gobgp >/dev/null || fail "gobgp not on PATH"
command -v netprobe >/dev/null || fail "netprobe not on PATH"

log "creating veth pair $IFACE <-> $PEER_IFACE (peer in netns $NS)"
ip netns del "$NS" 2>/dev/null || true
ip link del "$IFACE" 2>/dev/null || true
ip netns add "$NS"
ip link add "$IFACE" type veth peer name "$PEER_IFACE"
ip link set "$PEER_IFACE" netns "$NS"
ip addr add "$LOCAL_IP/24" dev "$IFACE"
ip -6 addr add "$LOCAL_IP6/64" dev "$IFACE"
ip link set "$IFACE" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$PEER_IP/24" dev "$PEER_IFACE"
ip netns exec "$NS" ip -6 addr add "$PEER_IP6/64" dev "$PEER_IFACE"
ip netns exec "$NS" ip link set "$PEER_IFACE" up

log "starting bgpxdp on $IFACE"
bgpxdp --iface "$IFACE" --xdp-mode auto \
	--asn 65000 --router-id 10.0.0.1 \
	--bgp-listen-port -1 --grpc-addr "$GRPC" --http-addr "$HTTP" \
	--log-level info >"$WORKDIR/daemon.log" 2>&1 &
DAEMON_PID=$!

for _ in $(seq 1 100); do
	if netprobe geturl -url "http://$HTTP/healthz" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
done
netprobe geturl -url "http://$HTTP/healthz" >/dev/null || fail "daemon did not become ready"

log "baseline: packets pass without any FlowSpec rule"
netprobe serve -addr "$LOCAL_IP:$UDP_PORT" -timeout 2s >"$WORKDIR/recv-baseline.txt" &
SERVER_PID=$!
sleep 0.3
ip netns exec "$NS" netprobe send -addr "$LOCAL_IP:$UDP_PORT" -count 10 -interval 10ms
wait "$SERVER_PID"
SERVER_PID=""
grep -q 'received=10' "$WORKDIR/recv-baseline.txt" || fail "baseline: $(cat "$WORKDIR/recv-baseline.txt")"
log "baseline OK: $(cat "$WORKDIR/recv-baseline.txt")"

log "installing FlowSpec drop rule for ${LOCAL_IP}/32 udp/$UDP_PORT"
gobgp global rib add -a ipv4-flowspec \
	match destination "$LOCAL_IP/32" protocol udp destination-port "=$UDP_PORT" \
	then discard

for _ in $(seq 1 50); do
	if netprobe geturl -url "http://$HTTP/stats" 2>/dev/null | grep -q '"action": "drop"'; then
		break
	fi
	sleep 0.1
done
netprobe geturl -url "http://$HTTP/stats" | grep -q '"action": "drop"' || fail "drop rule was not applied"

log "sending 10 datagrams again; all must be dropped"
netprobe serve -addr "$LOCAL_IP:$UDP_PORT" -timeout 2s >"$WORKDIR/recv-dropped.txt" &
SERVER_PID=$!
sleep 0.3
ip netns exec "$NS" netprobe send -addr "$LOCAL_IP:$UDP_PORT" -count 10 -interval 10ms
wait "$SERVER_PID"
SERVER_PID=""
grep -q 'received=0' "$WORKDIR/recv-dropped.txt" || fail "expected 0 received, got $(cat "$WORKDIR/recv-dropped.txt")"

STATS=$(netprobe geturl -url "http://$HTTP/stats")
echo "$STATS" | grep -Eq '"dropped": ([1-9][0-9]*)' || fail "dropped counter did not move: $STATS"
log "enforcement OK: $(cat "$WORKDIR/recv-dropped.txt"), drop counter = $(echo "$STATS" | grep '"dropped"')"

log "withdrawing the FlowSpec rule; packets must pass again"
gobgp global rib del -a ipv4-flowspec \
	match destination "$LOCAL_IP/32" protocol udp destination-port "=$UDP_PORT" \
	then discard

for _ in $(seq 1 50); do
	if ! netprobe geturl -url "http://$HTTP/stats" 2>/dev/null | grep -q '"action": "drop"'; then
		break
	fi
	sleep 0.1
done

netprobe serve -addr "$LOCAL_IP:$UDP_PORT" -timeout 2s >"$WORKDIR/recv-restored.txt" &
SERVER_PID=$!
sleep 0.3
ip netns exec "$NS" netprobe send -addr "$LOCAL_IP:$UDP_PORT" -count 10 -interval 10ms
wait "$SERVER_PID"
SERVER_PID=""
grep -q 'received=10' "$WORKDIR/recv-restored.txt" || fail "withdrawal: expected 10 received, got $(cat "$WORKDIR/recv-restored.txt")"
log "withdrawal OK: $(cat "$WORKDIR/recv-restored.txt")"

log "installing IPv6 FlowSpec drop rule (source+destination prefix)"
gobgp global rib add -a ipv6-flowspec \
	match destination "$LOCAL_IP6/128" source "$PEER_IP6/128" protocol udp destination-port "=$UDP_PORT" \
	then discard

for _ in $(seq 1 50); do
	if netprobe geturl -url "http://$HTTP/stats" 2>/dev/null | grep -q "dst=$LOCAL_IP6/128"; then
		break
	fi
	sleep 0.1
done

log "sending 10 IPv6 datagrams; all must be dropped"
netprobe serve -addr "[$LOCAL_IP6]:$UDP_PORT" -timeout 2s >"$WORKDIR/recv-v6-dropped.txt" &
SERVER_PID=$!
sleep 0.3
ip netns exec "$NS" netprobe send -addr "[$LOCAL_IP6]:$UDP_PORT" -count 10 -interval 10ms
wait "$SERVER_PID"
SERVER_PID=""
grep -q 'received=0' "$WORKDIR/recv-v6-dropped.txt" || fail "ipv6: expected 0 received, got $(cat "$WORKDIR/recv-v6-dropped.txt")"

log "withdrawing the IPv6 rule; packets must pass again"
gobgp global rib del -a ipv6-flowspec \
	match destination "$LOCAL_IP6/128" source "$PEER_IP6/128" protocol udp destination-port "=$UDP_PORT" \
	then discard

for _ in $(seq 1 50); do
	if ! netprobe geturl -url "http://$HTTP/stats" 2>/dev/null | grep -q "dst=$LOCAL_IP6/128"; then
		break
	fi
	sleep 0.1
done

netprobe serve -addr "[$LOCAL_IP6]:$UDP_PORT" -timeout 2s >"$WORKDIR/recv-v6-restored.txt" &
SERVER_PID=$!
sleep 0.3
ip netns exec "$NS" netprobe send -addr "[$LOCAL_IP6]:$UDP_PORT" -count 10 -interval 10ms
wait "$SERVER_PID"
SERVER_PID=""
grep -q 'received=10' "$WORKDIR/recv-v6-restored.txt" || fail "ipv6 withdrawal: expected 10 received, got $(cat "$WORKDIR/recv-v6-restored.txt")"
log "IPv6 OK: $(cat "$WORKDIR/recv-v6-restored.txt")"

log "PASS"
