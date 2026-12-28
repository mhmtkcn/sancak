#!/bin/sh
# BIRD 2 interoperability test. Run as root inside a disposable network namespace:
# sudo unshare --net -- sh tests/ipv6-bird.sh /absolute/path/to/sancak
set -eu

SANCAK=$1
T=$(mktemp -d)
bird_pid=
sancak_pid=
cleanup() {
    result=$?
    trap - 0
    if [ "$result" -ne 0 ]; then
        cat "$T/bird.log" "$T/sancak.log" 2>/dev/null || true
    fi
    if [ -n "$bird_pid" ]; then
        kill -CONT "$bird_pid" 2>/dev/null || true
        kill -KILL "$bird_pid" 2>/dev/null || true
        wait "$bird_pid" 2>/dev/null || true
    fi
    if [ -n "$sancak_pid" ]; then
        kill -KILL "$sancak_pid" 2>/dev/null || true
        wait "$sancak_pid" 2>/dev/null || true
    fi
    rm -rf "$T"
    exit "$result"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

# Refuse to modify the host namespace. The CI runner must supply IPv6.
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]
ip link set lo up
ip -6 addr add fd00:5a::1/128 dev lo nodad
ip -6 addr add fd00:5a::2/128 dev lo nodad

cat > "$T/bird.conf" <<BIRD
router id 192.0.2.2;
log stderr all;
protocol device {}
protocol bfd { multihop { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }
protocol bgp sancak6 {
    local fd00:5a::2 as 64500;
    neighbor fd00:5a::1 as 64512;
    multihop;
    strict bind on;
    password "ipv6-lab-secret-only";
    bfd on;
    error wait time 1, 5;
    ipv6 { import all; export none; };
}
BIRD

cat > "$T/sancak.conf" <<SANCAK
local-as 64512
router-id 192.0.2.1
neighbor fd00:5a::2 {
    remote-as 64500
    local-address fd00:5a::1
    password "ipv6-lab-secret-only"
    multihop 2
    hold-time 30
    description bird6
    bfd yes
    bfd-interval 100ms
    accept-default no
}
announce 2001:db8:53::/48
SANCAK
chmod 600 "$T/sancak.conf"

wait_for() {
    attempts=$1
    shift
    while [ "$attempts" -gt 0 ]; do
        if "$@"; then return 0; fi
        attempts=$((attempts - 1))
        sleep 0.25
    done
    if "$@"; then return 0; fi
    echo "Timed out waiting for $*" >&2
    return 1
}

bird_routes_ok() {
    routes=$(timeout 2 birdc -s "$T/bird.ctl" show route all protocol sancak6) || return 1
    printf '%s\n' "$routes" | grep -Fq '2001:db8:53::/48' &&
        printf '%s\n' "$routes" | grep -Eq 'BGP.next_hop:[[:space:]]+fd00:5a::1([[:space:]]|$)'
}

bfd_up() {
    grep -Fq 'neighbor fd00:5a::2 (bird6): BFD up' "$T/sancak.log"
}

bfd_down() {
    grep -Fq 'neighbor fd00:5a::2 (bird6): BFD down (control detection time expired)' "$T/sancak.log" &&
        grep -Fq 'BFD session went down' "$T/sancak.log"
}

bfd_recovered() {
    [ "$(grep -Fc 'neighbor fd00:5a::2 (bird6): BFD up' "$T/sancak.log")" -ge 2 ] &&
        bird_routes_ok
}

bird -f -c "$T/bird.conf" -s "$T/bird.ctl" -P "$T/bird.pid" > "$T/bird.log" 2>&1 &
bird_pid=$!
"$SANCAK" -check -config "$T/sancak.conf"
"$SANCAK" -config "$T/sancak.conf" -state-dir "$T" > "$T/sancak.log" 2>&1 &
sancak_pid=$!

wait_for 120 bird_routes_ok
wait_for 40 bfd_up
# Freeze the real router, keeping its TCP socket open. BFD, rather than the
# 30-second BGP hold timer, must detect the outage and terminate our session.
kill -STOP "$bird_pid"
# Allow scheduling jitter on hosted runners while remaining well below the hold timer.
wait_for 24 bfd_down
kill -CONT "$bird_pid"
wait_for 120 bfd_recovered
echo "PASS: IPv6 TCP-MD5, MP_REACH next hop, multihop BFD failure and recovery"
