#!/bin/sh
# Test lab for Sancak, all on loopback:
#   BIRD 2       127.0.0.2:179  AS64500  (TCP-MD5, multihop BFD, graceful restart)
#   OpenBGPD     127.0.0.3:179  AS64501
#   fake peer    127.0.0.4:1179 AS64502  (scripted by smoke.py)
# Default routes accepted from BIRD and the fake peer are aimed at kernel table 100.
# The kernel refuses loopback gateways, so in this lab the install itself fails;
# main_test.go tests real installation against a spare interface.
#   Ferman DNS   127.0.0.53:5353         (health check target)
#   Zamantp      127.0.0.123:1123        (health check target)
# usage: tests/lab.sh /path/to/sancak /path/to/ferman /path/to/zamantp SCRATCH_DIR
set -e
SANCAK=$1; FERMAN=$2; ZAMANTP=$3; T=$4
rm -rf "$T"; mkdir -p "$T/zones"
# Kernel routes need a gateway that is not a local address, so the lab uses
# the spare ifb0 interface for the routes it plants in table 100.
ip link set ifb0 up 2>/dev/null || true
ip addr replace 10.250.0.1/24 dev ifb0
# IPv6 transport: two ULA addresses on lo for BIRD and Sancak, when the
# kernel has IPv6 (smoke.py skips those checks otherwise)
V6=
if [ -e /proc/net/if_inet6 ]; then
  ip -6 addr replace fd00:5a::1/128 dev lo
  ip -6 addr replace fd00:5a::2/128 dev lo
  V6=1
fi
ip route flush table 100 2>/dev/null || true
# a stale route from a "crashed" earlier run, which Sancak must clean up
ip route add default via 10.250.0.9 dev ifb0 onlink table 100 metric 20 proto bgp
: > "$T/pids"
cat > "$T/zones/example.com.zone" <<Z
\$TTL 300
@ SOA ns hostmaster 1 3600 900 604800 300
@ NS ns
ns A 127.0.0.53
@ A 198.51.100.53
Z
"$FERMAN" -listen 127.0.0.53:5353 -zones "$T/zones" > "$T/ferman.log" 2>&1 & echo $! > "$T/ferman.pid"
"$ZAMANTP" -listen 127.0.0.123:1123 -trust-clock -rate 0 > "$T/zamantp.log" 2>&1 & echo $! > "$T/zamantp.pid"

cat > "$T/bird.conf" <<B
router id 127.0.0.2;
log "$T/bird.log" all;
protocol device {}
protocol static defaults { ipv4; route 0.0.0.0/0 blackhole; }
protocol static defaults6 { ipv6; route ::/0 blackhole; }
protocol bfd { multihop { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }
B
if [ -n "$V6" ]; then
  touch "$T/ipv6"
  cat >> "$T/bird.conf" <<B
protocol bgp sancak6 {
  local fd00:5a::2 as 64500;
  neighbor fd00:5a::1 as 64512;
  multihop;
  strict bind on;
  password "lab-secret-6";
  bfd graceful;
  graceful restart on;
  ipv6 { import all; export where net = ::/0; };
}
B
fi
cat >> "$T/bird.conf" <<B
protocol bgp sancak {
  local 127.0.0.2 as 64500;
  neighbor 127.0.0.1 as 64512;
  multihop;
  strict bind on;
  password "lab-secret";
  bfd graceful;
  graceful restart on;
  ipv4 { import all; export where net = 0.0.0.0/0; };
  ipv6 { import all; export none; };
}
B
bird -c "$T/bird.conf" -s "$T/bird.ctl" -P "$T/bird.pid"

id _openbgpd >/dev/null 2>&1 || useradd -r -M -d /var/empty -s /usr/sbin/nologin _openbgpd
mkdir -p /var/empty
cat > "$T/bgpd.conf" <<O
AS 64501
router-id 127.0.0.3
listen on 127.0.0.3
socket "$T/bgpd.sock"
neighbor 127.0.0.1 {
  remote-as 64512
  local-address 127.0.0.3
  multihop 255
  descr sancak
  announce IPv4 unicast
  announce IPv6 unicast
}
allow from any
deny to any
O
chmod 600 "$T/bgpd.conf"
bgpd -d -f "$T/bgpd.conf" > "$T/bgpd.log" 2>&1 & echo $! > "$T/bgpd.pid"

cat > "$T/sancak.conf" <<S
local-as 64512
router-id 192.0.2.1
check-interval 500ms
check-timeout 300ms
rise 2
fall 2
drain-file $T/drain
shutdown-delay 2s
graceful-restart 30

neighbor 127.0.0.2 {
    remote-as 64500
    local-address 127.0.0.1
    password "lab-secret"
    multihop 2
    ipv6-next-hop 2001:db8:ffff::1
    description bird
    bfd yes
    bfd-interval 100ms
    default-table 100
    default-metric 20
    default-interface lo
}
neighbor 127.0.0.3 {
    remote-as 64501
    local-address 127.0.0.1
    multihop 2
    ipv6-next-hop 2001:db8:ffff::1
    description openbgpd
    accept-default no
}
neighbor 127.0.0.4 {
    remote-as 64502
    port 1179
    local-address 127.0.0.1
    hold-time 30
    ipv6-next-hop 2001:db8:ffff::1
    description fakepeer
    default-table 100
    default-metric 30
    default-interface lo
}

announce 198.51.100.0/24 {
    check dns 127.0.0.53:5353 example.com
    community 64512:53
    large-community 64512:1:53
}
announce 2001:db8:53::/48 {
    check dns 127.0.0.53:5353 example.com
}
announce 203.0.113.0/24 {
    check ntp 127.0.0.123:1123
    prepend 2
    med 50
}
announce 192.0.2.0/24
S
if [ -n "$V6" ]; then
  cat >> "$T/sancak.conf" <<S
neighbor fd00:5a::2 {
    remote-as 64500
    local-address fd00:5a::1
    password "lab-secret-6"
    multihop 2
    description bird6
    bfd yes
    bfd-interval 100ms
    default-table 100
    default-metric 20
}
S
fi
chmod 600 "$T/sancak.conf"
sleep 1
