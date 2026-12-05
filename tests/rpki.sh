#!/bin/sh
# RPKI origin validation against a real RTR cache: StayRTR serves ROAs from
# a JSON file, Sancak validates its announced prefixes against them.
#
#   sh tests/rpki.sh /path/to/sancak
#
# Needs stayrtr (apt install stayrtr). Uses 127.0.0.1:35323 for RTR and
# :35324 for StayRTR's metrics; no BGP neighbor needs to be up.
set -eu
SANCAK=$(realpath "${1:-./sancak}")
T=$(mktemp -d)
FAILS=0
trap 'kill $R $S 2>/dev/null || true; rm -rf "$T"' EXIT
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; FAILS=$((FAILS+1)); fi; }
wait_log() { for _ in $(seq 1 100); do grep -q "$1" "$T/sancak.log" && return 0; sleep 0.1; done; return 1; }

roas() { # "prefix maxlen asn" ...
	printf '{"metadata":{"buildtime":"2026-12-05T00:00:00Z"},"roas":['
	sep=
	for r in "$@"; do set -- $r; printf '%s{"prefix":"%s","maxLength":%s,"asn":"AS%s","ta":"test"}' "$sep" $1 $2 $3; sep=,; done
	printf ']}\n'
}
roas "198.51.100.0/22 24 64512" "203.0.113.0/24 24 64500" "10.0.0.0/8 24 1" > "$T/roas.json"

stayrtr -bind 127.0.0.1:35323 -metrics.addr 127.0.0.1:35324 -cache "$T/roas.json" \
	-checktime=false -refresh 1 -rtr.refresh 2 > "$T/stayrtr.log" 2>&1 &
R=$!

cat > "$T/sancak.conf" <<C
local-as 64512
router-id 192.0.2.1
rpki-cache 127.0.0.1:35323
neighbor 127.0.0.1 {
    remote-as 64500
    port 35399
}
announce 198.51.100.0/24
announce 203.0.113.0/24
announce 100.64.0.0/24
C
sleep 0.5
"$SANCAK" -config "$T/sancak.conf" -state-dir "$T" > "$T/sancak.log" 2>&1 &
S=$!

ok "valid prefix reported valid" 'wait_log "198.51.100.0/24 is RPKI valid for AS64512"'
ok "wrong-origin ROA reported INVALID" 'wait_log "203.0.113.0/24 is RPKI INVALID for AS64512 (ROAs: 203.0.113.0/24 max /24 AS64500)"'
ok "prefix without a ROA reported not-found" 'wait_log "100.64.0.0/24 has no ROA"'

kill -USR1 $S
ok "SIGUSR1 shows the cache in sync, 2 relevant VRPs kept" 'wait_log "rpki cache 127.0.0.1:35323: in sync (RTR version 1.*2 VRPs cover our prefixes"'
ok "SIGUSR1 shows each prefix's RPKI state" 'wait_log "prefix 203.0.113.0/24: static, RPKI invalid"'

# Fix the ROA at the cache: Sancak hears it without a restart.
roas "198.51.100.0/22 24 64512" "203.0.113.0/24 24 64512" "100.64.0.0/24 24 64512" > "$T/roas.new" && mv "$T/roas.new" "$T/roas.json"
ok "fixed ROA picked up from the cache (Serial Notify)" 'wait_log "203.0.113.0/24 is RPKI valid for AS64512"'
ok "new ROA picked up" 'wait_log "100.64.0.0/24 is RPKI valid for AS64512"'

# Reload with a new prefix: it is validated after a full resync.
sed -i 's|^announce 100.64.0.0/24|announce 100.64.0.0/24\nannounce 198.51.101.0/24|' "$T/sancak.conf"
kill -HUP $S
ok "prefix added by reload validated" 'wait_log "198.51.101.0/24 is RPKI valid for AS64512"'

# rpki-strict: an invalid prefix is held back.
roas "198.51.100.0/22 24 64512" "203.0.113.0/24 24 64500" "100.64.0.0/24 24 64512" > "$T/roas.new" && mv "$T/roas.new" "$T/roas.json"
sed -i 's|^rpki-cache.*|&\nrpki-strict yes|' "$T/sancak.conf"
kill -HUP $S
ok "rpki-strict: invalid prefix not announced" 'wait_log "203.0.113.0/24 is RPKI INVALID.*rpki-strict: not announcing it"'

# The cache dies: data is kept (until it expires) and Sancak reconnects.
kill $R; wait $R 2>/dev/null || true
sleep 1
kill -USR1 $S
ok "cache gone: data kept, says not connected" 'wait_log "in sync.*not connected"'
stayrtr -bind 127.0.0.1:35323 -metrics.addr 127.0.0.1:35324 -cache "$T/roas.json" \
	-checktime=false -refresh 1 -rtr.refresh 2 >> "$T/stayrtr.log" 2>&1 &
R=$!
reconnected() {
	for _ in $(seq 1 40); do
		n=$(wc -l < "$T/sancak.log"); kill -USR1 $S; sleep 0.5
		tail -n +$((n+1)) "$T/sancak.log" | grep "rpki cache 127.0.0.1:35323" | grep -q "in sync" &&
			! tail -n +$((n+1)) "$T/sancak.log" | grep "rpki cache 127.0.0.1:35323: in sync" | grep -q "not connected" && return 0
	done
	return 1
}
ok "reconnected to the restarted cache (new session)" reconnected

echo "FAILS $FAILS"
[ $FAILS = 0 ] || { cat "$T/sancak.log"; exit 1; }
