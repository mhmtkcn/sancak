#!/bin/sh
# Outage drill: two anycast sites announced by Sancak to a BIRD router,
# each running Peyk (DNS), Ferman (its authority) and Zamantp (NTP), and
# a client asking the anycast addresses throughout. Breaks one thing at a
# time and measures how fast traffic moves and how many queries are lost.
#
#   sh tests/drill.sh [FERMAN_SRC PEYK_SRC ZAMANTP_SRC]
#
# Run as root. Needs bird (BIRD 2), iproute2 and Go. Uses its own network
# namespaces, so it does not touch the host's addresses or port 179.
set -eu
cd "$(dirname "$0")/.."
SRC=$(dirname "$(pwd)")
FERMAN=${1:-$SRC/ferman-dns}
PEYK=${2:-$SRC/peyk-dns}
ZAMANTP=${3:-$SRC/zamantp}
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
CGO_ENABLED=0 go build -o "$B/sancak" .
(cd "$FERMAN" && CGO_ENABLED=0 go build -o "$B/ferman" .)
(cd "$PEYK" && CGO_ENABLED=0 go build -o "$B/peyk" .)
(cd "$ZAMANTP" && CGO_ENABLED=0 go build -o "$B/zamantp" .)
python3 tests/drill.py "$B"
