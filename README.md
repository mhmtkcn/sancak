# Sancak

A small, announce-only BGP speaker for anycast services on Linux. One static
binary (about 2.5 MB), one source file, no dependencies outside the Go
standard library.

Sancak opens BGP sessions to your routers and announces the prefixes of the
services running on the host, such as anycast DNS or NTP. Each prefix stays
announced only while its health check passes. When the service fails, the
route is withdrawn within seconds and traffic goes to the next site.

A *sancak* was the banner raised over an Ottoman province: the sign that said
whose territory it was. Announcing a prefix does the same. Sancak is the
routing companion of [Ferman DNS](https://github.com/mhmtkcn/ferman-dns),
[Peyk DNS](https://github.com/mhmtkcn/peyk-dns) and
[Zamantp](https://github.com/mhmtkcn/zamantp).

## Why announce-only

An anycast server does not need the internet's routing table. Traffic reaches
it because routers elsewhere learned its prefix, and its replies leave
through its default route. So Sancak never takes routes from anyone. Every
UPDATE it receives is dropped unread, with one optional exception: a default
route (see below).

That removes most of what goes wrong with BGP on servers:

- **It cannot leak routes**, because it never learns any.
- **A malformed route from a peer cannot crash or confuse it**, because it
  does not read them.
- **It needs no privileges.** It only makes outgoing connections, so it does
  not listen on port 179, and it does not touch the kernel routing table.

## What it does

- BGP-4 with 4-byte AS numbers, multiprotocol IPv4 and IPv6 unicast, route
  refresh, eBGP and iBGP
- Announces each prefix with origin IGP, your AS path (with optional
  prepends), MED, standard and large communities
- Health checks per prefix: `dns` (the server answers), `ntp` (the server
  reports a synchronised clock), `tcp` (the port accepts connections), with
  rise and fall counts so a single blip does not flap the route
- **Drain:** create the drain file and every prefix is withdrawn. Stopping
  the service does the same. Either way the routes are first re-sent with the
  graceful-shutdown community (65535:0, RFC 8326) so routers move traffic away
  before the routes disappear.
- TCP-MD5 session passwords (RFC 2385) and the TTL security check (GTSM,
  RFC 5082)
- Clean shutdown with an administrative-shutdown reason (RFC 8203)
- `kill -USR1` logs session and prefix state

## Security

- **Outbound sessions only.** There is no listening socket to attack.
- **Strict parsing.** Every message length is checked, messages are limited to
  4,096 bytes, and protocol errors end the session with the proper
  notification. Sessions back off exponentially when they keep failing.
- **No privileges.** The systemd unit runs it as a throwaway user with no
  capabilities, and gives it a private copy of the configuration so BGP
  passwords stay root-only on disk.
- **Default routes from the neighbor only** (when enabled): see below.
- **Tested against hostile input:** the test suite sends malformed messages
  and thousands of garbage UPDATEs, and the parsers are fuzzed.

## Accepting a default route

If a host has more than one upstream and you want its replies to follow the
live one, a neighbor can be allowed to send a default route:

    neighbor 192.0.2.5 {
        remote-as 64500
        accept-default yes
        default-table 254     # main table (the default)
        default-metric 20     # the default
    }

The rules are strict by design:

- Only `0.0.0.0/0` on IPv4 sessions and `::/0` on IPv6 sessions. Every other
  route is still ignored.
- The next hop must be the neighbor's own address. A default pointing anywhere
  else is refused and logged.
- The route goes into the table and metric you choose, tagged `proto bgp`, and
  is removed as soon as the session goes down or the peer withdraws it. A
  malformed UPDATE also removes it.
- It never replaces a route it did not create. If another route already uses
  that table and metric, Sancak logs an error and leaves it alone.
- At startup it removes a default route left behind by a run that crashed.

Keep a static default route at a higher metric (for example 1000) as a
fallback for when every session is down. `default-interface eth1` pins the
route to an interface (`onlink`), for hosts whose gateway sits outside their
subnet.

Installing routes needs `CAP_NET_ADMIN`. Grant it only on hosts that use this
feature:

    systemctl edit sancak

    [Service]
    AmbientCapabilities=CAP_NET_ADMIN
    CapabilityBoundingSet=CAP_NET_ADMIN

## What it does not do

- Learn, store or pass on routes (other than an optional default route)
- Install more than one path per neighbor, or ECMP across neighbors
- Listen for incoming sessions: it always connects out. Most routers accept
  that, but a peer configured as passive-only will never connect.
- BGP ADD-PATH, graceful restart, BFD, TCP-AO, flowspec, RPKI validation
- Reload its configuration: restart it. With `shutdown-delay` set, a restart
  drains first.

Remember to create ROAs (RPKI) for every prefix you announce, at your RIR.

## Running anycast DNS or NTP with it

1. Put the anycast address on the loopback interface:
   `ip addr add 198.51.100.53/32 dev lo`
2. Run the service on that address, for example
   `ferman -listen 198.51.100.53:53` or `zamantp -listen 203.0.113.123:123`.
3. Announce the covering prefix with a health check against that address.
4. Repeat on every site. Routers send each client to the nearest healthy one.

## Install

### From a package

Download the package for your system from the
[latest release](https://github.com/mhmtkcn/sancak/releases/latest), then:

    sudo apt install ./sancak_0.1.0_amd64.deb        # Debian, Ubuntu
    sudo dnf install ./sancak-0.1.0-1.x86_64.rpm     # Fedora, RHEL, Rocky, Alma

The package installs the binary, the man page (`man sancak`), an example
configuration in `/usr/share/doc/sancak/examples`, and a systemd unit. It
does not start the service. Write `/etc/sancak/sancak.conf`, then:

    sudo chmod 600 /etc/sancak/sancak.conf
    sudo sancak -check
    sudo systemctl enable --now sancak

### From source

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sancak .
    install -m 755 sancak /usr/local/bin/
    cp sancak.service /etc/systemd/system/

Needs Go 1.22 or newer. Linux only.

## Configuration

See `sancak.conf.example` for an annotated example and `man sancak` for every
setting.

## Flags

    -config FILE   configuration file (default /etc/sancak/sancak.conf)
    -check         check the configuration and exit
    -version       print the version and exit

## Test

    go test ./...                            # unit tests and fuzz seeds
    go test -fuzz FuzzDefaultInUpdate        # fuzz the default-route parser

`tests/lab.sh` builds a lab on one machine: BIRD 2 (with TCP-MD5) and
OpenBGPD as real peers, a scripted hostile peer, and Ferman DNS and Zamantp as
the services behind the health checks. `tests/smoke.py` then checks
announcements, attributes, health-check withdrawal, route refresh, drain,
graceful shutdown, default-route handling, protocol errors and garbage input.
IPv6 prefixes are tested over IPv4 sessions; IPv6-transport sessions have not
yet been tested against a real router.

## License

BSD 3-Clause. See LICENSE.
