# Sancak

A small, announce-only BGP speaker for anycast services on Linux. One static
binary (about 2.5 MB), no dependencies outside the Go standard library, and
a code base small enough to read in an afternoon.

Sancak opens BGP sessions to your routers and announces the prefixes of the
services running on the host, such as anycast DNS or NTP. Each prefix stays
announced only while its health check passes. When the service fails, the
route is withdrawn within seconds and traffic goes to the next site.

A *sancak* was the banner raised over an Ottoman province: the sign that said
whose territory it was. Announcing a prefix does the same. Sancak is the
routing companion of [Ferman DNS](https://github.com/mhmtkcn/ferman-dns),
[Peyk DNS](https://github.com/mhmtkcn/peyk-dns) and
[Zamantp](https://github.com/mhmtkcn/zamantp).

## Post-quantum status

**Post-quantum ready with TCP-AO.** BGP session protection is shared-secret (TCP-AO with HMAC-SHA256 or AES-128-CMAC), with no public-key cryptography to break.

Not post-quantum yet: Sessions still on TCP-MD5 are not recommended (MD5 is broken today, quantum or not); Sancak warns about each one. RPKI, the public-key part of routing security, is RSA and outside a BGP speaker. Release signatures and build provenance are not post-quantum yet (they use ECDSA through Sigstore); ML-DSA signing is planned.

## Why announce-only

An anycast server does not need the internet's routing table. Traffic reaches
it because routers elsewhere learned its prefix, and its replies leave
through its default route. So Sancak takes only one route from its neighbors: a
default route, which it installs so replies leave through a live upstream (see
below). Every other route it receives is ignored.

That removes most of what goes wrong with BGP on servers:

- **It cannot leak routes**, because it never passes any on.
- **A malformed route from a peer cannot crash or confuse it.** It reads
  nothing in an UPDATE except whether it carries a default route, and that
  parser is fuzzed.
- **It needs almost no privileges.** It only makes outgoing connections, so it
  does not listen on port 179. CAP_NET_ADMIN installs the default route, and
  CAP_NET_BIND_SERVICE is only for BFD.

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
- **Live reload** with `systemctl reload sancak` (SIGHUP): prefixes, checks,
  communities and neighbors change without touching the sessions that did
  not change. Removed prefixes and neighbors are drained first.
- **Graceful restart** (RFC 4724): upgrade or restart Sancak while routers
  keep forwarding to the host, with End-of-RIB after every session start
- **BFD** (RFC 5880, 5881, 5883): a dead link or router is noticed in a
  fraction of a second instead of the 90-second hold time
- **ECMP default routes:** with `multipath yes`, the default routes of several
  neighbors share one route and the kernel spreads traffic across them
- TCP-MD5 (RFC 2385) or **TCP-AO** (RFC 5925) session authentication, and the
  TTL security check (GTSM, RFC 5082)
- Clean shutdown with an administrative-shutdown reason (RFC 8203)
- **Per-neighbor announcements:** `announce-only` gives a neighbor just the
  prefixes listed, changeable by reload without resetting the session
- `kill -USR1` logs session, BFD and prefix state

## Security

- **Outbound sessions only.** There is no BGP listening socket to attack. With
  BFD on, it listens for BFD packets on the session's own local address only,
  and single-hop BFD drops any packet that crossed a router (TTL below 255).
- **Strict parsing.** Every message length is checked, messages are limited to
  4,096 bytes, and protocol errors end the session with the proper
  notification. Sessions back off exponentially when they keep failing.
- **Least privilege.** The systemd unit runs it as the `sancak` user with
  two capabilities, a read-only file system and a system-call filter. The
  configuration is `root:sancak` mode 0640: readable by the service, so it can
  reload, and by nobody else.
- **Default routes only from the neighbor itself:** see below.
- **Tested against hostile input:** the test suite sends malformed messages
  and thousands of garbage UPDATEs, and the parsers are fuzzed.

## Default routes

Sancak accepts a default route from each neighbor and installs it in the
kernel, so the host's replies follow whichever upstream is up. The rules are
strict by design:

- Only `0.0.0.0/0` on IPv4 sessions and `::/0` on IPv6 sessions. Every other
  route is still ignored.
- The next hop must be the neighbor's own address. A default pointing anywhere
  else is refused and logged.
- Each neighbor's route gets its own metric, tagged `proto bgp`: the lowest
  free one from 20 up, unless you set `default-metric`. With `multipath yes`,
  neighbors in the same table share metric 20 (or the one you set) and one
  ECMP route with a next hop for each. It is removed as soon
  as the session goes down or the peer withdraws it. A malformed UPDATE also
  removes it.
- It never replaces a route it did not create. If another route already uses
  that table and metric, Sancak logs an error and leaves it alone.
- At startup it removes a default route left behind by a run that crashed.
  After a graceful restart it keeps them instead, until the neighbors confirm
  them or the restart time runs out.

**Check your static default route.** The kernel uses the default route with
the lowest metric. Many Linux installs create a static default with metric 0,
which would always win, so the BGP routes would only sit behind it as
backups. To let BGP decide, give the static route a higher metric (for
example 1000) and keep it as the fallback for when every session is down.

To turn it off for a neighbor:

    neighbor 192.0.2.5 {
        remote-as 64500
        accept-default no
    }

Other settings: `default-table` (default 254, main) and `default-interface
eth1`, which pins the route to an interface (`onlink`) for hosts whose
gateway sits outside their subnet.

If no neighbor uses it, you can also drop the capability:

    systemctl edit sancak

    [Service]
    AmbientCapabilities=
    CapabilityBoundingSet=

## What it does not do

- Learn, store or pass on routes, other than the default route it installs
- Listen for incoming sessions: it always connects out. Most routers accept
  that, but a peer configured as passive-only will never connect.
- BGP ADD-PATH, flowspec, RPKI validation, BFD echo or demand mode, BFD
  authentication
- Filter by anything but prefix: `announce-only` picks prefixes per
  neighbor, not communities or paths

Remember to create ROAs (RPKI) for every prefix you announce, at your RIR.

## Reloading

    sudo systemctl reload sancak

The file is checked first; a broken file is refused and the running
configuration stays. What changes and how:

- **Prefixes and their checks, communities, MED, prepends:** applied at once.
  A prefix that stays keeps its health state; a new one waits for its checks
  to pass; a removed one is sent with the graceful-shutdown community for
  `shutdown-delay`, then withdrawn.
- **Neighbors:** a new one connects; a removed one is drained the same way
  and closed with Cease 6/3; one whose settings changed is drained, closed
  with Cease 6/6 and reconnected. The others are not touched.
- **check-interval, rise, fall, drain-file, shutdown-delay:** applied at once.
- **local-as, router-id, graceful-restart, multipath:** need a restart.

## Per-neighbor announcements

By default every neighbor gets every healthy prefix. To narrow one down:

    neighbor 192.0.2.1 {
        remote-as 64500
        announce-only 198.51.100.0/24 203.0.113.0/24
    }

Every listed prefix must have an `announce` block; a typo is a
configuration error, not a silent drop. Changing the list and reloading
announces or withdraws the difference on the running session.

## Graceful restart and upgrades

With `graceful-restart 120` (seconds, up to 4095), Sancak tells its
neighbors it can restart without them dropping its routes. To restart it,
for example after upgrading the package:

    sudo systemctl kill -s USR2 sancak

Sancak drops its sessions without a NOTIFICATION and exits with status 75;
systemd starts it again straight away. The neighbors keep forwarding to the
host for up to 120 seconds. The new process waits for its health checks to
settle, announces what is healthy, and sends End-of-RIB, which tells the
neighbors to drop anything it no longer announces. Default routes in the
kernel stay where they are the whole time.

`systemctl restart` is still the clean, drained restart: use it when you
want traffic to leave the host.

The neighbors must support graceful restart as helpers (BIRD: `graceful
restart on`; most vendors have it on by default). With BFD as well, set the
router so that a BFD session going down administratively does not end the
graceful restart (BIRD: `bfd graceful`). Sancak sends that AdminDown before
it exits.

Sancak is also a helper itself: if a neighbor that offered graceful restart
drops its session without a NOTIFICATION, its default route stays installed
for that neighbor's restart time.

## BFD

    neighbor 192.0.2.1 {
        remote-as 64500
        bfd yes
        bfd-interval 300ms      # default; minimum 10ms
        bfd-multiplier 3        # default
    }

Directly connected eBGP neighbors get single-hop BFD (port 3784), others
multihop BFD (port 4784); set `bfd-multihop yes` or `no` to choose. The BFD
session starts with the BGP session. If BFD goes from Up to Down, the BGP
session is closed at once with Cease 6/10 (RFC 9384), and the default route
from that neighbor is removed. If BFD never comes up, BGP carries on as it
would without it.

## TCP-AO

    neighbor 192.0.2.1 {
        remote-as 64500
        tcp-ao-key "a long secret"
        tcp-ao-algorithm aes-128-cmac   # or hmac-sha1 (default), hmac-sha256
        tcp-ao-id 1                     # send and receive key ID
        tcp-ao-recv-id 2                # if the receive ID differs
    }

Needs Linux 6.7 or newer built with `CONFIG_TCP_AO`; on older kernels the
session fails with a message that says so. Use it instead of `password`,
not with it. Sancak sets one key per neighbor; key rollover means a reload,
which reconnects that session.

Neighbors still on `password` (TCP-MD5) get a warning at startup and on
every reload. MD5 is broken as a hash and RFC 2385 cannot roll keys; the
warning says whether this kernel could do TCP-AO already.

### Post-quantum

BGP session protection is symmetric: TCP-MD5 and TCP-AO are keyed MACs
with a secret both routers share, and no public-key cryptography is
involved, so there is nothing for a quantum computer to break beyond
Grover's square-root speed-up. A random key of 32 characters or more keeps
a comfortable margin. Prefer `hmac-sha256` or `aes-128-cmac` where both
ends support them.

The public-key part of routing security is RPKI (route origin
validation), whose certificates are RSA today. That changes in the RPKI
itself, not in a BGP speaker.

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

    sudo chown root:sancak /etc/sancak/sancak.conf
    sudo chmod 640 /etc/sancak/sancak.conf
    sudo sancak -check
    sudo systemctl enable --now sancak

The package creates the `sancak` user.

Every file in a release comes with SLSA build provenance, signed by the
GitHub Actions run that built it. To check a download really came from this
repository's release workflow:

    gh attestation verify sancak_1.1.0_amd64.deb --owner mhmtkcn

### From source

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sancak .
    install -m 755 sancak /usr/local/bin/
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin sancak
    sudo install -d -o root -g sancak -m 750 /etc/sancak
    cp sancak.service /etc/systemd/system/

Needs Go 1.25 or newer. Linux only.

## Configuration

See `sancak.conf.example` for an annotated example and `man sancak` for every
setting.

## Flags

    -config FILE     configuration file (default /etc/sancak/sancak.conf)
    -state-dir DIR   where the graceful-restart marker is kept (default /run/sancak)
    -check           check the configuration and exit
    -version       print the version and exit

## Test

    go test ./...                            # unit tests and fuzz seeds
    go test -fuzz FuzzDefaultInUpdate        # fuzz the default-route parser

`tests/lab.sh` builds a lab on one machine: BIRD 2 (with TCP-MD5, BFD and
graceful restart) and OpenBGPD as real peers, a scripted hostile peer, and
Ferman DNS and Zamantp as the services behind the health checks.
`tests/smoke.py` then runs 68 checks: announcements, attributes, health-check
withdrawal, route refresh, drain, graceful shutdown, default-route handling,
protocol errors, garbage input, BFD failure detection (BIRD frozen mid-session),
live reload, and a graceful restart during which BIRD keeps every route.

`go test` as root with `SANCAK_TEST_IFACE=ifb0 SANCAK_TEST_GW=10.250.0.9`
also installs real default routes, ECMP routes and the graceful-restart
takeover in the kernel, and runs two BFD sessions against each other.

When the kernel has IPv6, the lab also runs BIRD over an IPv6 session
(TCP-MD5, multihop BFD); otherwise those checks are skipped.

Not yet tested end to end: IPv6-transport sessions against a real router
(the test machine's kernel has no IPv6), and TCP-AO (the test machine's kernel lacks it; the key structure is checked
byte by byte against the kernel's layout).

## License

BSD 3-Clause. See LICENSE.
