# Changelog

All notable changes to Sancak are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [1.3.1] - 2026-12-12

### Fixed
- `0.0` in asdot notation is now refused as an AS number, the same way `0` already was. AS 0 is reserved and must never be used in a session (RFC 7607) (#5)

### Changed
- README: the standards Sancak implements, with links to each RFC
- CI runs the tests with the race detector, and a release only builds after gofmt, vet and the tests pass

## [1.3.0] - 2026-12-05

### Added
- RPKI origin validation (RFC 6811) of every announced prefix against a local RPKI cache over RTR (RFC 8210, falling back to version 0): `rpki-cache ADDR[:PORT]`. Invalid and not-found prefixes are logged at startup, on reload and when the cache's data changes; `SIGUSR1` shows each prefix's state (#4)
- `rpki-strict yes` holds back prefixes that are RPKI invalid until the ROA is fixed
- Only ROAs that cover an announced prefix are kept, so the full RPKI costs a few hundred bytes
- `tests/rpki.sh`: interop test against StayRTR
- `tests/drill.sh`: an outage drill with two anycast sites (Sancak, Peyk, Ferman, Zamantp) behind a BIRD router in network namespaces; measures failover times and lost client queries for a dead service, a dead authority, a lost NTP upstream, a silent site and a crashed Sancak

## [1.2.0] - 2026-12-05

### Added
- A warning for every neighbor still on TCP-MD5, at startup and on reload. It says whether this kernel could do TCP-AO already, and asks for a longer password while MD5 stays
- README: what post-quantum means for BGP sessions (symmetric keys, so TCP-AO is already fine) and where it doesn't reach (RPKI)

### Changed
- Needs Go 1.25

## [1.1.0] - 2026-12-05

### Added
- `announce-only PREFIX...` per neighbor: announce just those prefixes; a reload changes the list on the running session without a reset (#3)
- The lab runs a BIRD session over IPv6 transport (TCP-MD5, multihop BFD) when the kernel has IPv6 (#2, still open: not yet run on an IPv6 kernel)

## [1.0.0] - 2026-12-05

First public release.

### Added
- Announce-only BGP speaker: BGP-4, 4-byte AS numbers, multiprotocol IPv4 and IPv6 unicast, route refresh, eBGP and iBGP
- Health checks per prefix (dns, ntp, tcp) with rise and fall counts
- Drain file and graceful shutdown with the GRACEFUL_SHUTDOWN community (RFC 8326) and a shutdown reason (RFC 8203)
- AS path prepending, MED, standard and large communities
- TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925, Linux 6.7+) session authentication; TTL security (GTSM, RFC 5082)
- Live reload (`systemctl reload`, SIGHUP): unchanged sessions stay up; removed prefixes and neighbors are drained first
- Graceful restart (RFC 4724) as restarting speaker (SIGUSR2) and as helper for neighbors' default routes; End-of-RIB on every session
- BFD (RFC 5880, 5881, 5883), single-hop and multihop, closing the BGP session with Cease 6/10 when it goes down
- Default route from each neighbor (on by default, `accept-default no` to turn off): installed only with the neighbor as next hop, never over a route it did not create; ECMP across neighbors with `multipath yes`
- Build provenance attestations for every release file, checkable with `gh attestation verify` (#1)
- Systemd unit running as the `sancak` user with two capabilities, man page, and .deb and .rpm packages

[1.3.0]: https://github.com/mhmtkcn/sancak/releases/tag/v1.3.0
[1.2.0]: https://github.com/mhmtkcn/sancak/releases/tag/v1.2.0
[1.1.0]: https://github.com/mhmtkcn/sancak/releases/tag/v1.1.0
[1.0.0]: https://github.com/mhmtkcn/sancak/releases/tag/v1.0.0
