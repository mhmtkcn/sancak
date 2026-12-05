# Changelog

All notable changes to Sancak are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-05

First release.

### Added
- Announce-only BGP speaker: BGP-4, 4-byte AS numbers, multiprotocol IPv4 and IPv6 unicast, route refresh, eBGP and iBGP
- Health checks per prefix (dns, ntp, tcp) with rise and fall counts
- Drain file and graceful shutdown with the GRACEFUL_SHUTDOWN community (RFC 8326) and a shutdown reason (RFC 8203)
- AS path prepending, MED, standard and large communities
- TCP-MD5 passwords (RFC 2385) and TTL security (GTSM, RFC 5082)
- Outbound sessions only; every received route is ignored
- Optional `accept-default`: installs a default route from a neighbor, only with the neighbor as next hop, never over a route it did not create
- Zero-capability systemd unit with the configuration passed as a credential, man page, and .deb and .rpm packages

[0.1.0]: https://github.com/mhmtkcn/sancak/releases/tag/v0.1.0
