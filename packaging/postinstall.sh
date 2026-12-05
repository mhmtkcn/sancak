#!/bin/sh
# Create the sancak user and let it read the configuration. The service is
# not enabled or started: configure it first, then run
#   systemctl enable --now sancak
if command -v systemd-sysusers >/dev/null 2>&1; then
	systemd-sysusers /usr/lib/sysusers.d/sancak.conf >/dev/null 2>&1 || true
fi
if ! id sancak >/dev/null 2>&1; then
	useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin sancak 2>/dev/null || true
fi
if id sancak >/dev/null 2>&1; then
	chown root:sancak /etc/sancak
	chmod 0750 /etc/sancak
	[ -f /etc/sancak/sancak.conf ] && chown root:sancak /etc/sancak/sancak.conf && chmod 0640 /etc/sancak/sancak.conf
fi
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
