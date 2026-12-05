#!/bin/sh
# Make systemd see the new unit. The service is not enabled or started:
# configure it first, then run: systemctl enable --now sancak
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
