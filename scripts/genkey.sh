#!/bin/sh
# Copyright (c) 2026 Thibault Ducray
# SPDX-License-Identifier: MIT
#
# Generate a registration master key for the relay: 32 random bytes from a
# cryptographically secure source, encoded as base64url without padding
# (43 characters), ready for MASTER_KEY_B64URL.
#
# Usage:
#   scripts/genkey.sh                       # new key  -> MASTER_KEY_B64URL=...
#   scripts/genkey.sh --next [START] [DAYS] # rotation -> MASTER_KEY_NEXT_B64URL=...
#                                           #   START: YYYY-MM-DD (UTC), default today
#                                           #   DAYS:  window length, default 28
#
# The key is printed to stdout only; nothing is written to disk.
set -eu

gen_key() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand 32
	else
		head -c 32 /dev/urandom
	fi | base64 | tr '+/' '-_' | tr -d '=\n'
}

key=$(gen_key)
if [ "${#key}" -ne 43 ]; then
	echo "error: generated key has unexpected length ${#key} (expected 43)" >&2
	exit 1
fi

case "${1:-}" in
"")
	echo "MASTER_KEY_B64URL=$key"
	;;
--next)
	start=${2:-$(date -u +%Y-%m-%d)}
	days=${3:-28}
	case "$start" in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
	*) echo "error: START must be YYYY-MM-DD" >&2; exit 1 ;;
	esac
	case "$days" in
	'' | *[!0-9]*) echo "error: DAYS must be a non-negative integer" >&2; exit 1 ;;
	esac
	echo "MASTER_KEY_NEXT_B64URL=$key"
	echo "MASTER_KEY_ROTATION_START=$start"
	echo "MASTER_KEY_ROTATION_DAYS=$days"
	;;
-h | --help)
	sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'
	;;
*)
	echo "error: unknown argument '$1' (see --help)" >&2
	exit 1
	;;
esac
