#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Usage: check-helpers-sync.sh <path to bls48_581_stubs.c of Octez>
#
# Checks that the section of internal/core/gobls48.c between the BEGIN and END
# OCTEZ HELPERS markers is a verbatim copy of the lines of Octez's stubs that
# the BEGIN marker names.

set -eu
[ $# -eq 1 ] || { echo "usage: $0 <bls48_581_stubs.c>" >&2; exit 2; }
c=$(cd "$(dirname "$0")/.." && pwd)/internal/core/gobls48.c
range=$(sed -n 's|^/\* BEGIN OCTEZ HELPERS (bls48_581_stubs.c:\([0-9]*-[0-9]*\)) \*/$|\1|p' "$c")
[ -n "$range" ] || { echo "no BEGIN marker in $c" >&2; exit 2; }
first=${range%-*}; last=${range#*-}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
sed -n '/^\/\* BEGIN OCTEZ HELPERS/,/^\/\* END OCTEZ HELPERS \*\//p' "$c" | sed '1d;$d' >"$tmp/ours"
sed -n "${first},${last}p" "$1" >"$tmp/octez"
if diff -u "$tmp/octez" "$tmp/ours"; then
  echo "helpers in sync with $1 lines $first-$last"
else
  echo "helpers differ from $1 lines $first-$last" >&2; exit 1
fi
