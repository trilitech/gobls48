#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Checks that miracl/ holds exactly the files listed in miracl/SHA256SUMS,
# unchanged, plus doc.go and SHA256SUMS itself.

set -eu
cd "$(dirname "$0")/../miracl"
sha256sum --quiet --strict -c SHA256SUMS
listed=$(awk '{ print $2 }' SHA256SUMS | sort)
present=$(ls -A | grep -v -x -e doc.go -e SHA256SUMS | sort)
if [ "$listed" != "$present" ]; then
  echo "miracl/: the files differ from SHA256SUMS:" >&2
  printf '%s\n' "$listed" >"${TMPDIR:-/tmp}/gobls48-listed.$$"
  printf '%s\n' "$present" | diff "${TMPDIR:-/tmp}/gobls48-listed.$$" - >&2 || true
  rm -f "${TMPDIR:-/tmp}/gobls48-listed.$$"
  exit 1
fi
echo "miracl/: $(printf '%s\n' "$listed" | wc -l) files match SHA256SUMS"
