#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Checks that the build stops, with a message naming the requirement, on
# targets gobls48 does not support: without cgo, on 32-bit x86, on Windows.

set -u
cd "$(dirname "$0")/.."
want=gobls48_requires_cgo_on_linux_or_darwin_on_amd64_or_arm64
fail=0
try() { # try <description> <env...>
  d=$1; shift
  for pkg in . ./minpk; do
    if out=$(env "$@" go build "$pkg" 2>&1); then
      echo "check-unsupported: $d: $pkg builds" >&2; fail=1
    elif ! printf '%s' "$out" | grep -q "$want"; then
      echo "check-unsupported: $d: $pkg fails without naming the requirement:" >&2
      printf '%s\n' "$out" >&2; fail=1
    fi
  done
}
try "no cgo" CGO_ENABLED=0
# cgo on for these two, so that only the OS and architecture terms of the
# build constraint can reject them.
try "386" GOOS=linux GOARCH=386 CGO_ENABLED=1
try "windows" GOOS=windows GOARCH=amd64 CGO_ENABLED=1
[ $fail -eq 0 ] && echo "check-unsupported: ok"
exit $fail
