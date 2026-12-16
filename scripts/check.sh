#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Usage: check.sh <package pattern> <test regex>
#
# Runs the matching tests and maps the result to the convention of the spec's
# runnable checks: 0 = the tests ran and all passed, 1 = a test failed,
# 2 = build error, a malformed list, or a name of the list (A|B|C) that is
# not a passing test. A check can therefore not pass while one of the tests it
# names is missing.

set -u
[ $# -eq 2 ] || { echo "usage: $0 <package> <Name|Name|...>" >&2; exit 2; }
# The second argument is a '|'-list of exact Go test names: each one a Go
# identifier, none empty. Anything else (regex syntax included) is refused.
printf '%s\n' "$2" | tr '|' '\n' | grep -q -v -x -E 'Test[A-Za-z0-9_]*' && {
  echo "check.sh: '$2' is not a '|' list of test names" >&2; exit 2; }
cd "$(dirname "$0")/.."
out=$(mktemp)
trap 'rm -f "$out"' EXIT
CGO_ENABLED=1 go test -count=1 -run "^($2)\$" -v "$1" >"$out" 2>&1
rc=$?
cat "$out"
if grep -q -E '^(FAIL|--- FAIL)' "$out" && ! grep -q -E '\[(build|setup) failed\]' "$out"; then
  exit 1
fi
if [ $rc -ne 0 ]; then exit 2; fi
grep -q -E '^--- PASS' "$out" || { echo "check.sh: no test matched $2" >&2; exit 2; }
# Each name must be a passing test (names are identifiers, so the grep
# pattern is literal).
set -f
for alt in $(printf '%s' "$2" | tr '|' ' '); do
  grep -q -E "^--- PASS: $alt " "$out" || {
    echo "check.sh: no passing test matched $alt" >&2; exit 2; }
done
exit 0
