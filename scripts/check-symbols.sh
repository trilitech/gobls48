#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Checks that every global symbol defined by the C code of gobls48 starts
# with bls48_581_ or gobls48_ (or is one of cgo's own), so that this copy of
# MIRACL Core cannot clash with another C library linked in the same binary.
#
# Usage: check-symbols.sh             check the cgo objects of this module's
#                                     packages, built from scratch (go build -a)
#        check-symbols.sh --objects DIR
#                                     check the object files in DIR instead
#                                     (used by the self-test)
#
# Fails closed: exits non-zero if nm fails, if no object is found, or if no
# gobls48_ symbol is found.

set -eu

NM=${NM:-nm}
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

objdir=$tmp/objs
mkdir -p "$objdir"

if [ "${1:-}" = "--objects" ]; then
  [ $# -eq 2 ] || { echo "usage: $0 --objects DIR" >&2; exit 2; }
  find "$2" -name '*.o' -exec cp {} "$objdir/" \; 
else
  cd "$here"
  pkgs=$(go list ./... | grep -v '/linktest' || true)
  [ -n "$pkgs" ] || { echo "check-symbols: no package found" >&2; exit 1; }
  # -x prints the compile commands, -work keeps their outputs.
  log=$tmp/build.log
  CGO_ENABLED=1 go build -a -work -x $pkgs >"$log" 2>&1 || {
    cat "$log" >&2; echo "check-symbols: build failed" >&2; exit 1; }
  work=$(sed -n 's/^WORK=//p' "$log" | head -n 1)
  [ -n "$work" ] && [ -d "$work" ] || {
    echo "check-symbols: no WORK directory" >&2; exit 1; }
  n=0
  for p in $pkgs; do
    # The compile command of package p names -p p and -o $WORK/bNNN/_pkg_.a.
    dirs=$(grep -E -- " -p $p( |\$)" "$log" | grep -o '\$WORK/b[0-9]*/' | sort -u || true)
    for d in $dirs; do
      a="$work/${d#\$WORK/}_pkg_.a"
      [ -f "$a" ] || continue
      sub=$tmp/x$n; n=$((n + 1)); mkdir -p "$sub"
      (cd "$sub" && ar x "$a")
      for o in "$sub"/_x*.o; do
        [ -f "$o" ] && cp "$o" "$objdir/$(basename "$sub")_$(basename "$o")"
      done
    done
  done
  rm -rf "$work"
fi

set -- "$objdir"/*.o
[ -f "$1" ] || { echo "check-symbols: no C object found" >&2; exit 1; }

syms=$tmp/syms
"$NM" -g --defined-only "$@" >"$tmp/nm.out" 2>"$tmp/nm.err" || {
  cat "$tmp/nm.err" >&2; echo "check-symbols: nm failed" >&2; exit 1; }
# Lines "<addr> <type> <name>"; file headers and blank lines have fewer fields.
awk 'NF == 3 { print $3 }' "$tmp/nm.out" | sed 's/^_\(bls48_581_\|gobls48_\)/\1/' \
  | sort -u >"$syms"

grep -q '^gobls48_' "$syms" || {
  echo "check-symbols: no gobls48_ symbol found" >&2; exit 1; }

bad=$(grep -v -E '^(bls48_581_|gobls48_|_cgo_|__cgo|x_cgo_|_cgoexp_|crosscall)' "$syms" || true)
if [ -n "$bad" ]; then
  echo "check-symbols: unprefixed global symbols:" >&2
  echo "$bad" >&2
  exit 1
fi
# Undefined references: a MIRACL name left unprefixed by a gap in the prefix
# header would bind to another library's symbol (OpenSSL's HMAC, say)
# instead of failing to link. MIRACL's API names start with an uppercase
# letter, libc's and the cgo runtime's do not.
# nm -u prints "U name" (GNU) or "name" (Darwin); a failing nm fails the check.
if ! "$NM" -u "$@" >"$tmp/nmu" 2>"$tmp/nmu.err"; then
  echo "check-symbols: nm -u failed:" >&2; cat "$tmp/nmu.err" >&2; exit 2
fi
# Darwin prefixes every C name with '_'; elsewhere a leading '_' is part of
# the name (_GLOBAL_OFFSET_TABLE_).
strip='s/^_\(bls48_581_\|gobls48_\)/\1/'
[ "$(uname -s)" = Darwin ] && strip='s/^_//'
# Skip blank lines and the "path/to/a.o:" header nm prints per object.
awk 'NF && !/:$/ { print $NF }' "$tmp/nmu" | sed "$strip" | sort -u >"$tmp/undef"
badu=$(grep -E '^[A-Z]' "$tmp/undef" || true)
if [ -n "$badu" ]; then
  echo "check-symbols: unprefixed undefined references to MIRACL-style names:" >&2
  echo "$badu" >&2
  exit 1
fi
echo "check-symbols: $(grep -c . "$syms") global symbols, all prefixed; $(grep -c . "$tmp/undef") undefined references, none to an unprefixed MIRACL-style name"
