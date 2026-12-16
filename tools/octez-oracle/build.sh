#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Usage: build.sh <Octez checkout> <opam switch prefix> <output directory>
#
# Builds Octez's octez-libs.bls48-581-signature from the checkout, in a
# temporary directory, with a dune file reduced to the library (no
# instrumentation, no test rule), links tools/octez-oracle/oracle.ml against
# it, and runs it to write the oracle vectors to the output directory.

set -eu
[ $# -eq 3 ] || { echo "usage: $0 <octez> <opam switch prefix> <output dir>" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
octez=$(cd "$1" && pwd)
switch=$(cd "$2" && pwd)
mkdir -p "$3"
out=$(cd "$3" && pwd)
lib=$octez/src/lib_bls48_581_signature
[ -f "$lib/bls48_581_stubs.c" ] || { echo "no $lib/bls48_581_stubs.c" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/dune-project" "$here/dune" "$here/oracle.ml" "$work/"
mkdir -p "$work/octez"
cp -r "$lib/miracl" "$lib/bls48_581_prefix.h" "$lib/bls48_581_signature.ml" \
  "$lib/bls48_581_signature.mli" "$lib/bls48_581_stubs.c" "$work/octez/"
# Octez's dune file without the instrumentation and the test rule.
sed -e '/(instrumentation/d' -e '/(public_name/d' -e '/^(rule/,$d' \
  "$lib/dune" >"$work/octez/dune"

export PATH="$switch/bin:$PATH" OPAM_SWITCH_PREFIX="$switch"
export OCAMLPATH="$switch/lib" CAML_LD_LIBRARY_PATH="$switch/lib/stublibs"
(cd "$work" && DUNE_CACHE=disabled dune build --root . ./oracle.exe 2>&1)
"$work/_build/default/oracle.exe" "$out"
echo "oracle: wrote $(ls "$out" | tr '\n' ' ')to $out"
echo "Octez commit: $(cd "$lib" && git rev-parse HEAD 2>/dev/null || echo unknown)"
