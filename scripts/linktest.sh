#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Usage: linktest.sh [goblst checkout]   (default: ../goblst)
#
# 1. Builds and runs linktest/, which links goblst and gobls48 in one binary.
# 2. Builds a consumer of gobls48 with its dependencies vendored by
#    `go mod vendor`, to check that vendoring keeps gobls48's C sources.

set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
goblst=$(cd "${1:-$root/../goblst}" && pwd)
export CGO_ENABLED=1

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$root/linktest/go.mod" "$root/linktest/main.go" "$tmp/"
[ -f "$root/linktest/go.sum" ] && cp "$root/linktest/go.sum" "$tmp/"
cd "$tmp"
go mod edit -replace "github.com/trilitech/gobls48=$root" \
  -replace "github.com/trilitech/goblst=$goblst"

echo "== linktest, module mode"
go run .

echo "== vendored consumer of gobls48"
# goblst cannot be vendored (go mod vendor drops its blst/ C directory), so
# this consumer imports gobls48 alone.
mkdir "$tmp/vendored" && cd "$tmp/vendored"
cat >go.mod <<EOM
module vendored

go 1.26

require github.com/trilitech/gobls48 v0.0.0

replace github.com/trilitech/gobls48 => $root
EOM
cat >main.go <<'EOM'
package main

import (
	"fmt"
	"os"

	"github.com/trilitech/gobls48/minpk"
)

func main() {
	sk, err := minpk.GenerateKeyFrom(make([]byte, 32), nil)
	if err == nil {
		var sig *minpk.Signature
		if sig, err = minpk.Sign(sk, []byte("m"), minpk.Basic); err == nil {
			err = minpk.Verify(sk.PublicKey(), []byte("m"), sig, minpk.Basic)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("vendored consumer: ok")
}
EOM
go mod vendor
for f in miracl/big_584_60.c miracl/pair8_BLS48581.c internal/core/gobls48.c \
  internal/core/bls48_581_prefix.h internal/core/cflags.h; do
  [ -f "vendor/github.com/trilitech/gobls48/$f" ] || {
    echo "linktest: go mod vendor dropped $f" >&2; exit 1; }
done
# The consumer lives in a temporary directory inside no repository of its
# own: VCS stamping has nothing to read there, and fails in some sandboxes.
go build -mod=vendor -buildvcs=false -o consumer .
./consumer
