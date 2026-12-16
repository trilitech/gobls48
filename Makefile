# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs

# MIRACL Core commit of the vendored sources in miracl/, as vendored by Octez
# (gitlab.com/tezos/tezos, src/lib_bls48_581_signature/miracl, at Octez
# commit OCTEZ_COMMIT). miracl/regenerate.sh regenerates them from a MIRACL
# Core checkout; check-vendor-sums checks them against miracl/SHA256SUMS.
MIRACL_COMMIT = a6df6733c1ad1ad0918306abd0c3983b4cd4a58c
OCTEZ_COMMIT = 2bf645d695eb6c3c63a3942d325d7dd942463003

export CGO_ENABLED = 1

.PHONY: build test race vet fmt check-symbols check-symbols-selftest \
	check-vendor-sums check-helpers-sync octez-vectors oracle-vectors \
	fuzz-smoke asan ubsan bench linktest check-notice check-unsupported check

build:
	go build ./...

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files above need formatting"; exit 1; }

# Every global symbol of the compiled C must carry the bls48_581_ or gobls48_
# prefix.
check-symbols:
	scripts/check-symbols.sh

check-symbols-selftest:
	scripts/check-symbols-selftest.sh

# miracl/ must hold exactly the files of SHA256SUMS (plus doc.go), unchanged.
check-vendor-sums:
	scripts/check-vendor-sums.sh

# Usage: make check-helpers-sync OCTEZ=<path to an Octez checkout>
check-helpers-sync:
	@test -n "$(OCTEZ)" || { echo "usage: make check-helpers-sync OCTEZ=<octez checkout>"; exit 2; }
	scripts/check-helpers-sync.sh $(OCTEZ)/src/lib_bls48_581_signature/bls48_581_stubs.c

# Usage: make octez-vectors OCTEZ=<path to an Octez checkout>
octez-vectors:
	@test -n "$(OCTEZ)" || { echo "usage: make octez-vectors OCTEZ=<octez checkout>"; exit 2; }
	go run ./internal/cmd/vectors $(OCTEZ) testdata/octez

# Usage: make oracle-vectors OCTEZ=<Octez checkout> SWITCH=<opam switch prefix>
# The switch needs dune, zarith and hex.
oracle-vectors:
	@test -n "$(OCTEZ)" -a -n "$(SWITCH)" || { echo "usage: make oracle-vectors OCTEZ=<octez checkout> SWITCH=<opam switch prefix>"; exit 2; }
	tools/octez-oracle/build.sh $(OCTEZ) $(SWITCH) testdata/oracle

FUZZTIME ?= 20s
FUZZ_TARGETS = FuzzPublicKeyFromBytes FuzzSignatureFromBytes FuzzPrivateKeyFromBytes FuzzVerify

# Each fuzz target for FUZZTIME, seeded with the vectors.
fuzz-smoke:
	set -e; for f in $(FUZZ_TARGETS); do \
		go test -run '^$$' -fuzz "^$$f\$$" -fuzztime $(FUZZTIME) . ; \
	done

# Every test under AddressSanitizer (go test -asan needs gcc or clang by
# that name). Fuzz targets run on their seed corpus.
SANITIZER_CC ?= gcc
asan:
	CC=$(SANITIZER_CC) go test -count=1 -asan ./...

# Every test under UndefinedBehaviorSanitizer. Not checked: signed overflow
# (MIRACL relies on -fwrapv, which defines it) and shifts of signed values
# (MIRACL shifts negative limbs; GCC and clang define the result).
ubsan:
	CC=$(SANITIZER_CC) CGO_CFLAGS="-O1 -g -fwrapv -DGOBLS48_WRAPV -fsanitize=undefined -fno-sanitize=shift,signed-integer-overflow -fno-sanitize-recover=all" \
		CGO_LDFLAGS="-fsanitize=undefined" go test -count=1 ./...

# Unsupported targets must stop the build with a message naming the
# requirement, in the root package and in minpk.
check-unsupported:
	scripts/check-unsupported.sh

bench:
	go test -run '^$$' -bench . ./...

# Links goblst and gobls48 in one binary, and builds a vendored consumer.
# GOBLST is a goblst checkout.
GOBLST ?= ../goblst
linktest:
	scripts/linktest.sh $(GOBLST)

check-notice:
	scripts/check-notice.sh

check: build vet fmt test check-symbols check-symbols-selftest check-vendor-sums check-notice check-unsupported
