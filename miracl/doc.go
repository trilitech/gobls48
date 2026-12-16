// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

// Package miracl compiles the vendored MIRACL Core C sources for BLS48-581,
// generated at MIRACL Core commit a6df6733c1ad1ad0918306abd0c3983b4cd4a58c
// (python3 config64.py -o 39) and kept unmodified, see regenerate.sh.
//
// Every global symbol is renamed with the bls48_581_ prefix by
// internal/core/bls48_581_prefix.h, forced into each unit with -include, so
// that this copy cannot clash with another MIRACL linked in the same binary.
// The package has no Go API: github.com/trilitech/gobls48/internal/core calls
// the C functions, and imports this package so that they are linked in.
package miracl

/*
#cgo CFLAGS: -O3 -std=c99 -include ${SRCDIR}/../internal/core/cflags.h -include ${SRCDIR}/../internal/core/bls48_581_prefix.h
*/
import "C"
