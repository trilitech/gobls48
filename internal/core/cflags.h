// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

// Compiler settings shared by every C unit of gobls48 (MIRACL Core and
// gobls48.c).
//
// MIRACL Core relies on signed arithmetic that wraps: its constant-time
// conditional moves (BIG_584_60_cmove, BIG_584_60_dcmove) compute
// c0*t + c1*s - w*(t+s) on signed 64-bit limbs, which overflows. Octez builds
// it with -fwrapv. The go command refuses -fwrapv in #cgo CFLAGS (it is not on
// its allowlist), so:
//
// - with GCC, wrapping is requested by the pragma below, for every function
//   of the unit (this header is forced in first with -include);
// - clang has no such pragma: the build stops unless -fwrapv is given in the
//   environment, where the go command takes it unchecked, together with
//   GOBLS48_WRAPV to say so:
//     CGO_CFLAGS="-O2 -g -fwrapv -DGOBLS48_WRAPV"
//   (CGO_CFLAGS replaces the default "-O2 -g").

#ifndef GOBLS48_CFLAGS_H
#define GOBLS48_CFLAGS_H
#if defined(__clang__)
#if !defined(GOBLS48_WRAPV)
#error "gobls48: MIRACL Core needs -fwrapv, which clang only takes as a flag: build with CGO_CFLAGS=\"-O2 -g -fwrapv -DGOBLS48_WRAPV\""
#endif
#elif defined(__GNUC__)
#pragma GCC optimize("wrapv")
#else
#error "gobls48: needs GCC or clang"
#endif
#endif
