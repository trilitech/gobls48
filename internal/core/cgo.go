// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

// Package core compiles the vendored MIRACL Core sources and the plain-C core of
// gobls48, and exposes the core to the rest of the module. It is internal:
// the public API is in the root package.
//
// Every function here takes Go slices of the exact sizes documented in
// gobls48.h; callers in this module check them first. C never keeps a Go
// pointer after a call returns.
package core

/*
#cgo CFLAGS: -O3 -std=c99 -I${SRCDIR}/../../miracl
#include "gobls48.h"
*/
import "C"

import (
	"unsafe"

	_ "github.com/trilitech/gobls48/miracl" // links the MIRACL Core objects
)

// init refuses to run a build whose C code treats signed overflow as
// undefined: MIRACL's constant-time code relies on it wrapping (see
// cflags.h). It catches a clang build given GOBLS48_WRAPV without -fwrapv.
func init() {
	if C.gobls48_wrapv() != 1 {
		panic("gobls48: the C code was compiled without wrapping signed arithmetic; build with CGO_CFLAGS=\"-O2 -g -fwrapv -DGOBLS48_WRAPV\" (see internal/core/cflags.h)")
	}
}

// Sizes and limits, from gobls48.h.
const (
	G1Bytes     = C.GOBLS48_G1_BYTES
	G2Bytes     = C.GOBLS48_G2_BYTES
	ScalarBytes = C.GOBLS48_SCALAR_BYTES
	G2RawBytes  = C.GOBLS48_G2_RAW_BYTES
	MaxKeyInfo  = C.GOBLS48_MAX_KEY_INFO
	MinIKM      = C.GOBLS48_MIN_IKM
	MaxLength   = C.GOBLS48_MAX_LENGTH
)

// Status codes, from gobls48.h.
const (
	OK            = C.GOBLS48_OK
	BadEncoding   = C.GOBLS48_BAD_ENCODING
	NotInSubgroup = C.GOBLS48_NOT_IN_SUBGROUP
	Invalid       = C.GOBLS48_INVALID
	Fail          = C.GOBLS48_FAIL
	NoMem         = C.GOBLS48_NOMEM
)

// ptr is the address of b's first byte, or nil if b is empty.
func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func cbool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// Order writes r, 65 bytes little-endian, to out.
func Order(out *[ScalarBytes]byte) { C.gobls48_order(ptr(out[:])) }

// G1Check decodes a compressed G1 point.
func G1Check(in *[G1Bytes]byte, subgroupCheck bool) int {
	return int(C.gobls48_g1_check(ptr(in[:]), cbool(subgroupCheck)))
}

// G2Check decodes a compressed G2 point.
func G2Check(in *[G2Bytes]byte, subgroupCheck bool) int {
	return int(C.gobls48_g2_check(ptr(in[:]), cbool(subgroupCheck)))
}

// G1Generator writes the compressed generator of G1.
func G1Generator(out *[G1Bytes]byte) { C.gobls48_g1_generator(ptr(out[:])) }

// G2Generator writes the compressed generator of G2.
func G2Generator(out *[G2Bytes]byte) { C.gobls48_g2_generator(ptr(out[:])) }

// KeyGen runs draft-irtf-cfrg-bls-signature-05 KeyGen.
func KeyGen(out *[ScalarBytes]byte, ikm, keyInfo []byte) int {
	return int(C.gobls48_keygen(ptr(out[:]), ptr(ikm), C.size_t(len(ikm)),
		ptr(keyInfo), C.size_t(len(keyInfo))))
}

// PolyEval writes sum_i coefficients[i] x^i mod r. coefficients holds
// len/65 scalars.
func PolyEval(out *[ScalarBytes]byte, coefficients []byte, x uint32) int {
	return int(C.gobls48_poly_eval(ptr(out[:]), ptr(coefficients),
		C.size_t(len(coefficients)/ScalarBytes), C.uint32_t(x)))
}

// SkToPk writes the compressed public key of sk.
func SkToPk(out *[G1Bytes]byte, sk *[ScalarBytes]byte) {
	C.gobls48_sk_to_pk(ptr(out[:]), ptr(sk[:]))
}

// HashToG2 writes the compressed hash of msg.
func HashToG2(out *[G2Bytes]byte, msg, dst []byte) int {
	return int(C.gobls48_hash_to_g2(ptr(out[:]), 0, ptr(msg), C.size_t(len(msg)),
		ptr(dst), C.size_t(len(dst))))
}

// HashToG2Raw writes the raw form of the hash of msg.
func HashToG2Raw(out *[G2RawBytes]byte, msg, dst []byte) int {
	return int(C.gobls48_hash_to_g2(ptr(out[:]), 1, ptr(msg), C.size_t(len(msg)),
		ptr(dst), C.size_t(len(dst))))
}

// Sign writes sk * h, compressed, for h a hash in raw form.
func Sign(out *[G2Bytes]byte, sk *[ScalarBytes]byte, h *[G2RawBytes]byte) int {
	return int(C.gobls48_sign(ptr(out[:]), ptr(sk[:]), ptr(h[:])))
}

// CoreAggregateVerify checks e(G1, sig) = prod_i e(pk_i, h_i). pks holds n
// keys of 73 bytes, hs n raw hashes.
func CoreAggregateVerify(pks, hs []byte, n int, sig *[G2Bytes]byte) int {
	return int(C.gobls48_core_aggregate_verify(ptr(pks), ptr(hs), C.size_t(n),
		ptr(sig[:])))
}

// PairingCheck checks prod_i e(g1s_i, g2s_i) = 1.
func PairingCheck(g1s, g2s []byte, n int) int {
	return int(C.gobls48_pairing_check(ptr(g1s), ptr(g2s), C.size_t(n)))
}

// G1Aggregate writes sum_i scalars_i * points_i (or sum_i points_i if scalars
// is nil).
func G1Aggregate(out *[G1Bytes]byte, points []byte, n int, scalars []byte,
	subgroupCheck bool) int {
	return int(C.gobls48_g1_aggregate(ptr(out[:]), ptr(points), C.size_t(n),
		ptr(scalars), cbool(subgroupCheck)))
}

// G2Aggregate is G1Aggregate in G2.
func G2Aggregate(out *[G2Bytes]byte, points []byte, n int, scalars []byte,
	subgroupCheck bool) int {
	return int(C.gobls48_g2_aggregate(ptr(out[:]), ptr(points), C.size_t(n),
		ptr(scalars), cbool(subgroupCheck)))
}

// ExpandMessageXMD fills out with expand_message_xmd(SHA-512).
func ExpandMessageXMD(out, msg, dst []byte) int {
	return int(C.gobls48_expand_message_xmd(ptr(out), C.size_t(len(out)),
		ptr(msg), C.size_t(len(msg)), ptr(dst), C.size_t(len(dst))))
}
