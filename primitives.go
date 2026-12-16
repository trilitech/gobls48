// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"math/big"

	"github.com/trilitech/gobls48/internal/core"
)

// Group and pairing operations, for protocols built on the signatures.

// G1Generator returns the generator of G1.
func G1Generator() *G1 {
	p := new(G1)
	core.G1Generator(&p.b)
	return p
}

// G2Generator returns the generator of G2.
func G2Generator() *G2 {
	p := new(G2)
	core.G2Generator(&p.b)
	return p
}

// G1Identity returns the identity of G1.
func G1Identity() *G1 { return &G1{b: g1Identity} }

// G2Identity returns the identity of G2.
func G2Identity() *G2 { return &G2{b: g2Identity} }

// HashToG2 hashes msg to G2 with the domain separation tag dst: RFC 9380 hash_to_curve with
// expand_message_xmd(SHA-512), two Fp8 elements of 105-byte chunks, the
// Shallue-van de Woestijne map and MIRACL's cofactor clearing. It returns
// ErrInvalidDST for a dst outside 1..255 bytes and ErrInvalidLength for a
// message longer than MaxLength.
func HashToG2(msg, dst []byte) (*G2, error) {
	if len(dst) == 0 || len(dst) > 255 {
		return nil, ErrInvalidDST
	}
	if len(msg) > MaxLength {
		return nil, ErrInvalidLength
	}
	p := new(G2)
	if rc := core.HashToG2(&p.b, msg, dst); rc != core.OK {
		return nil, statusError(rc)
	}
	return p, nil
}

// G1Sum returns the sum of the points, the identity for none.
func G1Sum(points []*G1) (*G1, error) { return g1Aggregate(points, nil) }

// G2Sum returns the sum of the points, the identity for none.
func G2Sum(points []*G2) (*G2, error) { return g2Aggregate(points, nil) }

// G1Mul returns k * p, k reduced modulo r.
func G1Mul(p *G1, k *big.Int) (*G1, error) {
	return g1Aggregate([]*G1{p}, []*big.Int{k})
}

// G2Mul returns k * p, k reduced modulo r.
func G2Mul(p *G2, k *big.Int) (*G2, error) {
	return g2Aggregate([]*G2{p}, []*big.Int{k})
}

// PairingCheck reports whether prod_i e(g1s[i], g2s[i]) is 1. Pairs with an identity point contribute 1. With
// no pair it returns true. It returns ErrLengthMismatch for slices of
// different lengths, and an error for a point that is not valid.
func PairingCheck(g1s []*G1, g2s []*G2) (bool, error) {
	n := len(g1s)
	if len(g2s) != n {
		return false, ErrLengthMismatch
	}
	if err := checkCount(n, core.G2Bytes); err != nil {
		return false, err
	}
	b1 := make([]byte, n*core.G1Bytes)
	b2 := make([]byte, n*core.G2Bytes)
	for i := range n {
		if g1s[i] == nil || g2s[i] == nil {
			return false, ErrBadEncoding
		}
		copy(b1[i*core.G1Bytes:], g1s[i].b[:])
		copy(b2[i*core.G2Bytes:], g2s[i].b[:])
	}
	switch rc := core.PairingCheck(b1, b2, n); rc {
	case core.OK:
		return true, nil
	case core.Fail:
		// Fail also covers a point that does not decode: tell them apart.
		for i := range n {
			if err := statusError(core.G1Check(&g1s[i].b, true)); err != nil {
				return false, err
			}
			if err := statusError(core.G2Check(&g2s[i].b, true)); err != nil {
				return false, err
			}
		}
		return false, nil
	default:
		return false, statusError(rc)
	}
}
