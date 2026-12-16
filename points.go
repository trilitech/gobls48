// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"encoding/hex"

	"github.com/trilitech/gobls48/internal/core"
)

// G1 is a point of G1, the group of order r of the curve over Fp. Values
// made by this package are in the subgroup; the identity is allowed. The
// zero value is not a point: every operation refuses it.
type G1 struct{ b [core.G1Bytes]byte }

// G2 is a point of G2, the group of order r of the twist over Fp8. Values
// made by this package are in the subgroup; the identity is allowed. The
// zero value is not a point: every operation refuses it.
type G2 struct{ b [core.G2Bytes]byte }

// PublicKey is a public key: a point of G1.
type PublicKey = G1

// Signature is a signature, or a proof of possession: a point of G2.
type Signature = G2

// G1FromBytes decodes a compressed G1 point. It accepts exactly the
// canonical compressed encoding of a point of the subgroup, the identity
// included.
func G1FromBytes(b []byte) (*G1, error) {
	if len(b) != core.G1Bytes {
		return nil, ErrInvalidLength
	}
	p := new(G1)
	copy(p.b[:], b)
	if err := statusError(core.G1Check(&p.b, true)); err != nil {
		return nil, err
	}
	return p, nil
}

// G2FromBytes decodes a compressed G2 point. It accepts exactly the
// canonical compressed encoding of a point of the subgroup, the identity
// included.
func G2FromBytes(b []byte) (*G2, error) {
	if len(b) != core.G2Bytes {
		return nil, ErrInvalidLength
	}
	p := new(G2)
	copy(p.b[:], b)
	if err := statusError(core.G2Check(&p.b, true)); err != nil {
		return nil, err
	}
	return p, nil
}

// PublicKeyFromBytes is G1FromBytes.
func PublicKeyFromBytes(b []byte) (*PublicKey, error) { return G1FromBytes(b) }

// SignatureFromBytes is G2FromBytes.
func SignatureFromBytes(b []byte) (*Signature, error) { return G2FromBytes(b) }

// Bytes returns the 73-byte compressed encoding of p, or nil if p is nil.
func (p *G1) Bytes() []byte {
	if p == nil {
		return nil
	}
	return bytes.Clone(p.b[:])
}

// Bytes returns the 584-byte compressed encoding of p, or nil if p is nil.
func (p *G2) Bytes() []byte {
	if p == nil {
		return nil
	}
	return bytes.Clone(p.b[:])
}

// String returns the hex encoding of p, or "<nil>".
func (p *G1) String() string {
	if p == nil {
		return "<nil>"
	}
	return hex.EncodeToString(p.b[:])
}

// String returns the hex encoding of p, or "<nil>".
func (p *G2) String() string {
	if p == nil {
		return "<nil>"
	}
	return hex.EncodeToString(p.b[:])
}

var (
	g1Identity = identity[[core.G1Bytes]byte]()
	g2Identity = identity[[core.G2Bytes]byte]()
)

func identity[T [core.G1Bytes]byte | [core.G2Bytes]byte]() (b T) {
	b[0] = 0xc0 // compressed, infinity
	return
}

// IsIdentity reports whether p is the identity of G1 (false if p is nil).
func (p *G1) IsIdentity() bool { return p != nil && p.b == g1Identity }

// IsIdentity reports whether p is the identity of G2 (false if p is nil).
func (p *G2) IsIdentity() bool { return p != nil && p.b == g2Identity }

// Equal reports whether p and x are the same G1 point. It implements the
// Equal method of crypto.PublicKey. A nil point is equal to none.
func (p *G1) Equal(x crypto.PublicKey) bool {
	q, ok := x.(*G1)
	return ok && p != nil && q != nil && subtle.ConstantTimeCompare(p.b[:], q.b[:]) == 1
}

// Equal reports whether p and q are the same G2 point. A nil point is equal
// to none.
func (p *G2) Equal(q *G2) bool {
	return p != nil && q != nil && subtle.ConstantTimeCompare(p.b[:], q.b[:]) == 1
}
