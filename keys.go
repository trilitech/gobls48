// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"crypto"
	"crypto/subtle"
	"fmt"
	"io"
	"runtime"
	"sync/atomic"

	"github.com/trilitech/gobls48/internal/core"
)

// PrivateKey is a secret key: a scalar in [1, r). Use it through pointers.
//
// The scalar lives in a separate allocation, shared by every copy of a
// PrivateKey value, and cleared by a cleanup once no copy is reachable any
// more; Zeroize clears it at once, for every copy. A zeroized key, like the
// zero value, is refused by every operation with ErrInvalidSecretKey.
// Zeroizing a key while another goroutine uses it is a data race, as with
// any Go value.
type PrivateKey struct {
	s *secret
}

// secret is the holder shared by the copies of a PrivateKey. The cleanup is
// attached to it, not to a PrivateKey: a copy that outlives the PrivateKey it
// was copied from keeps the holder, hence the scalar, alive.
type secret struct {
	k *[core.ScalarBytes]byte
}

// newPrivateKey takes ownership of k and registers its cleanup.
func newPrivateKey(k *[core.ScalarBytes]byte) *PrivateKey {
	s := &secret{k: k}
	runtime.AddCleanup(s, func(k *[core.ScalarBytes]byte) {
		clear(k[:])
		if h := cleanupHook.Load(); h != nil {
			(*h)(k)
		}
	}, k)
	return &PrivateKey{s: s}
}

// cleanupHook, set by tests only, runs after a cleanup has cleared a scalar.
var cleanupHook atomic.Pointer[func(*[core.ScalarBytes]byte)]

// scalar returns the scalar of p, or nil for a nil or zero-value key. A
// caller that hands it to C keeps p alive until C returns.
func (p *PrivateKey) scalar() *[core.ScalarBytes]byte {
	if p == nil || p.s == nil {
		return nil
	}
	return p.s.k
}

// valid reports whether p holds a scalar in [1, r), in constant time.
func (p *PrivateKey) valid() bool {
	k := p.scalar()
	return k != nil && scalarInRange(k)
}

// scalarInRange reports whether the little-endian k is in [1, r), in
// constant time.
func scalarInRange(k *[core.ScalarBytes]byte) bool {
	var acc byte
	var borrow int
	for i := range k {
		acc |= k[i]
		// k - r, byte by byte: a final borrow means k < r.
		d := int(k[i]) - int(orderLE[i]) - borrow
		borrow = (d >> 8) & 1
	}
	nonZero := (int(acc) | -int(acc)) >> 8 & 1
	return nonZero&borrow == 1
}

// PrivateKeyFromBytes decodes a secret key: exactly 65 little-endian bytes
// encoding an integer in [1, r). It returns ErrInvalidLength for another
// length, and ErrInvalidSecretKey for zero or a value not below r. b is
// copied; the caller may clear it.
func PrivateKeyFromBytes(b []byte) (*PrivateKey, error) {
	if len(b) != core.ScalarBytes {
		return nil, ErrInvalidLength
	}
	k := new([core.ScalarBytes]byte)
	copy(k[:], b)
	if !scalarInRange(k) {
		clear(k[:])
		return nil, ErrInvalidSecretKey
	}
	return newPrivateKey(k), nil
}

// GenerateKeyFrom derives a secret key from input keying material with the
// KeyGen of draft-irtf-cfrg-bls-signature-05 (section 2.3), with SHA-512 and
// L = 98; keyInfo is the draft's key_info. ikm must have at least 32 bytes, keyInfo at
// most 512 (nil and empty are the same). Neither is retained.
func GenerateKeyFrom(ikm, keyInfo []byte) (*PrivateKey, error) {
	switch {
	case len(ikm) < core.MinIKM:
		return nil, ErrIKMTooShort
	case len(keyInfo) > core.MaxKeyInfo:
		return nil, ErrKeyInfoTooLong
	case len(ikm) > MaxLength:
		return nil, ErrInvalidLength
	}
	k := new([core.ScalarBytes]byte)
	if rc := core.KeyGen(k, ikm, keyInfo); rc != core.OK {
		return nil, statusError(rc)
	}
	return newPrivateKey(k), nil
}

// GenerateKey reads 32 bytes from rand and derives a secret key from them
// with GenerateKeyFrom and an empty key_info. The bytes read are cleared.
func GenerateKey(rand io.Reader) (*PrivateKey, error) {
	var ikm [32]byte
	defer clear(ikm[:])
	if _, err := io.ReadFull(rand, ikm[:]); err != nil {
		return nil, fmt.Errorf("gobls48: reading randomness: %w", err)
	}
	return GenerateKeyFrom(ikm[:], nil)
}

// Bytes returns the 65-byte little-endian encoding of the key, which
// PrivateKeyFromBytes reads. The caller owns the copy, and should clear it. The
// encoding of a zeroized key is all zeros.
func (p *PrivateKey) Bytes() []byte {
	b := make([]byte, core.ScalarBytes)
	if k := p.scalar(); k != nil {
		copy(b, k[:])
	}
	runtime.KeepAlive(p)
	return b
}

// Zeroize clears the key, for p and every copy of it. They are unusable
// afterwards.
func (p *PrivateKey) Zeroize() {
	if k := p.scalar(); k != nil {
		clear(k[:])
	}
	runtime.KeepAlive(p)
}

// Equal reports, in constant time, whether p and x hold the same scalar. x
// must be a *PrivateKey; nil, zero-value and zeroized keys are equal to
// none, themselves included.
func (p *PrivateKey) Equal(x crypto.PrivateKey) bool {
	q, ok := x.(*PrivateKey)
	if !ok || !p.valid() || !q.valid() {
		return false
	}
	eq := subtle.ConstantTimeCompare(p.scalar()[:], q.scalar()[:]) == 1
	runtime.KeepAlive(p)
	runtime.KeepAlive(q)
	return eq
}

// PublicKey returns the public key of p, sk * G1 (SkToPk of the draft).
// For an invalid (zero or zeroized) key it returns the identity.
func (p *PrivateKey) PublicKey() *PublicKey {
	pk := new(G1)
	if !p.valid() {
		pk.b = g1Identity
		return pk
	}
	core.SkToPk(&pk.b, p.scalar())
	runtime.KeepAlive(p)
	return pk
}

// Public implements crypto.Signer.
func (p *PrivateKey) Public() crypto.PublicKey { return p.PublicKey() }

// Sign implements crypto.Signer. Signing is deterministic: rand is ignored.
// The digest is the message itself: BLS hashes it. opts selects the scheme:
// a Scheme, or nil or crypto.Hash(0) for Basic. Any other opts, a scheme
// type of another library included, returns ErrInvalidScheme rather than
// silently signing under the Basic tag.
func (p *PrivateKey) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	var scheme Scheme
	switch o := opts.(type) {
	case nil:
		scheme = Basic
	case Scheme:
		scheme = o
	case crypto.Hash:
		if o != 0 {
			return nil, ErrInvalidScheme
		}
		scheme = Basic
	default:
		return nil, ErrInvalidScheme
	}
	sig, err := Sign(p, msg, scheme)
	if err != nil {
		return nil, err
	}
	return sig.Bytes(), nil
}
