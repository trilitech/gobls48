// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

// Package gobls48 implements BLS signatures over the BLS48-581 curve, in
// the MinPk arrangement: public keys in G1 (73 bytes), signatures in G2
// (584 bytes), secret keys of 65 bytes, little-endian.
//
// The schemes are those of draft-irtf-cfrg-bls-signature-05: Basic,
// Augmentation and ProofOfPossession. No standard defines a BLS48-581
// ciphersuite; this package hashes to G2 with expand_message_xmd(SHA-512)
// and the Shallue-van de Woestijne map, compresses points in the ZCash
// style, and runs KeyGen with SHA-512. The arithmetic is MIRACL Core's, in
// C, called through cgo. See the README for the ciphersuite and the
// supported targets.
//
// The package minpk offers the same API under the names of
// github.com/trilitech/goblst/minpk.
//
// # Compatibility with Octez
//
// The ciphersuite is that of Octez's octez-libs.bls48-581-signature, the
// signature library of Tezos tz7 accounts, and gobls48 returns the bytes it
// returns. The functions correspond as follows:
//
//	G1FromBytes, G2FromBytes        pk_of_bytes_opt, signature_of_bytes_opt
//	PrivateKey.Bytes                sk_to_bytes (read by sk_of_bytes_exn)
//	GenerateKeyFrom                 generate_sk ~key_info
//	PrivateKey.PublicKey            derive_pk
//	Sign                            MinPk.{Basic,Aug,Pop}.sign
//	Verify                          MinPk.{Basic,Aug,Pop}.verify
//	AggregateVerify                 MinPk.{Basic,Aug}.aggregate_verify
//	FastAggregateVerify             MinPk.Pop.aggregate_verify
//	Prove, ProveMessage             MinPk.Pop.pop_prove, with ~msg
//	VerifyProof, VerifyProofMessage MinPk.Pop.pop_verify, with ~msg
//	AggregateSignatures[Weighted]   MinPk.aggregate_signature[_weighted]_opt
//	AggregatePublicKeys[Weighted]   MinPk.aggregate_public_key[_weighted]_opt
//	ShareSecretKey                  share_secret_key
//	ThresholdSignature              threshold_signature_opt
//	G1Generator ... PairingCheck    the Primitive module
//
// The README lists the inputs on which gobls48 and Octez differ.
package gobls48

import (
	"math/big"

	"github.com/trilitech/gobls48/internal/core"
)

// Sizes of the encodings, in bytes.
const (
	PublicKeySize  = core.G1Bytes     // a compressed G1 point
	SignatureSize  = core.G2Bytes     // a compressed G2 point
	PrivateKeySize = core.ScalarBytes // a little-endian scalar below r
	G1Size         = core.G1Bytes
	G2Size         = core.G2Bytes
)

// Limits on inputs. Every byte buffer handed to the C side, messages
// included, is at most MaxLength bytes, and so is every list once encoded
// for it; larger inputs are refused with ErrInvalidLength. MaxCount is an
// upper bound on the number of items of any list; the byte bound is the
// tighter one for every list type (at most 16,519,089 scalars).
const (
	MaxLength = core.MaxLength
	MaxCount  = 1 << 24
)

var order = func() *big.Int {
	var le [core.ScalarBytes]byte
	core.Order(&le)
	return leToInt(le[:])
}()

// orderLE is r, little-endian on PrivateKeySize bytes.
var orderLE = func() (le [core.ScalarBytes]byte) {
	core.Order(&le)
	return
}()

// Order returns r, the order of G1 and G2.
func Order() *big.Int { return new(big.Int).Set(order) }

// leToInt reads a little-endian unsigned integer.
func leToInt(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i, b := range le {
		be[len(le)-1-i] = b
	}
	return new(big.Int).SetBytes(be)
}

// scalarLE returns k mod r, little-endian on PrivateKeySize bytes. k is
// public (a weight or a Lagrange coefficient).
func scalarLE(k *big.Int) [core.ScalarBytes]byte {
	var le [core.ScalarBytes]byte
	m := new(big.Int).Mod(k, order) // Euclidean: in [0, r)
	be := m.FillBytes(make([]byte, core.ScalarBytes))
	for i := range le {
		le[i] = be[core.ScalarBytes-1-i]
	}
	return le
}

// statusError maps a decoding status of the C side to an error.
func statusError(rc int) error {
	switch rc {
	case core.OK:
		return nil
	case core.BadEncoding:
		return ErrBadEncoding
	case core.NotInSubgroup:
		return ErrNotInSubgroup
	case core.Invalid:
		return ErrInvalidLength
	case core.NoMem:
		return ErrNoMemory
	default:
		return ErrBadEncoding
	}
}

// checkCount refuses a list of n items of size bytes each that would exceed
// MaxCount or MaxLength.
func checkCount(n, size int) error {
	if n > MaxCount || n > MaxLength/size {
		return ErrInvalidLength
	}
	return nil
}
