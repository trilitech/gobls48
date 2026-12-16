// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"bytes"
	"errors"
	"math/big"
	"slices"

	"github.com/trilitech/gobls48/internal/core"
)

// g1Aggregate returns sum_i weights_i * points_i, or sum_i points_i if
// weights is nil. Every point is checked again (a zero-value G1 is refused).
func g1Aggregate(points []*G1, weights []*big.Int) (*G1, error) {
	n := len(points)
	if weights != nil && len(weights) != n {
		return nil, ErrLengthMismatch
	}
	if err := checkCount(n, core.G1Bytes); err != nil {
		return nil, err
	}
	buf := make([]byte, n*core.G1Bytes)
	for i, p := range points {
		if p == nil {
			return nil, ErrBadEncoding
		}
		copy(buf[i*core.G1Bytes:], p.b[:])
	}
	scalars, err := weightBytes(weights)
	if err != nil {
		return nil, err
	}
	out := new(G1)
	if err := statusError(core.G1Aggregate(&out.b, buf, n, scalars, true)); err != nil {
		return nil, err
	}
	return out, nil
}

// g2Aggregate is g1Aggregate in G2.
func g2Aggregate(points []*G2, weights []*big.Int) (*G2, error) {
	n := len(points)
	if weights != nil && len(weights) != n {
		return nil, ErrLengthMismatch
	}
	if err := checkCount(n, core.G2Bytes); err != nil {
		return nil, err
	}
	buf := make([]byte, n*core.G2Bytes)
	for i, p := range points {
		if p == nil {
			return nil, ErrBadEncoding
		}
		copy(buf[i*core.G2Bytes:], p.b[:])
	}
	scalars, err := weightBytes(weights)
	if err != nil {
		return nil, err
	}
	out := new(G2)
	if err := statusError(core.G2Aggregate(&out.b, buf, n, scalars, true)); err != nil {
		return nil, err
	}
	return out, nil
}

// weightBytes encodes weights reduced modulo r, or returns nil for nil.
func weightBytes(weights []*big.Int) ([]byte, error) {
	if weights == nil {
		return nil, nil
	}
	buf := make([]byte, len(weights)*core.ScalarBytes)
	for i, w := range weights {
		if w == nil {
			return nil, ErrInvalidLength
		}
		le := scalarLE(w)
		copy(buf[i*core.ScalarBytes:], le[:])
	}
	return buf, nil
}

// AggregateSignatures returns the sum of the signatures. It returns ErrEmptyInput for no signature.
func AggregateSignatures(sigs []*Signature) (*Signature, error) {
	if len(sigs) == 0 {
		return nil, ErrEmptyInput
	}
	return g2Aggregate(sigs, nil)
}

// AggregatePublicKeys returns the sum of the public keys. It returns ErrEmptyInput for no key.
func AggregatePublicKeys(pubs []*PublicKey) (*PublicKey, error) {
	if len(pubs) == 0 {
		return nil, ErrEmptyInput
	}
	return g1Aggregate(pubs, nil)
}

// AggregateSignaturesWeighted returns sum_i weights_i * sigs_i, each weight
// reduced into [0, r).
func AggregateSignaturesWeighted(sigs []*Signature, weights []*big.Int) (*Signature, error) {
	if len(sigs) == 0 {
		return nil, ErrEmptyInput
	}
	if len(weights) != len(sigs) {
		return nil, ErrLengthMismatch
	}
	return g2Aggregate(sigs, weights)
}

// AggregatePublicKeysWeighted returns sum_i weights_i * pubs_i, each weight
// reduced into [0, r).
func AggregatePublicKeysWeighted(pubs []*PublicKey, weights []*big.Int) (*PublicKey, error) {
	if len(pubs) == 0 {
		return nil, ErrEmptyInput
	}
	if len(weights) != len(pubs) {
		return nil, ErrLengthMismatch
	}
	return g1Aggregate(pubs, weights)
}

// AggregateVerify checks an aggregate signature of msgs[i] under pubs[i]
// (AggregateVerify of draft-irtf-cfrg-bls-signature-05 for Basic and
// Augmentation). With Basic, two byte-equal messages give
// ErrDuplicateMessage before any check other than the scheme's, the list
// bounds and the message lengths. With ProofOfPossession it checks the messages as Basic does without the distinctness rule
// (CoreAggregateVerify with the Pop tag); to verify signatures of one
// message, use FastAggregateVerify. Every bound (list size, message length)
// is checked before any message is copied or hashed.
func AggregateVerify(pubs []*PublicKey, msgs [][]byte, sig *Signature, scheme Scheme) error {
	if scheme != Basic && scheme != Augmentation && scheme != ProofOfPossession {
		return ErrInvalidScheme
	}
	// The encoded-size bound is tighter than MaxCount, and comes before the
	// duplicate check, which copies and sorts the list.
	if err := checkCount(len(msgs), core.G2RawBytes); err != nil {
		return err
	}
	if err := checkCount(len(pubs), core.G1Bytes); err != nil {
		return err
	}
	// Message lengths come before the duplicate check, which compares
	// message bytes.
	limit := MaxLength
	if scheme == Augmentation {
		limit = MaxLength - core.G1Bytes // pk || msg must fit
	}
	for _, m := range msgs {
		if len(m) > limit {
			return ErrInvalidLength
		}
	}
	if scheme == Basic {
		// Distinctness comes before the other checks (Octez's order).
		sorted := slices.Clone(msgs)
		slices.SortFunc(sorted, bytes.Compare)
		for i := 1; i < len(sorted); i++ {
			if bytes.Equal(sorted[i-1], sorted[i]) {
				return ErrDuplicateMessage
			}
		}
	}
	if len(pubs) == 0 || len(msgs) == 0 {
		return ErrEmptyInput
	}
	if len(pubs) != len(msgs) {
		return ErrLengthMismatch
	}
	switch scheme {
	case Basic:
		return coreAggregateVerify(pubs, msgs, sig, dstBasic)
	case Augmentation:
		// Build pk || msg one message at a time: copying all of them first
		// could need len(msgs) times MaxLength bytes.
		for _, pk := range pubs {
			if pk == nil {
				return ErrVerify
			}
		}
		return aggregateVerifyHashes(pubs, msgs, sig, dstAug, true)
	default:
		return coreAggregateVerify(pubs, msgs, sig, dstPop)
	}
}

// FastAggregateVerify checks an aggregate ProofOfPossession signature of
// one message by all of pubs (FastAggregateVerify of the draft): every
// proofs[i] must be a proof of possession of pubs[i] made by Prove (over the
// public key bytes), then the aggregate key must verify sig.
func FastAggregateVerify(pubs []*PublicKey, proofs []*Signature, msg []byte, sig *Signature) error {
	if len(pubs) == 0 {
		return ErrEmptyInput
	}
	if len(proofs) != len(pubs) {
		return ErrLengthMismatch
	}
	// The bounds come before the proofs, which each cost a pairing check.
	if err := checkCount(len(pubs), core.G1Bytes); err != nil {
		return err
	}
	if len(msg) > MaxLength {
		return ErrInvalidLength
	}
	for i, pk := range pubs {
		if err := VerifyProof(pk, proofs[i]); err != nil {
			return err
		}
	}
	agg, err := g1Aggregate(pubs, nil)
	if errors.Is(err, ErrInvalidLength) || errors.Is(err, ErrNoMemory) {
		return err
	}
	if err != nil {
		return ErrVerify
	}
	return Verify(agg, msg, sig, ProofOfPossession)
}
