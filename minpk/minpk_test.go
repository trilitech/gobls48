// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package minpk

import (
	"crypto/rand"
	"errors"
	"fmt"
	"testing"

	gobls48 "github.com/trilitech/gobls48"
)

func keys(t testing.TB, n int) ([]*PrivateKey, []*PublicKey) {
	t.Helper()
	var sks []*PrivateKey
	var pks []*PublicKey
	for range n {
		sk, err := GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sks, pks = append(sks, sk), append(pks, sk.PublicKey())
	}
	return sks, pks
}

func msgs(n int) [][]byte {
	var m [][]byte
	for i := range n {
		m = append(m, fmt.Appendf(nil, "message %d", i))
	}
	return m
}

func aggregate(t testing.TB, sigs []*Signature) *Signature {
	t.Helper()
	s, err := AggregateSignatures(sigs)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSchemes(t *testing.T) {
	sks, pks := keys(t, 1)
	msg := []byte("Tezos tz7")
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		sig, err := Sign(sks[0], msg, s)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(pks[0], msg, sig, s); err != nil {
			t.Errorf("%v: %v", s, err)
		}
		if err := Verify(pks[0], []byte("other"), sig, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v, other message: %v", s, err)
		}
		for _, o := range []Scheme{Basic, Augmentation, ProofOfPossession} {
			if o != s {
				if err := Verify(pks[0], msg, sig, o); !errors.Is(err, gobls48.ErrVerify) {
					t.Errorf("%v signature verified as %v", s, o)
				}
			}
		}
	}
	proof, _ := Prove(sks[0])
	if err := VerifyProof(pks[0], proof); err != nil {
		t.Error(err)
	}
	pm, _ := ProveMessage(sks[0], msg)
	if err := VerifyProofMessage(pks[0], msg, pm); err != nil {
		t.Error(err)
	}
	if err := VerifyProof(pks[0], pm); !errors.Is(err, gobls48.ErrVerify) {
		t.Errorf("a proof over a message verified as a key proof: %v", err)
	}
	popSig, _ := Sign(sks[0], pks[0].Bytes(), ProofOfPossession)
	if err := VerifyProof(pks[0], popSig); !errors.Is(err, gobls48.ErrVerify) {
		t.Error("a Pop signature of the key bytes verified as a proof")
	}
}

func TestAggregate(t *testing.T) {
	sks, pks := keys(t, 4)
	ms := msgs(4)
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		var sigs []*Signature
		for i, sk := range sks {
			sig, err := Sign(sk, ms[i], s)
			if err != nil {
				t.Fatal(err)
			}
			sigs = append(sigs, sig)
		}
		agg := aggregate(t, sigs)
		if err := AggregateVerify(pks, ms, agg, s); err != nil {
			t.Errorf("%v: %v", s, err)
		}
		tampered := append([][]byte{[]byte("tampered")}, ms[1:]...)
		if err := AggregateVerify(pks, tampered, agg, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v, tampered: %v", s, err)
		}
		if err := AggregateVerify(pks[:3], ms[:3], agg, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v, missing pair: %v", s, err)
		}
	}
	// One message, Pop, with proofs.
	msg := []byte("one message")
	var sigs, proofs []*Signature
	for _, sk := range sks {
		sig, _ := Sign(sk, msg, ProofOfPossession)
		proof, _ := Prove(sk)
		sigs, proofs = append(sigs, sig), append(proofs, proof)
	}
	agg := aggregate(t, sigs)
	if err := FastAggregateVerify(pks, proofs, msg, agg); err != nil {
		t.Error(err)
	}
	aggPk, err := AggregatePublicKeys(pks)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(aggPk, msg, agg, ProofOfPossession); err != nil {
		t.Error(err)
	}
	// Duplicate keys with valid proofs are accepted, as in Octez.
	dup := aggregate(t, []*Signature{sigs[0], sigs[0]})
	if err := FastAggregateVerify([]*PublicKey{pks[0], pks[0]}, []*Signature{proofs[0], proofs[0]}, msg, dup); err != nil {
		t.Errorf("duplicate keys: %v", err)
	}
	// Augmentation and Pop allow duplicate messages.
	same := [][]byte{msg, msg}
	for _, s := range []Scheme{Augmentation, ProofOfPossession} {
		a, _ := Sign(sks[0], msg, s)
		b, _ := Sign(sks[1], msg, s)
		if err := AggregateVerify(pks[:2], same, aggregate(t, []*Signature{a, b}), s); err != nil {
			t.Errorf("%v, same message: %v", s, err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	sks, pks := keys(t, 3)
	ms := msgs(3)
	sig, _ := Sign(sks[0], ms[0], Basic)
	idPk, _ := PublicKeyFromBytes(gobls48.G1Identity().Bytes())
	idSig, _ := SignatureFromBytes(gobls48.G2Identity().Bytes())
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		if err := Verify(idPk, ms[0], idSig, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v: identity key and signature: %v", s, err)
		}
		if err := Verify(pks[0], ms[0], idSig, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v: identity signature: %v", s, err)
		}
		if err := Verify(idPk, ms[0], sig, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v: identity key: %v", s, err)
		}
		if err := AggregateVerify(nil, nil, sig, s); !errors.Is(err, gobls48.ErrEmptyInput) {
			t.Errorf("%v: empty: %v", s, err)
		}
		if err := AggregateVerify(pks, ms[:2], sig, s); !errors.Is(err, gobls48.ErrLengthMismatch) {
			t.Errorf("%v: length mismatch: %v", s, err)
		}
		if err := Verify(nil, ms[0], sig, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v: nil key: %v", s, err)
		}
		if err := Verify(pks[0], ms[0], nil, s); !errors.Is(err, gobls48.ErrVerify) {
			t.Errorf("%v: nil signature: %v", s, err)
		}
	}
	if err := VerifyProof(idPk, idSig); !errors.Is(err, gobls48.ErrVerify) {
		t.Errorf("identity proof: %v", err)
	}
	// Basic: duplicate messages are refused before any check.
	dup := [][]byte{ms[0], ms[0]}
	if err := AggregateVerify(pks[:2], dup, sig, Basic); !errors.Is(err, gobls48.ErrDuplicateMessage) {
		t.Errorf("duplicate: %v", err)
	}
	if err := AggregateVerify([]*PublicKey{nil, nil}, [][]byte{{}, {}}, nil, Basic); !errors.Is(err, gobls48.ErrDuplicateMessage) {
		t.Errorf("two empty messages: %v", err)
	}
	if err := AggregateVerify(pks[:1], ms[:1], sig, Basic); err != nil {
		t.Errorf("single pair: %v", err)
	}
	if err := AggregateVerify(pks[:1], ms[:1], sig, 0); !errors.Is(err, gobls48.ErrInvalidScheme) {
		t.Errorf("invalid scheme: %v", err)
	}
	// FastAggregateVerify.
	msg := []byte("m")
	var sigs, proofs []*Signature
	for _, sk := range sks {
		s, _ := Sign(sk, msg, ProofOfPossession)
		p, _ := Prove(sk)
		sigs, proofs = append(sigs, s), append(proofs, p)
	}
	agg := aggregate(t, sigs)
	swapped := []*Signature{proofs[0], proofs[2], proofs[1]}
	if err := FastAggregateVerify(pks, swapped, msg, agg); !errors.Is(err, gobls48.ErrVerify) {
		t.Errorf("proof of another key: %v", err)
	}
	if err := FastAggregateVerify(pks, proofs[:2], msg, agg); !errors.Is(err, gobls48.ErrLengthMismatch) {
		t.Errorf("length mismatch: %v", err)
	}
	if err := FastAggregateVerify(nil, nil, msg, agg); !errors.Is(err, gobls48.ErrEmptyInput) {
		t.Errorf("empty: %v", err)
	}
	if err := FastAggregateVerify([]*PublicKey{idPk}, []*Signature{idSig}, msg, idSig); !errors.Is(err, gobls48.ErrVerify) {
		t.Errorf("identity key with a proof: %v", err)
	}
	pm, _ := ProveMessage(sks[0], []byte("custom"))
	if err := FastAggregateVerify(pks[:1], []*Signature{pm}, msg, sigs[0]); !errors.Is(err, gobls48.ErrVerify) {
		t.Errorf("proof over a message: %v", err)
	}
	if _, err := AggregateSignatures(nil); !errors.Is(err, gobls48.ErrEmptyInput) {
		t.Errorf("empty signature aggregate: %v", err)
	}
	if _, err := AggregatePublicKeys(nil); !errors.Is(err, gobls48.ErrEmptyInput) {
		t.Errorf("empty key aggregate: %v", err)
	}
}
