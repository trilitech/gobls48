// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bytes"
	"fmt"
	"testing"
)

var benchMsg = []byte("Tezos tz7 benchmark message")

func BenchmarkKeyGen(b *testing.B) {
	ikm := bytes.Repeat([]byte{1}, 32)
	for b.Loop() {
		if _, err := GenerateKeyFrom(ikm, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicKey(b *testing.B) {
	sk := newKey(b, 1)
	for b.Loop() {
		sk.PublicKey()
	}
}

func BenchmarkSign(b *testing.B) {
	sk := newKey(b, 1)
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		b.Run(s.String(), func(b *testing.B) {
			for b.Loop() {
				if _, err := Sign(sk, benchMsg, s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	sk := newKey(b, 1)
	pk := sk.PublicKey()
	sig, _ := Sign(sk, benchMsg, Basic)
	for b.Loop() {
		if err := Verify(pk, benchMsg, sig, Basic); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAggregateVerify(b *testing.B) {
	for _, n := range []int{1, 10, 100} {
		var pks []*PublicKey
		var msgs [][]byte
		var sigs []*Signature
		for i := range n {
			sk := newKey(b, byte(i+1))
			m := fmt.Appendf(nil, "message %d", i)
			s, _ := Sign(sk, m, Basic)
			pks, msgs, sigs = append(pks, sk.PublicKey()), append(msgs, m), append(sigs, s)
		}
		agg, _ := AggregateSignatures(sigs)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				if err := AggregateVerify(pks, msgs, agg, Basic); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFastAggregateVerify(b *testing.B) {
	const n = 100
	var pks []*PublicKey
	var proofs, sigs []*Signature
	for i := range n {
		sk := newKey(b, byte(i+1))
		s, _ := Sign(sk, benchMsg, ProofOfPossession)
		p, _ := Prove(sk)
		pks, proofs, sigs = append(pks, sk.PublicKey()), append(proofs, p), append(sigs, s)
	}
	agg, _ := AggregateSignatures(sigs)
	b.Run(fmt.Sprint(n), func(b *testing.B) {
		for b.Loop() {
			if err := FastAggregateVerify(pks, proofs, benchMsg, agg); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkHashToG2(b *testing.B) {
	dst := []byte(dstBasic)
	for b.Loop() {
		if _, err := HashToG2(benchMsg, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignatureFromBytes(b *testing.B) {
	sig, _ := Sign(newKey(b, 1), benchMsg, Basic)
	enc := sig.Bytes()
	for b.Loop() {
		if _, err := SignatureFromBytes(enc); err != nil {
			b.Fatal(err)
		}
	}
}
