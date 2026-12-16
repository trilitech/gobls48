// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bytes"
	"errors"
	"testing"
)

// seedPoints adds the oracle's encoding records of one group to the corpus.
func seedPoints(f *testing.F, group string) {
	for _, v := range readVectors(f, "oracle/encoding.txt") {
		if v[0] == group {
			f.Add(unhex(f, v[1]))
		}
	}
}

// decodeInvariant: decoding fails with one of the decoding errors, or
// succeeds and re-encodes to the input.
func decodeInvariant(t *testing.T, in, out []byte, err error) {
	if err != nil {
		if !errors.Is(err, ErrInvalidLength) && !errors.Is(err, ErrBadEncoding) && !errors.Is(err, ErrNotInSubgroup) {
			t.Fatalf("unexpected error %v", err)
		}
		return
	}
	if !bytes.Equal(in, out) {
		t.Fatalf("re-encoding of %x is %x", in, out)
	}
}

func FuzzPublicKeyFromBytes(f *testing.F) {
	seedPoints(f, "g1")
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := PublicKeyFromBytes(b)
		var out []byte
		if err == nil {
			out = p.Bytes()
		}
		decodeInvariant(t, b, out, err)
	})
}

func FuzzSignatureFromBytes(f *testing.F) {
	seedPoints(f, "g2")
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := SignatureFromBytes(b)
		var out []byte
		if err == nil {
			out = p.Bytes()
		}
		decodeInvariant(t, b, out, err)
	})
}

func FuzzPrivateKeyFromBytes(f *testing.F) {
	for _, v := range readVectors(f, "octez/keygen.txt") {
		f.Add(unhex(f, v[2]))
	}
	f.Add(make([]byte, PrivateKeySize))
	f.Add(bytes.Repeat([]byte{0xff}, PrivateKeySize))
	r := orderLE
	f.Add(r[:])
	f.Fuzz(func(t *testing.T, b []byte) {
		sk, err := PrivateKeyFromBytes(b)
		if err != nil {
			if !errors.Is(err, ErrInvalidLength) && !errors.Is(err, ErrInvalidSecretKey) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if !bytes.Equal(sk.Bytes(), b) {
			t.Fatal("round trip differs")
		}
		if leToInt(b).Cmp(order) >= 0 || leToInt(b).Sign() == 0 {
			t.Fatal("accepted a scalar outside [1, r)")
		}
	})
}

// FuzzVerify signs a fuzzed message with a key derived from a fuzzed seed,
// checks that it verifies, then flips one fuzzed bit of the message or of
// the signature: the result must not verify (or not decode). Verification
// therefore runs on every input, not only on seeds.
func FuzzVerify(f *testing.F) {
	f.Add([]byte("seed"), []byte("fuzz"), uint8(1), uint16(0), uint8(0), false)
	f.Add([]byte{}, []byte{}, uint8(2), uint16(583), uint8(7), true)
	f.Add([]byte{1, 2, 3}, []byte("m"), uint8(3), uint16(100), uint8(3), true)
	f.Fuzz(func(t *testing.T, seed, msg []byte, scheme uint8, pos uint16, bit uint8, inSig bool) {
		ikm := make([]byte, 32)
		copy(ikm, seed)
		sk, err := GenerateKeyFrom(ikm, seed)
		if err != nil {
			return // key_info too long
		}
		s := Scheme(scheme%3 + 1)
		pk := sk.PublicKey()
		sig, err := Sign(sk, msg, s)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if err := Verify(pk, msg, sig, s); err != nil {
			t.Fatalf("genuine signature refused: %v", err)
		}
		if inSig {
			b := sig.Bytes()
			b[int(pos)%len(b)] ^= 1 << (bit % 8)
			bad, err := SignatureFromBytes(b)
			if err != nil {
				return
			}
			if err := Verify(pk, msg, bad, s); !errors.Is(err, ErrVerify) {
				t.Fatalf("altered signature: %v", err)
			}
			return
		}
		if len(msg) == 0 {
			return
		}
		m := bytes.Clone(msg)
		m[int(pos)%len(m)] ^= 1 << (bit % 8)
		if err := Verify(pk, m, sig, s); !errors.Is(err, ErrVerify) {
			t.Fatalf("altered message: %v", err)
		}
	})
}
