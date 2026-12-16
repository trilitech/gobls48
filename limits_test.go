// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestErrorPrefix: every exported error says where it comes from (FR-040).
func TestErrorPrefix(t *testing.T) {
	errs := []error{ErrInvalidLength, ErrBadEncoding, ErrNotInSubgroup,
		ErrInvalidSecretKey, ErrIKMTooShort, ErrKeyInfoTooLong, ErrInvalidScheme,
		ErrVerify, ErrDuplicateMessage, ErrEmptyInput, ErrLengthMismatch,
		ErrHashToIdentity, ErrInvalidThreshold, ErrInvalidShares, ErrInvalidDST,
		ErrNoMemory}
	seen := map[string]bool{}
	for _, e := range errs {
		if !strings.HasPrefix(e.Error(), "gobls48: ") {
			t.Errorf("%q lacks the gobls48: prefix", e)
		}
		if seen[e.Error()] {
			t.Errorf("%q is not unique", e)
		}
		seen[e.Error()] = true
	}
}

// TestLimits: oversized inputs are refused in Go, before any work (FR-041).
// The large slices are allocated and zeroed by the runtime, so the test
// needs about 1.3 GiB; the code under test must never read them.
func TestLimits(t *testing.T) {
	sk := newKey(t, 50)
	pk := sk.PublicKey()
	sig, _ := Sign(sk, []byte("m"), Basic)

	tooMany := MaxCount + 1
	if _, err := AggregateSignatures(make([]*Signature, tooMany)); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("AggregateSignatures, MaxCount+1: %v", err)
	}
	if _, err := AggregatePublicKeys(make([]*PublicKey, tooMany)); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("AggregatePublicKeys, MaxCount+1: %v", err)
	}
	if _, err := G1Sum(make([]*G1, tooMany)); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("G1Sum, MaxCount+1: %v", err)
	}
	if _, err := PairingCheck(make([]*G1, tooMany), make([]*G2, tooMany)); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("PairingCheck, MaxCount+1: %v", err)
	}
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		if err := AggregateVerify(make([]*PublicKey, tooMany), make([][]byte, tooMany), sig, s); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("AggregateVerify %v, MaxCount+1: %v", s, err)
		}
	}
	shares := make([]SignatureShare, tooMany)
	if _, err := ThresholdSignature(shares); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("ThresholdSignature, MaxCount+1: %v", err)
	}

	// Augmentation signs pk || msg, which must fit MaxLength.
	// One allocation for both over-long messages: long is MaxLength-72 bytes
	// (too long with Augmentation), tooLong MaxLength+1 bytes.
	tooLong := make([]byte, MaxLength+1)
	long := tooLong[:MaxLength-PublicKeySize+1]
	if _, err := Sign(sk, long, Augmentation); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Augmentation, MaxLength-72 bytes: %v", err)
	}
	if err := Verify(pk, long, sig, Augmentation); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Augmentation verify, MaxLength-72 bytes: %v", err)
	}
	if err := AggregateVerify([]*PublicKey{pk, pk}, [][]byte{[]byte("a"), long}, sig, Augmentation); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Augmentation AggregateVerify, MaxLength-72 bytes: %v", err)
	}
	// A nil key does not hide an over-long message.
	if err := AggregateVerify([]*PublicKey{nil, pk}, [][]byte{[]byte("a"), long}, sig, Augmentation); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Augmentation AggregateVerify, nil key and MaxLength-72 bytes: %v", err)
	}
	// An over-long message anywhere in the list is refused before the
	// signature is looked at (nil here) and, with Basic, before the
	// duplicate check reads the messages. A single pair gives the same
	// result as Verify.
	for _, s := range []Scheme{Basic, ProofOfPossession} {
		if err := AggregateVerify([]*PublicKey{pk, pk}, [][]byte{[]byte("a"), tooLong}, nil, s); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("AggregateVerify %v, MaxLength+1 bytes, nil signature: %v", s, err)
		}
		if err := AggregateVerify([]*PublicKey{pk, pk}, [][]byte{tooLong, tooLong[:MaxLength+1]}, nil, s); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("AggregateVerify %v, two equal over-long messages: %v", s, err)
		}
	}
	for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
		m := tooLong
		if s == Augmentation {
			m = long
		}
		agg := AggregateVerify([]*PublicKey{nil}, [][]byte{m}, nil, s)
		one := Verify(nil, m, nil, s)
		if !errors.Is(agg, ErrInvalidLength) || !errors.Is(one, ErrInvalidLength) {
			t.Errorf("%v single over-long pair: AggregateVerify %v, Verify %v", s, agg, one)
		}
	}
	// The key-list bound, below MaxCount, comes before the length check.
	tooManyKeys := MaxLength/PublicKeySize + 1
	if err := AggregateVerify(make([]*PublicKey, tooManyKeys), [][]byte{[]byte("a")}, sig, ProofOfPossession); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("AggregateVerify, MaxLength/73+1 keys: %v", err)
	}
	// The encoded-size bound, below MaxCount, comes before the Basic
	// duplicate check (all these messages are equal).
	tooManyPairs := MaxLength/(2*G2Size+1) + 1
	if err := AggregateVerify(make([]*PublicKey, tooManyPairs), make([][]byte, tooManyPairs), sig, Basic); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Basic AggregateVerify, MaxLength/1169+1 pairs: %v", err)
	}
	// FastAggregateVerify bounds its inputs before checking any proof.
	// More keys than MaxLength bytes hold, below MaxCount: refused before
	// the first (nil, hence failing) proof is checked.
	if err := FastAggregateVerify(make([]*PublicKey, tooManyKeys), make([]*Signature, tooManyKeys), []byte("m"), sig); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("FastAggregateVerify, MaxLength/73+1 keys: %v", err)
	}
	if err := FastAggregateVerify([]*PublicKey{nil}, []*Signature{nil}, tooLong, sig); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("FastAggregateVerify, MaxLength+1 bytes: %v", err)
	}
	if _, err := GenerateKeyFrom(make([]byte, MaxLength+1), nil); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("ikm of MaxLength+1 bytes: %v", err)
	}
}

// TestGenerateKey: GenerateKey reads exactly 32 bytes and equals
// GenerateKeyFrom on them (FR-008).
func TestGenerateKey(t *testing.T) {
	stream := bytes.Repeat([]byte{0xa5}, 40)
	r := bytes.NewReader(stream)
	sk, err := GenerateKey(r)
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 8 {
		t.Errorf("GenerateKey read %d bytes, want 32", 40-r.Len())
	}
	want, _ := GenerateKeyFrom(stream[:32], nil)
	if !sk.Equal(want) {
		t.Error("GenerateKey differs from GenerateKeyFrom on the same bytes")
	}
}

// TestKeyCleanup: a copy outlives its original, and the scalar is cleared
// once no copy is reachable (FR-042).
func TestKeyCleanup(t *testing.T) {
	gc := func() {
		for range 20 {
			runtime.GC()
			time.Sleep(5 * time.Millisecond)
		}
	}
	k := newKey(t, 51)
	cp := *k
	k = nil
	gc()
	if _, err := Sign(&cp, []byte("m"), Basic); err != nil {
		t.Fatalf("a live copy was wiped: %v", err)
	}
	runtime.KeepAlive(cp)

	// The hook runs after the cleanup has cleared the scalar, which gives
	// the read below a happens-before edge with that write.
	done := make(chan bool, 1)
	scalar := func() *[PrivateKeySize]byte {
		k := newKey(t, 52)
		target := k.s.k
		hook := func(s *[PrivateKeySize]byte) {
			if s == target {
				done <- *s == ([PrivateKeySize]byte{})
			}
		}
		cleanupHook.Store(&hook)
		runtime.KeepAlive(k) // no cleanup before the hook is in place
		return target
	}()
	defer cleanupHook.Store(nil)
	cleared := false
	for range 50 {
		runtime.GC()
		select {
		case cleared = <-done:
			goto out
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("the cleanup of an unreachable key did not run")
out:
	if !cleared || *scalar != ([PrivateKeySize]byte{}) {
		t.Error("the scalar of an unreachable key was not cleared")
	}
}

func TestPrivateKeyEqual(t *testing.T) {
	a, b := newKey(t, 53), newKey(t, 54)
	a2, _ := PrivateKeyFromBytes(a.Bytes())
	cp := *a
	switch {
	case !a.Equal(a2), !a.Equal(&cp):
		t.Error("equal keys differ")
	case a.Equal(b):
		t.Error("different keys are equal")
	case a.Equal(nil), a.Equal(sha256.New()), (*PrivateKey)(nil).Equal(a), a.Equal(&PrivateKey{}):
		t.Error("a key equals a non-key")
	}
	cp.Zeroize()
	if a.Equal(a2) || a2.Equal(a) {
		t.Error("a zeroized key equals a key")
	}
}

type otherScheme int

func (otherScheme) HashFunc() crypto.Hash { return 0 }

func TestSignerOpts(t *testing.T) {
	sk := newKey(t, 55)
	msg := []byte("opts")
	basic, _ := Sign(sk, msg, Basic)
	pop, _ := Sign(sk, msg, ProofOfPossession)
	for _, c := range []struct {
		opts crypto.SignerOpts
		want *Signature
	}{{nil, basic}, {crypto.Hash(0), basic}, {Basic, basic}, {ProofOfPossession, pop}} {
		got, err := sk.Sign(nil, msg, c.opts)
		if err != nil || !bytes.Equal(got, c.want.Bytes()) {
			t.Errorf("opts %#v: %v", c.opts, err)
		}
	}
	for _, opts := range []crypto.SignerOpts{otherScheme(2), crypto.SHA256, Scheme(9)} {
		if _, err := sk.Sign(nil, msg, opts); !errors.Is(err, ErrInvalidScheme) {
			t.Errorf("opts %#v: %v, want ErrInvalidScheme", opts, err)
		}
	}
}

func TestNilPoints(t *testing.T) {
	var p1 *G1
	var p2 *G2
	if p1.Bytes() != nil || p2.Bytes() != nil || p1.String() != "<nil>" || p2.String() != "<nil>" ||
		p1.IsIdentity() || p2.IsIdentity() || p1.Equal(p1) || p2.Equal(p2) ||
		p1.Equal(G1Generator()) || G1Generator().Equal(p1) || G2Generator().Equal(p2) {
		t.Error("nil point methods")
	}
}

func TestBasicDuplicateFirst(t *testing.T) {
	pk := newKey(t, 56).PublicKey()
	m := []byte("same")
	if err := AggregateVerify([]*PublicKey{pk}, [][]byte{m, m}, nil, Basic); !errors.Is(err, ErrDuplicateMessage) {
		t.Errorf("duplicates with a length mismatch: %v", err)
	}
}

func TestShareLimits(t *testing.T) {
	// Two coefficients more than MaxLength allows, without making them.
	n := MaxLength/PrivateKeySize + 1
	if n > maxShares {
		t.Skip("MaxLength allows maxShares coefficients")
	}
	coeffs := make([]*PrivateKey, n)
	if _, err := ShareSecretKey(coeffs, n); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("too many coefficients: %v", err)
	}
	// Coefficients for ids near 2^31 come out in [0, r). This holds with or
	// without the reductions inside the loop (the final one suffices); those
	// only bound the cost, which no test measures.
	ids := make([]int, 64)
	for i := range ids {
		ids[i] = 1<<31 - 1 - i
	}
	for i, l := range lagrangeAtZero(ids) {
		if l.Sign() < 0 || l.Cmp(order) >= 0 {
			t.Fatalf("coefficient %d not reduced", i)
		}
	}
	// And they sum to 1 at 0, as Lagrange coefficients do.
	sum := new(big.Int)
	for _, l := range lagrangeAtZero([]int{1, 2, 3, 7}) {
		sum.Add(sum, l)
	}
	if sum.Mod(sum, order).Cmp(big.NewInt(1)) != 0 {
		t.Error("Lagrange coefficients do not sum to 1")
	}
}
