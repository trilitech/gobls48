// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
)

func newKey(t testing.TB, seed byte) *PrivateKey {
	t.Helper()
	sk, err := GenerateKeyFrom(bytes.Repeat([]byte{seed}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func TestKeyErrors(t *testing.T) {
	r := Order()
	rLE := make([]byte, PrivateKeySize)
	rBE := r.FillBytes(make([]byte, PrivateKeySize))
	for i := range rLE {
		rLE[i] = rBE[PrivateKeySize-1-i]
	}
	rMinus1 := scalarLE(new(big.Int).Sub(r, big.NewInt(1)))
	one := make([]byte, PrivateKeySize)
	one[0] = 1
	ff := bytes.Repeat([]byte{0xff}, PrivateKeySize)
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"nil", nil, ErrInvalidLength},
		{"empty", []byte{}, ErrInvalidLength},
		{"64 bytes", make([]byte, 64), ErrInvalidLength},
		{"66 bytes", make([]byte, 66), ErrInvalidLength},
		{"zero", make([]byte, PrivateKeySize), ErrInvalidSecretKey},
		{"r", rLE, ErrInvalidSecretKey},
		{"all ones", ff, ErrInvalidSecretKey},
		{"one", one, nil},
		{"r - 1", rMinus1[:], nil},
	}
	for _, c := range cases {
		sk, err := PrivateKeyFromBytes(c.in)
		if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.want)
		}
		if err == nil && !bytes.Equal(sk.Bytes(), c.in) {
			t.Errorf("%s: round trip differs", c.name)
		}
	}

	ikm32 := bytes.Repeat([]byte{7}, 32)
	if _, err := GenerateKeyFrom(ikm32[:31], nil); !errors.Is(err, ErrIKMTooShort) {
		t.Errorf("31-byte ikm: %v", err)
	}
	if _, err := GenerateKeyFrom(ikm32, make([]byte, 513)); !errors.Is(err, ErrKeyInfoTooLong) {
		t.Errorf("513-byte key_info: %v", err)
	}
	if _, err := GenerateKeyFrom(ikm32, make([]byte, 512)); err != nil {
		t.Errorf("512-byte key_info: %v", err)
	}
	a, _ := GenerateKeyFrom(ikm32, nil)
	b, _ := GenerateKeyFrom(ikm32, []byte{})
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("nil and empty key_info differ")
	}
	if _, err := GenerateKey(strings.NewReader("short")); err == nil {
		t.Error("GenerateKey with a short reader succeeded")
	}
	k1, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := GenerateKey(rand.Reader)
	if bytes.Equal(k1.Bytes(), k2.Bytes()) {
		t.Error("two random keys are equal")
	}
}

func TestSignErrors(t *testing.T) {
	sk := newKey(t, 1)
	msg := []byte("msg")
	for _, s := range []Scheme{0, 4, 7, -1} {
		if sig, err := Sign(sk, msg, s); !errors.Is(err, ErrInvalidScheme) || sig != nil {
			t.Errorf("scheme %d: %v", s, err)
		}
		if err := Verify(sk.PublicKey(), msg, G2Generator(), s); !errors.Is(err, ErrInvalidScheme) {
			t.Errorf("verify, scheme %d: %v", s, err)
		}
	}
	for _, bad := range []*PrivateKey{nil, {}, func() *PrivateKey { k := newKey(t, 2); k.Zeroize(); return k }()} {
		for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
			if sig, err := Sign(bad, msg, s); !errors.Is(err, ErrInvalidSecretKey) || sig != nil {
				t.Errorf("invalid key, %v: %v", s, err)
			}
		}
		if _, err := Prove(bad); !errors.Is(err, ErrInvalidSecretKey) {
			t.Errorf("Prove with an invalid key: %v", err)
		}
		if _, err := ProveMessage(bad, msg); !errors.Is(err, ErrInvalidSecretKey) {
			t.Errorf("ProveMessage with an invalid key: %v", err)
		}
		if !bad.PublicKey().IsIdentity() {
			t.Error("public key of an invalid key is not the identity")
		}
	}
	// The empty message is a message.
	sig, err := Sign(sk, nil, Basic)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(sk.PublicKey(), []byte{}, sig, Basic); err != nil {
		t.Errorf("empty message: %v", err)
	}
	if _, err := HashToG2(make([]byte, MaxLength+1), []byte("D")); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("long message: %v", err)
	}
	if _, err := Sign(sk, make([]byte, MaxLength+1), Basic); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("long message: %v", err)
	}
	// crypto.Signer
	var signer crypto.Signer = sk
	b, err := signer.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Sign(sk, msg, Basic)
	if !bytes.Equal(b, want.Bytes()) {
		t.Error("crypto.Signer default is not Basic")
	}
	b, _ = signer.Sign(nil, msg, Augmentation)
	want, _ = Sign(sk, msg, Augmentation)
	if !bytes.Equal(b, want.Bytes()) {
		t.Error("crypto.Signer does not honour the scheme")
	}
	if !sk.PublicKey().Equal(signer.Public()) {
		t.Error("Public differs from PublicKey")
	}
}

func TestEncodingRoundTrip(t *testing.T) {
	for i := byte(1); i < 5; i++ {
		sk := newKey(t, i)
		pk := sk.PublicKey()
		p2, err := PublicKeyFromBytes(pk.Bytes())
		if err != nil || !p2.Equal(pk) {
			t.Fatalf("public key round trip: %v", err)
		}
		sig, _ := Sign(sk, []byte{i}, Basic)
		s2, err := SignatureFromBytes(sig.Bytes())
		if err != nil || !s2.Equal(sig) {
			t.Fatalf("signature round trip: %v", err)
		}
	}
	if _, err := PublicKeyFromBytes(G2Generator().Bytes()); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("G2 bytes as a key: %v", err)
	}
	if _, err := SignatureFromBytes(G1Generator().Bytes()); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("G1 bytes as a signature: %v", err)
	}
	if !G1Identity().Equal(mustG1(t, G1Identity().Bytes())) || !G2Identity().IsIdentity() {
		t.Error("identity encodings")
	}
	// Zero values are not points.
	var z1 G1
	var z2 G2
	if _, err := G1Sum([]*G1{&z1}); !errors.Is(err, ErrBadEncoding) {
		t.Errorf("zero-value G1: %v", err)
	}
	if _, err := G2Sum([]*G2{&z2}); !errors.Is(err, ErrBadEncoding) {
		t.Errorf("zero-value G2: %v", err)
	}
	if err := Verify(&z1, nil, G2Generator(), Basic); !errors.Is(err, ErrVerify) {
		t.Errorf("zero-value key: %v", err)
	}
}

// draft-irtf-cfrg-pairing-friendly-curves, section 4.4.3, as in Octez's test.
const (
	draftG1x = "02af59b7ac340f2baf2b73df1e93f860de3f257e0e86868cf61abdbaedffb9f7544550546a9df6f9645847665d859236ebdbc57db368b11786cb74da5d3a1e6d8c3bce8732315af640"
	draftG2x = "0827d5c22fb2bdec5282624c4f4aaa2b1e5d7a9defaf47b5211cf741719728a7f9f8cfca93f29cff364a7190b7e2b0d4585479bd6aebf9fc44e56af2fc9e97c3f84e19da00fbc6ae34" +
		"0b9b7951c6061ee3f0197a498908aee660dea41b39d13852b6db908ba2c0b7a449cef11f293b13ced0fd0caa5efcf3432aad1cbe4324c22d63334b5b0e205c3354e41607e60750e057" +
		"0c96c7797eb0738603f1311e4ecda088f7b8f35dcef0977a3d1a58677bb037418181df63835d28997eb57b40b9c0b15dd7595a9f177612f097fc7960910fce3370f2004d914a3c093a" +
		"038b91c600b35913a3c598e4caa9dd63007c675d0b1642b5675ff0e7c5805386699981f9e48199d5ac10b2ef492ae589274fad55fc1889aa80c65b5f746c9d4cbb739c3a1c53f8cce5" +
		"0be2218c25ceb6185c78d8012954d4bfe8f5985ac62f3e5821b7b92a393f8be0cc218a95f63e1c776e6ec143b1b279b9468c31c5257c200ca52310b8cb4e80bc3f09a7033cbb7feafe" +
		"01fccc70198f1334e1b2ea1853ad83bc73a8a6ca9ae237ca7a6d6957ccbab5ab6860161c1dbd19242ffae766f0d2a6d55f028cbdfbb879d5fea8ef4cded6b3f0b46488156ca55a3e6a" +
		"07c4973ece2258512069b0e86abc07e8b22bb6d980e1623e9526f6da12307f4e1c3943a00abfedf16214a76affa62504f0c3c7630d979630ffd75556a01afa143f1669b36676b47c57" +
		"05d615d9a7871e4a38237fa45a2775debabbefc70344dbccb7de64db3a2ef156c46ff79baad1a8c42281a63ca0612f400503004d80491f510317b79766322154dec34fd0b4ace8bfab"
)

func TestGenerators(t *testing.T) {
	strip := func(b []byte) string { b[0] &= 0x1f; return hex.EncodeToString(b) }
	if got := strip(G1Generator().Bytes()); got != draftG1x {
		t.Errorf("G1 generator x = %s", got)
	}
	if got := strip(G2Generator().Bytes()); got != draftG2x {
		t.Errorf("G2 generator x = %s", got)
	}
	// r = u^16 - u^8 + 1, u = -1 + 2^7 - 2^10 - 2^30 - 2^32.
	u := big.NewInt(-1)
	for _, e := range []struct {
		sign int64
		exp  uint
	}{{1, 7}, {-1, 10}, {-1, 30}, {-1, 32}} {
		u.Add(u, new(big.Int).Mul(big.NewInt(e.sign), new(big.Int).Lsh(big.NewInt(1), e.exp)))
	}
	r := new(big.Int).Exp(u, big.NewInt(16), nil)
	r.Sub(r, new(big.Int).Exp(u, big.NewInt(8), nil)).Add(r, big.NewInt(1))
	if Order().Cmp(r) != 0 || Order().BitLen() != 518 {
		t.Errorf("order = %v", Order())
	}
}

func TestPairing(t *testing.T) {
	a, b := big.NewInt(1234567), big.NewInt(7654321)
	aP, _ := G1Mul(G1Generator(), a)
	bQ, _ := G2Mul(G2Generator(), b)
	ab := new(big.Int).Mul(a, b)
	mabP, _ := G1Mul(G1Generator(), new(big.Int).Neg(ab))
	ok, err := PairingCheck([]*G1{aP, mabP}, []*G2{bQ, G2Generator()})
	if err != nil || !ok {
		t.Errorf("e(aP, bQ) e(-abP, Q) = 1: %v %v", ok, err)
	}
	ok, err = PairingCheck([]*G1{aP, aP}, []*G2{bQ, G2Generator()})
	if err != nil || ok {
		t.Errorf("changed factor: %v %v", ok, err)
	}
	if ok, err := PairingCheck(nil, nil); !ok || err != nil {
		t.Errorf("empty product: %v %v", ok, err)
	}
	if ok, _ := PairingCheck([]*G1{G1Identity()}, []*G2{G2Generator()}); !ok {
		t.Error("identity pair is not skipped")
	}
	if _, err := PairingCheck([]*G1{aP}, nil); !errors.Is(err, ErrLengthMismatch) {
		t.Errorf("length mismatch: %v", err)
	}
	var z G1
	if _, err := PairingCheck([]*G1{&z}, []*G2{G2Generator()}); !errors.Is(err, ErrBadEncoding) {
		t.Errorf("zero-value point: %v", err)
	}
	for _, dst := range [][]byte{nil, {}, make([]byte, 256)} {
		if _, err := HashToG2([]byte("m"), dst); !errors.Is(err, ErrInvalidDST) {
			t.Errorf("dst of %d bytes: %v", len(dst), err)
		}
	}
	if _, err := HashToG2(nil, make([]byte, 255)); err != nil {
		t.Errorf("dst of 255 bytes: %v", err)
	}
}

func TestGroupLaws(t *testing.T) {
	g1, g2 := G1Generator(), G2Generator()
	r := Order()
	check := func(name string, got, want []byte) {
		t.Helper()
		if !bytes.Equal(got, want) {
			t.Errorf("%s", name)
		}
	}
	rg1, _ := G1Mul(g1, r)
	rg2, _ := G2Mul(g2, r)
	check("r G1 = 0", rg1.Bytes(), G1Identity().Bytes())
	check("r G2 = 0", rg2.Bytes(), G2Identity().Bytes())
	s1, _ := G1Sum([]*G1{g1, G1Identity()})
	check("G1 + 0 = G1", s1.Bytes(), g1.Bytes())
	twoG2, _ := G2Mul(g2, big.NewInt(2))
	sum2, _ := G2Sum([]*G2{g2, g2})
	check("2 G2 = G2 + G2", twoG2.Bytes(), sum2.Bytes())
	a, b := big.NewInt(98765), big.NewInt(-4321)
	aG, _ := G1Mul(g1, a)
	bG, _ := G1Mul(g1, b)
	sum, _ := G1Sum([]*G1{aG, bG})
	abG, _ := G1Mul(g1, new(big.Int).Add(a, b))
	check("aG + bG = (a + b)G", sum.Bytes(), abG.Bytes())
	minus, _ := G1Mul(aG, big.NewInt(-1))
	zero, _ := G1Sum([]*G1{aG, minus})
	check("aG - aG = 0", zero.Bytes(), G1Identity().Bytes())
	e, _ := G1Sum(nil)
	check("empty G1 sum", e.Bytes(), G1Identity().Bytes())
	e2, _ := G2Sum(nil)
	check("empty G2 sum", e2.Bytes(), G2Identity().Bytes())
}

func TestThreshold(t *testing.T) {
	coeffs := []*PrivateKey{newKey(t, 10), newKey(t, 11), newKey(t, 12)}
	shares, err := ShareSecretKey(coeffs, 5)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("threshold")
	direct, _ := Sign(coeffs[0], msg, Basic)
	sigShares := make([]SignatureShare, len(shares))
	for i, s := range shares {
		sig, err := Sign(s.Key, msg, Basic)
		if err != nil {
			t.Fatal(err)
		}
		sigShares[i] = SignatureShare{ID: s.ID, Signature: sig}
	}
	for _, pick := range [][]int{{0, 1, 2}, {0, 2, 4}, {4, 3, 1}, {0, 1, 2, 3, 4}} {
		var sel []SignatureShare
		for _, i := range pick {
			sel = append(sel, sigShares[i])
		}
		sig, err := ThresholdSignature(sel)
		if err != nil {
			t.Fatal(err)
		}
		if !sig.Equal(direct) {
			t.Errorf("shares %v: not the direct signature", pick)
		}
		if err := Verify(coeffs[0].PublicKey(), msg, sig, Basic); err != nil {
			t.Errorf("shares %v: %v", pick, err)
		}
	}
	// Too few shares: a signature that does not verify.
	sig, err := ThresholdSignature(sigShares[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(coeffs[0].PublicKey(), msg, sig, Basic); !errors.Is(err, ErrVerify) {
		t.Errorf("2 of 3: %v", err)
	}
	bad := [][]SignatureShare{
		nil,
		sigShares[:1],
		{sigShares[0], sigShares[0]},
		{{ID: 0, Signature: direct}, sigShares[1]},
		{{ID: -3, Signature: direct}, sigShares[1]},
		{{ID: 1 << 31, Signature: direct}, sigShares[1]},
	}
	for i, b := range bad {
		if _, err := ThresholdSignature(b); !errors.Is(err, ErrInvalidShares) {
			t.Errorf("bad shares %d: %v", i, err)
		}
	}
	for _, c := range []struct {
		coeffs []*PrivateKey
		n      int
	}{{coeffs[:1], 5}, {coeffs, 2}, {coeffs, maxShares + 1}, {nil, 3}} {
		if _, err := ShareSecretKey(c.coeffs, c.n); !errors.Is(err, ErrInvalidThreshold) {
			t.Errorf("ShareSecretKey(%d coeffs, %d): %v", len(c.coeffs), c.n, err)
		}
	}
	z := newKey(t, 13)
	z.Zeroize()
	if _, err := ShareSecretKey([]*PrivateKey{coeffs[0], z}, 3); !errors.Is(err, ErrInvalidSecretKey) {
		t.Errorf("zeroized coefficient: %v", err)
	}
}

func TestWeighted(t *testing.T) {
	var sks []*PrivateKey
	var pks []*PublicKey
	var sigs []*Signature
	msg := []byte("weighted")
	for i := byte(20); i < 23; i++ {
		sk := newKey(t, i)
		sig, _ := Sign(sk, msg, ProofOfPossession)
		sks, pks, sigs = append(sks, sk), append(pks, sk.PublicKey()), append(sigs, sig)
	}
	r := Order()
	weights := []*big.Int{big.NewInt(-1), new(big.Int).Add(r, big.NewInt(2)), big.NewInt(3)}
	aggSig, err := AggregateSignaturesWeighted(sigs, weights)
	if err != nil {
		t.Fatal(err)
	}
	aggPk, err := AggregatePublicKeysWeighted(pks, weights)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(aggPk, msg, aggSig, ProofOfPossession); err != nil {
		t.Errorf("weighted aggregate: %v", err)
	}
	// Reduced weights give the same result.
	reduced := []*big.Int{new(big.Int).Sub(r, big.NewInt(1)), big.NewInt(2), big.NewInt(3)}
	s2, _ := AggregateSignaturesWeighted(sigs, reduced)
	if !s2.Equal(aggSig) {
		t.Error("weights are not reduced modulo r")
	}
	// A weight of 0 (or r) drops the term.
	zw := []*big.Int{new(big.Int).Set(r), big.NewInt(1), big.NewInt(1)}
	s3, _ := AggregateSignaturesWeighted(sigs, zw)
	s4, _ := AggregateSignatures(sigs[1:])
	if !s3.Equal(s4) {
		t.Error("a zero weight does not drop the term")
	}
	if _, err := AggregateSignaturesWeighted(sigs, weights[:2]); !errors.Is(err, ErrLengthMismatch) {
		t.Errorf("length mismatch: %v", err)
	}
	if _, err := AggregatePublicKeysWeighted(nil, nil); !errors.Is(err, ErrEmptyInput) {
		t.Errorf("empty: %v", err)
	}
	if _, err := AggregatePublicKeysWeighted(pks, []*big.Int{nil, nil, nil}); err == nil {
		t.Error("nil weight accepted")
	}
}

func TestZeroize(t *testing.T) {
	sk := newKey(t, 30)
	cp := *sk
	sk.Zeroize()
	if !bytes.Equal(cp.Bytes(), make([]byte, PrivateKeySize)) {
		t.Error("a copy of the key still holds the scalar")
	}
	if _, err := Sign(&cp, nil, Basic); !errors.Is(err, ErrInvalidSecretKey) {
		t.Errorf("signing with a zeroized copy: %v", err)
	}
}

// TestConcurrent signs and verifies from several goroutines; run it with
// -race to check the Go side.
func TestConcurrent(t *testing.T) {
	sk := newKey(t, 40)
	pk := sk.PublicKey()
	var wg sync.WaitGroup
	errs := make(chan error, 8*4)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 4 {
				msg := []byte{byte(g), byte(i)}
				for _, s := range []Scheme{Basic, Augmentation, ProofOfPossession} {
					sig, err := Sign(sk, msg, s)
					if err == nil {
						err = Verify(pk, msg, sig, s)
					}
					if err != nil {
						errs <- err
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
