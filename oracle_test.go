// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bytes"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
)

// Differential tests against Octez's own library: testdata/oracle is written
// by tools/octez-oracle, which runs Octez's octez-libs.bls48-581-signature.

func hexList(t testing.TB, s string) [][]byte {
	t.Helper()
	if s == "-" {
		return nil
	}
	var out [][]byte
	for _, f := range strings.Split(s, ",") {
		out = append(out, unhex(t, f))
	}
	return out
}

func intList(t testing.TB, s string) []*big.Int {
	t.Helper()
	var out []*big.Int
	for _, f := range strings.Split(s, ",") {
		z, ok := new(big.Int).SetString(f, 10)
		if !ok {
			t.Fatalf("bad integer %q", f)
		}
		out = append(out, z)
	}
	return out
}

func mustG1(t testing.TB, b []byte) *G1 {
	t.Helper()
	p, err := G1FromBytes(b)
	if err != nil {
		t.Fatalf("G1 %x: %v", b, err)
	}
	return p
}

func mustG2(t testing.TB, b []byte) *G2 {
	t.Helper()
	p, err := G2FromBytes(b)
	if err != nil {
		t.Fatalf("G2 %x: %v", b, err)
	}
	return p
}

func g1s(t testing.TB, l [][]byte) []*G1 {
	out := make([]*G1, len(l))
	for i, b := range l {
		out[i] = mustG1(t, b)
	}
	return out
}

func g2s(t testing.TB, l [][]byte) []*G2 {
	out := make([]*G2, len(l))
	for i, b := range l {
		out[i] = mustG2(t, b)
	}
	return out
}

// TestEncodingOracle checks that decoding accepts and refuses exactly what
// Octez does, with the matching error.
func TestEncodingOracle(t *testing.T) {
	want := map[string]error{"ok": nil, "bad_encoding": ErrBadEncoding, "not_in_subgroup": ErrNotInSubgroup}
	seen := map[string]bool{}
	for i, v := range readVectors(t, "oracle/encoding.txt") {
		b := unhex(t, v[1])
		w, ok := want[v[2]]
		if !ok {
			t.Fatalf("record %d: unknown status %q", i, v[2])
		}
		var err error
		var enc []byte
		switch v[0] {
		case "g1":
			var p *G1
			if p, err = G1FromBytes(b); err == nil {
				enc = p.Bytes()
			}
		case "g2":
			var p *G2
			if p, err = G2FromBytes(b); err == nil {
				enc = p.Bytes()
			}
		}
		if !errors.Is(err, w) || (w == nil) != (err == nil) {
			t.Errorf("record %d (%s %x): error %v, want %v", i, v[0], b, err, w)
		}
		if err == nil && !bytes.Equal(enc, b) {
			t.Errorf("record %d: re-encoding differs", i)
		}
		seen[v[0]+" "+v[2]] = true
	}
	for _, k := range []string{"g1 ok", "g1 bad_encoding", "g1 not_in_subgroup", "g2 ok", "g2 bad_encoding", "g2 not_in_subgroup"} {
		if !seen[k] {
			t.Errorf("no %s record", k)
		}
	}
}

func schemeOf(t testing.TB, s string) Scheme {
	switch s {
	case "NUL":
		return Basic
	case "AUG":
		return Augmentation
	case "POP":
		return ProofOfPossession
	}
	t.Fatalf("unknown scheme %q", s)
	return 0
}

// TestOracleOps replays the operations of testdata/oracle/ops.txt.
func TestOracleOps(t *testing.T) {
	keys := map[string]*PrivateKey{}
	counts := map[string]int{}
	for i, v := range readVectors(t, "oracle/ops.txt") {
		counts[v[0]]++
		switch v[0] {
		case "key":
			sk, err := PrivateKeyFromBytes(unhex(t, v[2]))
			if err != nil {
				t.Fatal(err)
			}
			keys[v[1]] = sk
			if !bytes.Equal(sk.PublicKey().Bytes(), unhex(t, v[3])) {
				t.Errorf("record %d: public key of key %s differs", i, v[1])
			}
			ikm := bytes.Repeat([]byte{byte(mustAtoi(t, v[1]))}, 32)
			if k2, err := GenerateKeyFrom(ikm, nil); err != nil || !bytes.Equal(k2.Bytes(), sk.Bytes()) {
				t.Errorf("record %d: KeyGen of key %s differs", i, v[1])
			}
		case "order":
			if Order().String() != v[1] {
				t.Errorf("order = %v, want %s", Order(), v[1])
			}
		case "generators":
			if !bytes.Equal(G1Generator().Bytes(), unhex(t, v[1])) || !bytes.Equal(G2Generator().Bytes(), unhex(t, v[2])) {
				t.Errorf("generators differ")
			}
		case "sign":
			sig, err := Sign(keys[v[2]], unhex(t, v[3]), schemeOf(t, v[1]))
			if err != nil || !bytes.Equal(sig.Bytes(), unhex(t, v[4])) {
				t.Errorf("record %d: %s signature by key %s differs (%v)", i, v[1], v[2], err)
			}
		case "prove":
			sig, err := Prove(keys[v[1]])
			if err != nil || !bytes.Equal(sig.Bytes(), unhex(t, v[2])) {
				t.Errorf("record %d: proof of key %s differs (%v)", i, v[1], err)
			}
			if err := VerifyProof(keys[v[1]].PublicKey(), mustG2(t, unhex(t, v[2]))); err != nil {
				t.Errorf("record %d: VerifyProof: %v", i, err)
			}
		case "prove_msg":
			msg := unhex(t, v[2])
			sig, err := ProveMessage(keys[v[1]], msg)
			if err != nil || !bytes.Equal(sig.Bytes(), unhex(t, v[3])) {
				t.Errorf("record %d: proof over message by key %s differs (%v)", i, v[1], err)
			}
			if err := VerifyProofMessage(keys[v[1]].PublicKey(), msg, mustG2(t, unhex(t, v[3]))); err != nil {
				t.Errorf("record %d: VerifyProofMessage: %v", i, err)
			}
		case "agg_sig":
			in := g2s(t, hexList(t, v[1]))
			got, err := AggregateSignatures(in)
			if len(in) == 0 {
				// Documented divergence: Octez returns the identity, the
				// scheme level refuses empty input; G2Sum gives the identity.
				sum, _ := G2Sum(nil)
				if !errors.Is(err, ErrEmptyInput) || !bytes.Equal(sum.Bytes(), unhex(t, v[2])) {
					t.Errorf("record %d: empty aggregate: %v", i, err)
				}
				break
			}
			checkOptional(t, i, v[2], err, func() []byte { return got.Bytes() }, nil)
		case "agg_pk":
			in := g1s(t, hexList(t, v[1]))
			got, err := AggregatePublicKeys(in)
			if len(in) == 0 {
				sum, _ := G1Sum(nil)
				if !errors.Is(err, ErrEmptyInput) || !bytes.Equal(sum.Bytes(), unhex(t, v[2])) {
					t.Errorf("record %d: empty aggregate: %v", i, err)
				}
				break
			}
			checkOptional(t, i, v[2], err, func() []byte { return got.Bytes() }, nil)
		case "agg_sig_w":
			got, err := AggregateSignaturesWeighted(g2s(t, hexList(t, v[2])), intList(t, v[1]))
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "agg_pk_w":
			got, err := AggregatePublicKeysWeighted(g1s(t, hexList(t, v[2])), intList(t, v[1]))
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "share":
			var coeffs []*PrivateKey
			for _, b := range hexList(t, v[1]) {
				k, err := PrivateKeyFromBytes(b)
				if err != nil {
					t.Fatal(err)
				}
				coeffs = append(coeffs, k)
			}
			shares, err := ShareSecretKey(coeffs, mustAtoi(t, v[2]))
			if err != nil {
				t.Fatalf("record %d: %v", i, err)
			}
			want := strings.Split(v[3], ",")
			if len(shares) != len(want) {
				t.Fatalf("record %d: %d shares, want %d", i, len(shares), len(want))
			}
			for j, s := range shares {
				id, key, _ := strings.Cut(want[j], ":")
				if strconv.Itoa(s.ID) != id || !bytes.Equal(s.Key.Bytes(), unhex(t, key)) {
					t.Errorf("record %d: share %d differs", i, j)
				}
			}
		case "threshold":
			var shares []SignatureShare
			for _, f := range strings.Split(v[1], ",") {
				id, sig, _ := strings.Cut(f, ":")
				shares = append(shares, SignatureShare{ID: mustAtoi(t, id), Signature: mustG2(t, unhex(t, sig))})
			}
			got, err := ThresholdSignature(shares)
			checkOptional(t, i, v[2], err, func() []byte { return got.Bytes() }, ErrInvalidShares)
		case "threshold_pk":
			// The constant term's public key, for the threshold records.
		case "aggregate_verify":
			pubs, msgs := g1s(t, hexList(t, v[2])), hexList(t, v[3])
			if msgs == nil {
				msgs = [][]byte{{}}
			}
			sig := mustG2(t, unhex(t, v[4]))
			var err error
			if len(pubs) == 1 {
				err = Verify(pubs[0], msgs[0], sig, schemeOf(t, v[1]))
			} else {
				err = AggregateVerify(pubs, msgs, sig, schemeOf(t, v[1]))
			}
			checkBool(t, i, v[5], err)
		case "pop_verify":
			err := VerifyProof(mustG1(t, unhex(t, v[1])), mustG2(t, unhex(t, v[2])))
			checkBool(t, i, v[3], err)
		case "fast_aggregate_verify":
			err := FastAggregateVerify(g1s(t, hexList(t, v[1])), g2s(t, hexList(t, v[2])), unhex(t, v[3]), mustG2(t, unhex(t, v[4])))
			checkBool(t, i, v[5], err)
		case "g1_mul":
			k, _ := new(big.Int).SetString(v[2], 10)
			got, err := G1Mul(mustG1(t, unhex(t, v[1])), k)
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "g2_mul":
			k, _ := new(big.Int).SetString(v[2], 10)
			got, err := G2Mul(mustG2(t, unhex(t, v[1])), k)
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "g1_add":
			got, err := G1Sum([]*G1{mustG1(t, unhex(t, v[1])), mustG1(t, unhex(t, v[2]))})
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "g2_add":
			got, err := G2Sum([]*G2{mustG2(t, unhex(t, v[1])), mustG2(t, unhex(t, v[2]))})
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		case "pairing_check":
			ok, err := PairingCheck(g1s(t, hexList(t, v[1])), g2s(t, hexList(t, v[2])))
			if err != nil || strconv.FormatBool(ok) != v[3] {
				t.Errorf("record %d: pairing check = %v (%v), want %s", i, ok, err, v[3])
			}
		case "hash_to_g2":
			got, err := HashToG2(unhex(t, v[2]), unhex(t, v[1]))
			checkOptional(t, i, v[3], err, func() []byte { return got.Bytes() }, nil)
		default:
			t.Fatalf("record %d: unknown operation %q", i, v[0])
		}
	}
	for _, op := range []string{"key", "sign", "agg_sig_w", "share", "threshold", "aggregate_verify", "fast_aggregate_verify", "pairing_check"} {
		if counts[op] == 0 {
			t.Errorf("no %s record", op)
		}
	}
}

func mustAtoi(t testing.TB, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// checkOptional compares a result with an oracle field: hex bytes, or
// "none" when Octez returns None, in which case the error must be noneErr
// (any error if noneErr is nil).
func checkOptional(t *testing.T, i int, want string, err error, got func() []byte, noneErr error) {
	t.Helper()
	if want == "none" {
		if err == nil {
			t.Errorf("record %d: got %x, Octez returns None", i, got())
		} else if noneErr != nil && !errors.Is(err, noneErr) {
			t.Errorf("record %d: error %v, want %v", i, err, noneErr)
		}
		return
	}
	if err != nil {
		t.Errorf("record %d: %v", i, err)
		return
	}
	if !bytes.Equal(got(), unhex(t, want)) {
		t.Errorf("record %d: result %x, want %s", i, got(), want)
	}
}

// checkBool compares a verification result with an oracle boolean.
func checkBool(t *testing.T, i int, want string, err error) {
	t.Helper()
	switch want {
	case "true":
		if err != nil {
			t.Errorf("record %d: %v, Octez verifies", i, err)
		}
	case "false":
		if !errors.Is(err, ErrVerify) {
			t.Errorf("record %d: %v, want ErrVerify", i, err)
		}
	default:
		t.Fatalf("record %d: bad boolean %q", i, want)
	}
}
