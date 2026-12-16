// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/trilitech/gobls48/internal/core"
)

// readVectors reads a vector file of testdata: one record per line, fields
// separated by spaces, "-" for an empty field, '#' for comments.
func readVectors(t testing.TB, name string) [][]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][]string
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		out = append(out, strings.Fields(line))
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s: no vector", name)
	}
	return out
}

// unhex decodes a hex field; "-" is the empty string.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	if s == "-" {
		return []byte{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// unhex2 decodes a field holding the hex of ASCII hex.
func unhex2(t testing.TB, s string) []byte {
	t.Helper()
	return unhex(t, string(unhex(t, s)))
}

func TestVectorsKeygen(t *testing.T) {
	for i, v := range readVectors(t, "octez/keygen.txt") {
		ikm, info, wantSk, wantPk := unhex(t, v[0]), unhex(t, v[1]), unhex(t, v[2]), unhex(t, v[3])
		sk, err := GenerateKeyFrom(ikm, info)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if got := sk.Bytes(); !bytes.Equal(got, wantSk) {
			t.Errorf("vector %d: sk = %x, want %x", i, got, wantSk)
		}
		if got := sk.PublicKey().Bytes(); !bytes.Equal(got, wantPk) {
			t.Errorf("vector %d: pk = %x, want %x", i, got, wantPk)
		}
		if _, err := PublicKeyFromBytes(wantPk); err != nil {
			t.Errorf("vector %d: pk does not decode: %v", i, err)
		}
		sk2, err := PrivateKeyFromBytes(wantSk)
		if err != nil || !bytes.Equal(sk2.Bytes(), wantSk) {
			t.Errorf("vector %d: sk round trip: %v", i, err)
		}
	}
}

func kat(t *testing.T) map[string][]byte {
	m := map[string][]byte{}
	for _, v := range readVectors(t, "octez/kat.txt") {
		switch v[0] {
		case "kat_sk", "kat_pk", "kat_sig", "kat_h2c":
			m[v[0]] = unhex2(t, v[1])
		default:
			m[v[0]] = unhex(t, v[1])
		}
	}
	return m
}

func TestKAT(t *testing.T) {
	k := kat(t)
	sk, err := GenerateKeyFrom(k["kat_ikm"], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.Bytes(), k["kat_sk"]) {
		t.Errorf("KeyGen = %x, want %x", sk.Bytes(), k["kat_sk"])
	}
	pk := sk.PublicKey()
	if !bytes.Equal(pk.Bytes(), k["kat_pk"]) {
		t.Errorf("public key = %x, want %x", pk.Bytes(), k["kat_pk"])
	}
	msg := []byte("abc")
	sig, err := Sign(sk, msg, Basic)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig.Bytes(), k["kat_sig"]) {
		t.Errorf("Basic signature = %x, want %x", sig.Bytes(), k["kat_sig"])
	}
	h, err := HashToG2(msg, k["kat_h2c_dst"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Bytes(), k["kat_h2c"]) {
		t.Errorf("hash to G2 = %x, want %x", h.Bytes(), k["kat_h2c"])
	}
	if err := Verify(pk, msg, sig, Basic); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestVectorsSignatures(t *testing.T) {
	seen := map[string]bool{}
	for i, v := range readVectors(t, "octez/signatures.txt") {
		scheme := string(unhex(t, v[0]))
		sk, err := PrivateKeyFromBytes(unhex(t, v[1]))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		msg, want := unhex(t, v[2]), unhex(t, v[3])
		pk := sk.PublicKey()
		var sig *Signature
		switch scheme {
		case "NUL":
			sig, err = Sign(sk, msg, Basic)
		case "AUG":
			sig, err = Sign(sk, msg, Augmentation)
		case "POP":
			sig, err = Sign(sk, msg, ProofOfPossession)
		case "POP_PROOF":
			// The proof is over the public key: Octez's test ignores msg.
			sig, err = Prove(sk)
		default:
			t.Fatalf("vector %d: unknown scheme %q", i, scheme)
		}
		if err != nil {
			t.Fatalf("vector %d (%s): %v", i, scheme, err)
		}
		if !bytes.Equal(sig.Bytes(), want) {
			t.Errorf("vector %d (%s): signature = %x, want %x", i, scheme, sig.Bytes(), want)
		}
		parsed, err := SignatureFromBytes(want)
		if err != nil {
			t.Fatalf("vector %d (%s): signature does not decode: %v", i, scheme, err)
		}
		switch scheme {
		case "NUL":
			err = Verify(pk, msg, parsed, Basic)
		case "AUG":
			err = Verify(pk, msg, parsed, Augmentation)
		case "POP":
			err = Verify(pk, msg, parsed, ProofOfPossession)
		case "POP_PROOF":
			err = VerifyProof(pk, parsed)
		}
		if err != nil {
			t.Errorf("vector %d (%s): verify: %v", i, scheme, err)
		}
		seen[scheme] = true
	}
	for _, s := range []string{"NUL", "AUG", "POP", "POP_PROOF"} {
		if !seen[s] {
			t.Errorf("no %s vector", s)
		}
	}
}

func TestVectorsHashToG2(t *testing.T) {
	for i, v := range readVectors(t, "octez/hash_to_g2.txt") {
		dst, msg, want := unhex(t, v[0]), unhex(t, v[1]), unhex(t, v[2])
		h, err := HashToG2(msg, dst)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if !bytes.Equal(h.Bytes(), want) {
			t.Errorf("vector %d: hash = %x, want %x", i, h.Bytes(), want)
		}
	}
}

// TestXMD checks expand_message_xmd(SHA-512) against RFC 9380, appendix K.3.
func TestXMD(t *testing.T) {
	dst := []byte("QUUX-V01-CS02-with-expander-SHA512-256")
	for i, v := range readVectors(t, "octez/expand_message_xmd_sha512.txt") {
		msg := unhex(t, v[0])
		n, err := strconv.Atoi(v[1])
		if err != nil {
			t.Fatal(err)
		}
		want := unhex2(t, v[2])
		out := make([]byte, n)
		if rc := core.ExpandMessageXMD(out, msg, dst); rc != core.OK {
			t.Fatalf("vector %d: status %d", i, rc)
		}
		if !bytes.Equal(out, want) {
			t.Errorf("vector %d: %x, want %x", i, out, want)
		}
	}
	for _, n := range []int{0, 255*64 + 1} {
		if rc := core.ExpandMessageXMD(make([]byte, n), nil, dst); rc != core.Invalid {
			t.Errorf("length %d: status %d, want Invalid", n, rc)
		}
	}
}
