// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"crypto"
	"fmt"
	"runtime"

	"github.com/trilitech/gobls48/internal/core"
)

// Scheme is one of the three signature schemes of
// draft-irtf-cfrg-bls-signature-05. Its zero value is invalid.
type Scheme int

const (
	// Basic signs the message alone. Aggregate verification requires
	// distinct messages.
	Basic Scheme = iota + 1
	// Augmentation signs the public key followed by the message.
	Augmentation
	// ProofOfPossession signs the message alone, for keys whose proof of
	// possession has been checked (see Prove and VerifyProof).
	ProofOfPossession
)

// Domain separation tags of the ciphersuite.
const (
	dstBasic = "BLS_SIG_BLS48581G2_XMD:SHA-512_SVDW_RO_NUL_"
	dstAug   = "BLS_SIG_BLS48581G2_XMD:SHA-512_SVDW_RO_AUG_"
	dstPop   = "BLS_SIG_BLS48581G2_XMD:SHA-512_SVDW_RO_POP_"
	// dstProof is the tag of proofs of possession.
	dstProof = "BLS_POP_BLS48581G2_XMD:SHA-512_SVDW_RO_POP_"
)

// DST returns the domain separation tag of the scheme's signatures, or nil
// for an invalid scheme.
func (s Scheme) DST() []byte {
	switch s {
	case Basic:
		return []byte(dstBasic)
	case Augmentation:
		return []byte(dstAug)
	case ProofOfPossession:
		return []byte(dstPop)
	}
	return nil
}

// ProofDST returns the domain separation tag of proofs of possession.
func ProofDST() []byte { return []byte(dstProof) }

func (s Scheme) String() string {
	switch s {
	case Basic:
		return "Basic"
	case Augmentation:
		return "Augmentation"
	case ProofOfPossession:
		return "ProofOfPossession"
	}
	return fmt.Sprintf("Scheme(%d)", int(s))
}

// HashFunc implements crypto.SignerOpts: BLS hashes the message itself.
func (s Scheme) HashFunc() crypto.Hash { return 0 }

// hashRaw hashes msg to G2, in the internal raw form. A message that hashes
// to the identity gets the raw form the C side refuses to sign or verify.
func hashRaw(msg []byte, dst string) (*[core.G2RawBytes]byte, error) {
	if len(msg) > MaxLength {
		return nil, ErrInvalidLength
	}
	h := new([core.G2RawBytes]byte)
	if rc := core.HashToG2Raw(h, msg, []byte(dst)); rc != core.OK {
		return nil, statusError(rc)
	}
	return h, nil
}

// coreSign is CoreSign: sk * H(msg).
func coreSign(priv *PrivateKey, msg []byte, dst string) (*Signature, error) {
	if !priv.valid() {
		return nil, ErrInvalidSecretKey
	}
	h, err := hashRaw(msg, dst)
	if err != nil {
		return nil, err
	}
	sig := new(G2)
	rc := core.Sign(&sig.b, priv.scalar(), h)
	runtime.KeepAlive(priv)
	if rc != core.OK {
		return nil, ErrHashToIdentity
	}
	return sig, nil
}

// augment returns pk || msg.
func augment(pk *PublicKey, msg []byte) ([]byte, error) {
	if len(msg) > MaxLength-core.G1Bytes {
		return nil, ErrInvalidLength
	}
	m := make([]byte, 0, core.G1Bytes+len(msg))
	return append(append(m, pk.b[:]...), msg...), nil
}

// Sign signs msg with the given scheme (Sign of the draft, with the scheme's
// tag; Augmentation signs pk || msg). It returns ErrInvalidScheme for an
// invalid scheme, ErrInvalidSecretKey for a zero or zeroized key, and
// ErrInvalidLength for a message longer than MaxLength (MaxLength - 73 with
// Augmentation).
func Sign(priv *PrivateKey, msg []byte, scheme Scheme) (*Signature, error) {
	switch scheme {
	case Basic:
		return coreSign(priv, msg, dstBasic)
	case Augmentation:
		if !priv.valid() {
			return nil, ErrInvalidSecretKey
		}
		m, err := augment(priv.PublicKey(), msg)
		if err != nil {
			return nil, err
		}
		return coreSign(priv, m, dstAug)
	case ProofOfPossession:
		return coreSign(priv, msg, dstPop)
	}
	return nil, ErrInvalidScheme
}

// Prove returns the proof of possession of priv: a signature of its public
// key bytes with the proof tag (PopProve of the draft).
func Prove(priv *PrivateKey) (*Signature, error) {
	if !priv.valid() {
		return nil, ErrInvalidSecretKey
	}
	return coreSign(priv, priv.PublicKey().b[:], dstProof)
}

// ProveMessage returns a proof of possession over msg instead of the public
// key, with the proof tag. This extends the draft, which proves possession
// over the public key only. FastAggregateVerify does not
// accept such proofs: it checks proofs over the public keys.
func ProveMessage(priv *PrivateKey, msg []byte) (*Signature, error) {
	return coreSign(priv, msg, dstProof)
}

// coreAggregateVerify is CoreAggregateVerify: e(G1, sig) = prod e(pk_i,
// H(msg_i)), every key in G1 and not the identity, sig in G2.
func coreAggregateVerify(pubs []*PublicKey, msgs [][]byte, sig *Signature, dst string) error {
	return aggregateVerifyHashes(pubs, msgs, sig, dst, false)
}

// aggregateVerifyHashes is coreAggregateVerify. With aug, it hashes
// pubs[i] || msgs[i] instead of msgs[i], building one such buffer at a time.
func aggregateVerifyHashes(pubs []*PublicKey, msgs [][]byte, sig *Signature, dst string, aug bool) error {
	n := len(pubs)
	if n == 0 {
		return ErrEmptyInput
	}
	if len(msgs) != n {
		return ErrLengthMismatch
	}
	if sig == nil {
		return ErrVerify
	}
	if err := checkCount(n, core.G2RawBytes); err != nil {
		return err
	}
	pks := make([]byte, n*core.G1Bytes)
	hs := make([]byte, n*core.G2RawBytes)
	for i, pk := range pubs {
		if pk == nil {
			return ErrVerify
		}
		copy(pks[i*core.G1Bytes:], pk.b[:])
		m := msgs[i]
		if aug {
			var err error
			if m, err = augment(pk, m); err != nil {
				return err
			}
		}
		h, err := hashRaw(m, dst)
		if err != nil {
			return err
		}
		copy(hs[i*core.G2RawBytes:], h[:])
	}
	switch rc := core.CoreAggregateVerify(pks, hs, n, &sig.b); rc {
	case core.OK:
		return nil
	case core.Fail:
		return ErrVerify
	default:
		return statusError(rc)
	}
}

// Verify checks a signature of msg under pub with the given scheme (Verify
// of the draft). It returns nil if the signature verifies,
// ErrVerify if not (in particular for the identity as public key), and
// ErrInvalidScheme for an invalid scheme.
//
// With ProofOfPossession, Verify does not check a proof of possession: the
// caller must have checked one for pub, with VerifyProof.
func Verify(pub *PublicKey, msg []byte, sig *Signature, scheme Scheme) error {
	// As AggregateVerify, so that a single pair gives the same result: an
	// over-long message is refused before the key and signature checks.
	limit := MaxLength
	switch scheme {
	case Basic, ProofOfPossession:
	case Augmentation:
		limit = MaxLength - core.G1Bytes
	default:
		return ErrInvalidScheme
	}
	if len(msg) > limit {
		return ErrInvalidLength
	}
	switch scheme {
	case Basic:
		return coreAggregateVerify([]*PublicKey{pub}, [][]byte{msg}, sig, dstBasic)
	case Augmentation:
		if pub == nil {
			return ErrVerify
		}
		m, err := augment(pub, msg)
		if err != nil {
			return err
		}
		return coreAggregateVerify([]*PublicKey{pub}, [][]byte{m}, sig, dstAug)
	case ProofOfPossession:
		return coreAggregateVerify([]*PublicKey{pub}, [][]byte{msg}, sig, dstPop)
	}
	return ErrInvalidScheme
}

// VerifyProof checks a proof of possession made by Prove (PopVerify of the
// draft).
func VerifyProof(pub *PublicKey, proof *Signature) error {
	if pub == nil {
		return ErrVerify
	}
	return coreAggregateVerify([]*PublicKey{pub}, [][]byte{pub.b[:]}, proof, dstProof)
}

// VerifyProofMessage checks a proof of possession made by ProveMessage.
func VerifyProofMessage(pub *PublicKey, msg []byte, proof *Signature) error {
	return coreAggregateVerify([]*PublicKey{pub}, [][]byte{msg}, proof, dstProof)
}
