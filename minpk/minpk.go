// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

// Package minpk is the BLS48-581 signature API in the MinPk arrangement:
// public keys in G1, signatures in G2. It re-exports the root package
// gobls48; see there for the documentation of each function.
//
// Its layout follows github.com/trilitech/goblst/minpk, but it is not a
// drop-in replacement: operations that can fail return an error instead of
// panicking (Sign, Prove), GenerateKeyFrom takes the draft's key_info, and
// crypto.Signer options are a gobls48 Scheme, or nil or crypto.Hash(0) for
// Basic; any other option is refused.
package minpk

import (
	"io"
	"math/big"

	gobls48 "github.com/trilitech/gobls48"
)

// Types.
type (
	PrivateKey     = gobls48.PrivateKey
	PublicKey      = gobls48.PublicKey
	Signature      = gobls48.Signature
	Scheme         = gobls48.Scheme
	Share          = gobls48.Share
	SignatureShare = gobls48.SignatureShare
)

// Schemes.
const (
	Basic             = gobls48.Basic
	Augmentation      = gobls48.Augmentation
	ProofOfPossession = gobls48.ProofOfPossession
)

// Sizes and limits.
const (
	PublicKeySize  = gobls48.PublicKeySize
	SignatureSize  = gobls48.SignatureSize
	PrivateKeySize = gobls48.PrivateKeySize
	MaxLength      = gobls48.MaxLength
	MaxCount       = gobls48.MaxCount
)

// Errors, for errors.Is.
var (
	ErrInvalidLength    = gobls48.ErrInvalidLength
	ErrBadEncoding      = gobls48.ErrBadEncoding
	ErrNotInSubgroup    = gobls48.ErrNotInSubgroup
	ErrInvalidSecretKey = gobls48.ErrInvalidSecretKey
	ErrIKMTooShort      = gobls48.ErrIKMTooShort
	ErrKeyInfoTooLong   = gobls48.ErrKeyInfoTooLong
	ErrInvalidScheme    = gobls48.ErrInvalidScheme
	ErrVerify           = gobls48.ErrVerify
	ErrDuplicateMessage = gobls48.ErrDuplicateMessage
	ErrEmptyInput       = gobls48.ErrEmptyInput
	ErrLengthMismatch   = gobls48.ErrLengthMismatch
	ErrHashToIdentity   = gobls48.ErrHashToIdentity
	ErrInvalidThreshold = gobls48.ErrInvalidThreshold
	ErrInvalidShares    = gobls48.ErrInvalidShares
	ErrNoMemory         = gobls48.ErrNoMemory
)

func GenerateKey(rand io.Reader) (*PrivateKey, error) { return gobls48.GenerateKey(rand) }

func GenerateKeyFrom(ikm, keyInfo []byte) (*PrivateKey, error) {
	return gobls48.GenerateKeyFrom(ikm, keyInfo)
}

func PrivateKeyFromBytes(b []byte) (*PrivateKey, error) { return gobls48.PrivateKeyFromBytes(b) }

func PublicKeyFromBytes(b []byte) (*PublicKey, error) { return gobls48.PublicKeyFromBytes(b) }

func SignatureFromBytes(b []byte) (*Signature, error) { return gobls48.SignatureFromBytes(b) }

func Sign(priv *PrivateKey, msg []byte, scheme Scheme) (*Signature, error) {
	return gobls48.Sign(priv, msg, scheme)
}

func Verify(pub *PublicKey, msg []byte, sig *Signature, scheme Scheme) error {
	return gobls48.Verify(pub, msg, sig, scheme)
}

func Prove(priv *PrivateKey) (*Signature, error) { return gobls48.Prove(priv) }

func ProveMessage(priv *PrivateKey, msg []byte) (*Signature, error) {
	return gobls48.ProveMessage(priv, msg)
}

func VerifyProof(pub *PublicKey, proof *Signature) error { return gobls48.VerifyProof(pub, proof) }

func VerifyProofMessage(pub *PublicKey, msg []byte, proof *Signature) error {
	return gobls48.VerifyProofMessage(pub, msg, proof)
}

func AggregateSignatures(sigs []*Signature) (*Signature, error) {
	return gobls48.AggregateSignatures(sigs)
}

func AggregatePublicKeys(pubs []*PublicKey) (*PublicKey, error) {
	return gobls48.AggregatePublicKeys(pubs)
}

func AggregateSignaturesWeighted(sigs []*Signature, weights []*big.Int) (*Signature, error) {
	return gobls48.AggregateSignaturesWeighted(sigs, weights)
}

func AggregatePublicKeysWeighted(pubs []*PublicKey, weights []*big.Int) (*PublicKey, error) {
	return gobls48.AggregatePublicKeysWeighted(pubs, weights)
}

func AggregateVerify(pubs []*PublicKey, msgs [][]byte, sig *Signature, scheme Scheme) error {
	return gobls48.AggregateVerify(pubs, msgs, sig, scheme)
}

func FastAggregateVerify(pubs []*PublicKey, proofs []*Signature, msg []byte, sig *Signature) error {
	return gobls48.FastAggregateVerify(pubs, proofs, msg, sig)
}

func ShareSecretKey(coeffs []*PrivateKey, n int) ([]Share, error) {
	return gobls48.ShareSecretKey(coeffs, n)
}

func ThresholdSignature(shares []SignatureShare) (*Signature, error) {
	return gobls48.ThresholdSignature(shares)
}
