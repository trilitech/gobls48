// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package gobls48

import "errors"

// Errors returned by the package. Compare them with errors.Is.
var (
	// ErrInvalidLength: an input has the wrong length, or is longer than
	// MaxLength, or is a list with more than MaxCount items or whose
	// encoding for the C side exceeds MaxLength bytes.
	ErrInvalidLength = errors.New("gobls48: invalid length")
	// ErrBadEncoding: bytes that are not the encoding of a point of the curve
	// (flags, non-canonical coordinate, no such point).
	ErrBadEncoding = errors.New("gobls48: bad point encoding")
	// ErrNotInSubgroup: a point of the curve outside the group of order r.
	ErrNotInSubgroup = errors.New("gobls48: point not in the subgroup")
	// ErrInvalidSecretKey: a secret key that is zero (or zeroized), or not
	// below r.
	ErrInvalidSecretKey = errors.New("gobls48: invalid secret key")
	// ErrIKMTooShort: KeyGen input keying material below 32 bytes.
	ErrIKMTooShort = errors.New("gobls48: ikm must be at least 32 bytes")
	// ErrKeyInfoTooLong: KeyGen key_info above 512 bytes.
	ErrKeyInfoTooLong = errors.New("gobls48: key_info must be at most 512 bytes")
	// ErrInvalidScheme: a Scheme other than Basic, Augmentation and
	// ProofOfPossession.
	ErrInvalidScheme = errors.New("gobls48: invalid scheme")
	// ErrHashToIdentity: the message hashes to the identity of G2, which
	// happens with negligible probability; no signature is made over it.
	ErrHashToIdentity = errors.New("gobls48: message hashes to the identity")
	// ErrVerify: a signature or proof does not verify.
	ErrVerify = errors.New("gobls48: verification failed")
	// ErrDuplicateMessage: the Basic scheme was given two equal messages to
	// verify in one aggregate.
	ErrDuplicateMessage = errors.New("gobls48: duplicate message in Basic aggregate")
	// ErrEmptyInput: an aggregate operation got no input.
	ErrEmptyInput = errors.New("gobls48: empty input")
	// ErrLengthMismatch: parallel inputs of different lengths.
	ErrLengthMismatch = errors.New("gobls48: inputs of different lengths")
	// ErrInvalidThreshold: secret-sharing parameters out of range.
	ErrInvalidThreshold = errors.New("gobls48: invalid threshold parameters")
	// ErrInvalidShares: fewer than 2 shares, or an identifier that is not
	// positive, too large, or repeated.
	ErrInvalidShares = errors.New("gobls48: invalid shares")
	// ErrInvalidDST: a domain separation tag that is empty or longer than
	// 255 bytes.
	ErrInvalidDST = errors.New("gobls48: invalid domain separation tag")
	// ErrNoMemory: the C side could not allocate.
	ErrNoMemory = errors.New("gobls48: out of memory")
)
