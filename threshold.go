// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

//go:build cgo && (linux || darwin) && (amd64 || arm64)

package gobls48

import (
	"math"
	"math/big"
	"runtime"

	"github.com/trilitech/gobls48/internal/core"
)

// Share is a share of a secret key: the evaluation at ID of the secret
// polynomial.
type Share struct {
	ID  int
	Key *PrivateKey
}

// SignatureShare is a signature made with the share of identifier ID.
type SignatureShare struct {
	ID        int
	Signature *Signature
}

// maxShares bounds the number of shares ShareSecretKey makes.
const maxShares = 1 << 24

// ShareSecretKey splits a secret key with Shamir's scheme: coeffs are the coefficients of the secret polynomial,
// the secret (the constant term) first; the result holds the evaluations at
// 1, ..., n. Any len(coeffs) shares reconstruct the secret. It returns
// ErrInvalidThreshold unless 2 <= len(coeffs) <= n <= 2^24,
// ErrInvalidLength if the coefficients exceed MaxLength bytes, and
// ErrInvalidSecretKey for an invalid coefficient or a share that evaluates
// to zero (probability about 2^-518).
func ShareSecretKey(coeffs []*PrivateKey, n int) ([]Share, error) {
	m := len(coeffs)
	if m < 2 || n < m || n > maxShares {
		return nil, ErrInvalidThreshold
	}
	if err := checkCount(m, core.ScalarBytes); err != nil {
		return nil, err
	}
	buf := make([]byte, m*core.ScalarBytes)
	defer clear(buf)
	for i, c := range coeffs {
		if !c.valid() {
			return nil, ErrInvalidSecretKey
		}
		copy(buf[i*core.ScalarBytes:], c.scalar()[:])
	}
	runtime.KeepAlive(coeffs)
	shares := make([]Share, 0, n)
	for id := 1; id <= n; id++ {
		k := new([core.ScalarBytes]byte)
		if rc := core.PolyEval(k, buf, uint32(id)); rc != core.OK {
			return nil, statusError(rc)
		}
		if !scalarInRange(k) {
			for _, s := range shares {
				s.Key.Zeroize()
			}
			return nil, ErrInvalidSecretKey
		}
		shares = append(shares, Share{ID: id, Key: newPrivateKey(k)})
	}
	return shares, nil
}

// lagrangeAtZero returns the Lagrange coefficients at 0 for the points ids:
// l_i = prod_{j != i} x_j / (x_j - x_i) mod r. Identifiers are public. The
// products are reduced modulo r as they grow; the cost is quadratic in the
// number of identifiers.
func lagrangeAtZero(ids []int) []*big.Int {
	out := make([]*big.Int, len(ids))
	for i, xi := range ids {
		num, den := big.NewInt(1), big.NewInt(1)
		bxi := big.NewInt(int64(xi))
		for _, xj := range ids {
			if xj == xi {
				continue
			}
			bxj := big.NewInt(int64(xj))
			num.Mul(num, bxj).Mod(num, order)
			den.Mul(den, new(big.Int).Sub(bxj, bxi)).Mod(den, order)
		}
		inv := new(big.Int).ModInverse(den, order)
		out[i] = num.Mul(num, inv).Mod(num, order)
	}
	return out
}

// ThresholdSignature combines signatures made with shares into the
// signature of the shared key, by Lagrange interpolation at 0. It needs
// at least as many shares as the polynomial has coefficients; with fewer,
// it returns a signature that does not verify. It returns ErrInvalidShares
// for fewer than 2 shares, or an identifier outside [1, 2^31-1] or repeated,
// and ErrInvalidLength for more
// shares than the limits allow (see MaxCount). The cost is quadratic in the
// number of shares: bound it before combining shares from untrusted
// sources. Every share must sign the same input: ordinary Augmentation
// signatures (pk_i || msg, each with its own key) do not combine into a
// signature that verifies under the shared key.
func ThresholdSignature(shares []SignatureShare) (*Signature, error) {
	if len(shares) < 2 {
		return nil, ErrInvalidShares
	}
	if err := checkCount(len(shares), core.G2Bytes); err != nil {
		return nil, err
	}
	ids := make([]int, len(shares))
	sigs := make([]*Signature, len(shares))
	seen := make(map[int]bool, len(shares))
	for i, s := range shares {
		if s.ID < 1 || s.ID > math.MaxInt32 || seen[s.ID] {
			return nil, ErrInvalidShares
		}
		seen[s.ID] = true
		ids[i], sigs[i] = s.ID, s.Signature
	}
	return g2Aggregate(sigs, lagrangeAtZero(ids))
}
