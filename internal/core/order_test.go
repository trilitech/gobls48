// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

package core

import (
	"math/big"
	"testing"
)

// r = u^16 - u^8 + 1 for u = -1 + 2^7 - 2^10 - 2^30 - 2^32.
func expectedOrder() *big.Int {
	u := big.NewInt(-1)
	for _, t := range []struct {
		sign int
		exp  uint
	}{{1, 7}, {-1, 10}, {-1, 30}, {-1, 32}} {
		p := new(big.Int).Lsh(big.NewInt(1), t.exp)
		if t.sign < 0 {
			u.Sub(u, p)
		} else {
			u.Add(u, p)
		}
	}
	u16 := new(big.Int).Exp(u, big.NewInt(16), nil)
	u8 := new(big.Int).Exp(u, big.NewInt(8), nil)
	r := new(big.Int).Sub(u16, u8)
	return r.Add(r, big.NewInt(1))
}

func TestOrder(t *testing.T) {
	var out [ScalarBytes]byte
	Order(&out)
	be := make([]byte, ScalarBytes)
	for i := range out {
		be[ScalarBytes-1-i] = out[i]
	}
	got := new(big.Int).SetBytes(be)
	if want := expectedOrder(); got.Cmp(want) != 0 {
		t.Fatalf("Order() = %x, want %x", got, want)
	}
	if got.BitLen() != 518 {
		t.Fatalf("r has %d bits, want 518", got.BitLen())
	}
}
