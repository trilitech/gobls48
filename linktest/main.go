// SPDX-License-Identifier: MIT
// Copyright 2026 Nomadic Labs

// Command linktest links goblst (BLS12-381, BLST) and gobls48 (BLS48-581,
// MIRACL Core) in one binary, and signs and verifies with both: their C
// symbols must not clash.
package main

import (
	"crypto/rand"
	"fmt"
	"os"

	bls48 "github.com/trilitech/gobls48/minpk"
	blst "github.com/trilitech/goblst"
	bls12 "github.com/trilitech/goblst/minpk"
)

func run() error {
	msg := []byte("linktest")

	sk12, err := bls12.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sig12 := bls12.Sign(sk12, msg, blst.Basic)
	if err := bls12.Verify(sk12.PublicKey(), msg, sig12, blst.Basic); err != nil {
		return fmt.Errorf("BLS12-381: %w", err)
	}

	sk48, err := bls48.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sig48, err := bls48.Sign(sk48, msg, bls48.Basic)
	if err != nil {
		return err
	}
	if err := bls48.Verify(sk48.PublicKey(), msg, sig48, bls48.Basic); err != nil {
		return fmt.Errorf("BLS48-581: %w", err)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "linktest:", err)
		os.Exit(1)
	}
	fmt.Println("linktest: BLS12-381 and BLS48-581 sign and verify in one binary")
}
