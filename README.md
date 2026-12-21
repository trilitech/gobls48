# gobls48

BLS signatures over the BLS48-581 curve for Go: key generation, signing and
verification with the three schemes of the IETF BLS draft, aggregation,
proofs of possession and threshold signatures. The arithmetic is MIRACL
Core's, in C, called through cgo.

```go
import "github.com/trilitech/gobls48/minpk"

sk, err := minpk.GenerateKey(rand.Reader)
sig, err := minpk.Sign(sk, msg, minpk.Basic)
err = minpk.Verify(sk.PublicKey(), msg, sig, minpk.Basic)
```

The root package `github.com/trilitech/gobls48` holds the whole API.
`minpk` re-exports it under the names of
[goblst](https://github.com/trilitech/goblst)'s `minpk` package.

## Status

Version 1.0.0. No standard defines a ciphersuite for BLS48-581 yet, so the
one below is defined by this module and by Octez, and it is frozen for the
v1 line: any change to it is a breaking change and needs a new major version.

## Ciphersuite

- MinPk arrangement: public keys in G1 (73 bytes), signatures and proofs of
  possession in G2 (584 bytes), secret keys of 65 bytes, little-endian, in
  [1, r). r has 518 bits.
- Points are compressed in the ZCash style, extended to BLS48-581: the
  big-endian x coordinate (G2: the eight Fp coefficients of x, highest first),
  and three flag bits in the first byte: 0x80 compressed (always set), 0x40
  infinity, 0x20 larger y. Decoding is strict: one encoding per point,
  coordinates below p, and a subgroup check on every point.
- The schemes of draft-irtf-cfrg-bls-signature-05: Basic, Augmentation and
  ProofOfPossession, with the tags
  `BLS_SIG_BLS48581G2_XMD:SHA-512_SVDW_RO_{NUL,AUG,POP}_`, and
  `BLS_POP_BLS48581G2_XMD:SHA-512_SVDW_RO_POP_` for proofs of possession.
- Hashing to G2 follows RFC 9380 hash_to_curve, for which RFC 9380 defines no
  BLS48-581 suite: expand_message_xmd with SHA-512, two Fp8 elements made of
  eight 105-byte chunks each, the Shallue-van de Woestijne map, and MIRACL's
  cofactor clearing.
- KeyGen is that of draft-05, section 2.3, with SHA-512 and L = 98.
- Weighted aggregation (weights reduced modulo r), Shamir sharing of secret
  keys, and threshold signatures from shares.
- Limits: a buffer has at most `MaxLength` (2^30 - 1025) bytes, a message
  signed with Augmentation `MaxLength` - 73. A list is refused if it has
  more than `MaxCount` (2^24) items or if its encoding for the C side
  exceeds `MaxLength` bytes: at most 1,838,597 signatures or shares,
  14,708,778 public keys, and 918,512 pairs for `AggregateVerify`. A domain
  separation tag has 1 to 255 bytes.

The curve arithmetic and the pairing are MIRACL Core's (C, in `miracl/`).
The encodings, hashing to G2, KeyGen and the checks are in
`internal/core/gobls48.c`.

## Supported targets

linux and darwin, amd64 and arm64, with cgo. MIRACL is built for 64-bit
limbs. Any other target stops the build. CI tests linux/amd64,
linux/arm64 and macOS/arm64.

MIRACL relies on wrapping signed arithmetic (`-fwrapv`), for instance in its
constant-time conditional moves. The go command refuses `-fwrapv` in
`#cgo CFLAGS`:

- With GCC, a pragma requests it: nothing to do.
- With clang (the default on macOS), the build stops unless the environment
  gives the flag:

  ```sh
  export CGO_CFLAGS="-O2 -g -fwrapv -DGOBLS48_WRAPV"
  ```

  This applies to every build of a module that imports gobls48, gopls and
  `go vet` included.

At start-up, gobls48 checks that its C code wraps signed overflow, and
panics if it does not (a clang build given `GOBLS48_WRAPV` without
`-fwrapv`, for instance). The check is a heuristic: it catches that mistake
in an optimized build, but it cannot prove what the compiler assumes. The
requirement remains `-fwrapv`.
Every global C symbol carries the `bls48_581_` or `gobls48_` prefix, so
gobls48 can be linked with other C libraries, other copies of MIRACL and
goblst included (`make check-symbols`, `make linktest`).

## Security notes

- Secret keys live in their own allocation, shared by every copy of a
  `PrivateKey` value. `Zeroize` clears it for all copies; a cleanup clears
  it once no copy is reachable. Go may still have copied the key elsewhere,
  and so may the caller, through `Bytes`. MIRACL's HMAC, HKDF and scalar
  multiplications leave secret-derived values on the C stack, uncleared.
- Signing is deterministic: `PrivateKey` implements `crypto.Signer` and
  ignores its `rand` argument. The options select the scheme: a `Scheme`,
  or nil or `crypto.Hash(0)` for Basic. Any other option, the scheme type
  of another BLS library included, returns `ErrInvalidScheme`.
- `PublicKey` of a zeroized or zero-value key returns the identity, which
  no signature verifies under.
- Not constant time. Signing (`PAIR_G2mul`) and public-key derivation
  (`PAIR_G1mul`, also run by every Augmentation signature) use MIRACL's GLV
  and Galbraith-Scott paths. These branch on the bit lengths of parts of the
  secret key, and their loop counts depend on the key. The timing therefore
  leaks a fixed function of the key (the same for every message, so more
  signatures do not reveal more). Decoding and verification work on public
  data.
- MIRACL's conditional moves update a static variable, a benign data race.
  `go test -race` sees only the Go side.
- `Verify` with ProofOfPossession does not check a proof of possession: check
  one first with `VerifyProof`. `FastAggregateVerify` checks proofs made by
  `Prove`, over the key bytes. It does not check proofs made by
  `ProveMessage`.
- Threshold signatures with Augmentation: each share signs `pk_i || msg`
  with its own public key, so combining ordinary Augmentation share
  signatures gives a signature that does not verify under the shared key.
  Shares must sign the same input, as with Basic.
- A comment in MIRACL's `pair8_BLS48581.c` says that the GLV method, used to
  multiply points of G1, "is patented". This repository grants no patent
  licence.

## Tests

- Known-answer vectors in `testdata/` (KeyGen, hash to G2, the signatures of
  each scheme, decoding rejections, aggregation, sharing, threshold
  signatures, pairings) and the RFC 9380 expand_message_xmd vectors. Where
  they come from: see the last section.
- Unit tests for every error, the generators of the IETF draft, group laws
  and bilinearity, 3-of-5 threshold round trips, and concurrent use.
- Fuzzing of the decoders and of `Verify` (`make fuzz-smoke`), and the tests
  under AddressSanitizer and UndefinedBehaviorSanitizer (`make asan`,
  `make ubsan`).

## Performance

`go test -bench . -benchtime 5x` on an AMD Ryzen 9 9950X, Go 1.27.5, GCC
16.2, linux/amd64:

| Operation | Time |
|---|---|
| KeyGen | 0.03 ms |
| PublicKey | 0.36 ms |
| Sign (Basic, Augmentation, ProofOfPossession) | 22–23 ms |
| HashToG2 | 15.5 ms |
| SignatureFromBytes (with subgroup check) | 2.1 ms |
| Verify | 40 ms |
| AggregateVerify, 10 signers | 206 ms |
| AggregateVerify, 100 signers | 1.86 s |
| FastAggregateVerify, 100 signers (proofs checked) | 4.0 s |

## Maintenance

- `make check` runs the build, vet, gofmt, tests, the symbol check and its
  self-test, the vendored-source checksums, the licence notices and the
  unsupported-target check. `make asan`, `make ubsan`, `make fuzz-smoke`
  and `make linktest GOBLST=<goblst checkout>` run in CI as well. The
  check scripts expect GNU tools (Linux).
- `miracl/regenerate.sh` regenerates the MIRACL sources from a MIRACL Core
  checkout at the pinned commit. After a regeneration, update
  `miracl/SHA256SUMS`.

## Octez and Tezos

**What.** gobls48 is byte-compatible with Octez's
`octez-libs.bls48-581-signature`, the signature library of Tezos `tz7`
accounts. The ciphersuite above is Octez's, which is still a proposal.

**Why.** Go programs, such as remote signers and Tezos client libraries,
need to make and check `tz7` signatures without OCaml.

**How.** The code is derived from Octez's, and tested against it:

- MIRACL Core is vendored as Octez vendors it (`miracl/regenerate.sh`
  comes from Octez).
- The C helpers of `internal/core/gobls48.c` are a verbatim copy of Octez's
  `bls48_581_stubs.c`; the entry points follow Octez's OCaml stubs, with
  (pointer, length) buffers instead of OCaml values.
  `make check-helpers-sync OCTEZ=<octez>` checks the copy. It needs an
  Octez checkout, so CI does not run it: run it when Octez changes its
  stubs, and before a release.
- `testdata/octez` holds Octez's reference vectors, made by Octez's Python
  implementation, whose arithmetic does not use MIRACL, and Octez's
  known-answer test. `testdata/oracle` holds the results of Octez's own
  library on 258 encodings and operations, written by `tools/octez-oracle`.
  To regenerate them, from an Octez checkout and an opam switch with dune,
  zarith and hex:

  ```sh
  make octez-vectors OCTEZ=<octez>
  make oracle-vectors OCTEZ=<octez> SWITCH=<opam switch prefix>
  ```

**Differences.** For the same inputs, gobls48 returns the bytes Octez
returns, and accepts and refuses the signatures Octez accepts and refuses.
It differs on these inputs:

- Secret keys: `PrivateKeyFromBytes` takes exactly 65 bytes, and refuses
  zero. Octez also takes shorter inputs, and zero. Every non-zero key Octez
  exports is accepted; keys Octez generates are never zero.
- Empty inputs: aggregating or verifying an empty list returns
  `ErrEmptyInput`; Octez returns the identity or false. `G1Sum` and `G2Sum`
  of nothing return the identity and `PairingCheck` of nothing returns true,
  as in Octez.
- Basic aggregate verification with two equal messages returns
  `ErrDuplicateMessage`; Octez raises `Invalid_argument`.
- Limits: a domain separation tag outside 1..255 bytes is refused. The
  buffer limit, `MaxLength`, is Octez's.
- Threshold signatures: share identifiers above 2^31 - 1 are refused
  (`ErrInvalidShares`); Octez accepts any positive identifier.
- Lists are bounded (see Limits above), which Octez does not do: Octez
  checks the length of each buffer, not of a list. `ShareSecretKey` makes at
  most 2^24 shares.
- Secret sharing: a share that evaluates to zero (probability about
  2^-518) makes `ShareSecretKey` fail with `ErrInvalidSecretKey`; Octez
  returns it.
- There is no cache of hashed messages: Octez keeps the hashes of the last
  8 messages.

## Licence

MIT (`LICENSE`). MIRACL Core in `miracl/` stays under the Apache License
2.0, with its own copyright (`miracl/LICENSE.txt`, `miracl/NOTICE.txt`);
binaries that include it must carry those notices. `NOTICE` gives the origin
of every file.
