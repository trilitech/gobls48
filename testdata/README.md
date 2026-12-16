# Test data

- `octez/`: vectors extracted from Octez's tests
  (`src/lib_bls48_581_signature/test`) by `internal/cmd/vectors`
  (`make octez-vectors OCTEZ=<checkout>`). They were produced by Octez's
  Python reference implementation, whose curve arithmetic does not use MIRACL,
  and by Octez's known-answer test.
- `oracle/`: results of Octez's own library, `octez-libs.bls48-581-signature`,
  for a fixed list of operations, written by `tools/octez-oracle`
  (`make oracle-vectors OCTEZ=<checkout> SWITCH=<opam switch prefix>`).
  `encoding.txt` holds `group bytes status` records; `ops.txt` holds one
  operation per line, its inputs and Octez's result. Lists are comma-joined,
  `-` is empty, `none` is Octez's `None`. `oracle_test.go` replays both.

Generated from Octez commit 2bf645d695eb6c3c63a3942d325d7dd942463003
(gitlab.com/tezos/tezos). The vectors are MIT-licensed, Copyright 2026
Nomadic Labs (see NOTICE).
