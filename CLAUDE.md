# gobls48

Go library for BLS48-581 signatures (module `github.com/trilitech/gobls48`), byte-compatible with Octez's `octez-libs.bls48-581-signature`: cgo over MIRACL Core C and a plain-C core derived from Octez's OCaml stubs.

## Licensing

- The repository is MIT (`LICENSE`), like the code it takes from Octez (`internal/core/gobls48.c`, `internal/core/bls48_581_prefix.h`, the test vectors). MIRACL Core (`miracl/`) stays Apache 2.0, with its `LICENSE.txt` and `NOTICE.txt`. `NOTICE` lists them: keep it in step with any file that moves or is added.
- Files derived from Octez keep `SPDX-License-Identifier: MIT` and `SPDX-FileCopyrightText: 2026 Nomadic Labs <contact@nomadic-labs.com>`. New files carry `SPDX-License-Identifier: MIT` and `Copyright 2026 Nomadic Labs`. Never edit the files in `miracl/` other than `doc.go` and `SHA256SUMS`.
- Before re-syncing with Octez or MIRACL, check that their licence has not changed. If it has, stop and ask the maintainer.

## Parity with Octez

- The contract is Octez's bytes: for the same inputs, gobls48 produces and accepts what Octez does. Any change to Octez's ciphersuite is a breaking change here.
- The helpers between the BEGIN/END markers of `internal/core/gobls48.c` are a verbatim copy of Octez's `bls48_581_stubs.c`; `scripts/check-helpers-sync.sh <octez checkout>` checks it. Change them only by re-syncing.
