#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Checks the licence attributions: NOTICE names MIRACL Core and Octez with
# its MIT notice and the GLV patent comment; the files derived from Octez
# carry the MIT SPDX line; every other source file of ours carries the
# MIT SPDX line (LICENSE is MIT); miracl/ carries MIRACL's LICENSE.txt and NOTICE.txt.

set -eu
cd "$(dirname "$0")/.."
fail=0
need() { # need <file> <fixed string>
  grep -q -F -- "$2" "$1" || { echo "check-notice: $1 lacks: $2" >&2; fail=1; }
}
spdx_mit() { # spdx_mit <file>: exactly MIT, not MIT-0 or any other id
  grep -q -E 'SPDX-License-Identifier: MIT([[:space:]]|\*|$)' "$1" \
    || { echo "check-notice: $1 lacks the SPDX MIT identifier" >&2; fail=1; }
}

need NOTICE "MIRACL Core"
need NOTICE "Apache License, Version 2.0"
need NOTICE "Licensed under the MIT licence"
# LICENSE must be the MIT licence, word for word, with our copyright line.
if ! sed -n '/^Permission is hereby granted/,$p' LICENSE | cmp -s - "$(dirname "$0")/mit-body.txt" \
   || ! grep -q -x -F 'Copyright (c) 2026 Nomadic Labs <contact@nomadic-labs.com>' LICENSE; then
  echo "check-notice: LICENSE is not the MIT licence of Nomadic Labs" >&2; fail=1
fi
need NOTICE "a6df6733c1ad1ad0918306abd0c3983b4cd4a58c"
need NOTICE "Copyright (c) 2020 MIRACL.com"
need NOTICE "Copyright (c) 2026 Nomadic Labs <contact@nomadic-labs.com>"
need NOTICE "Permission is hereby granted, free of charge"
need NOTICE "is patented"
need NOTICE "internal/core/gobls48.c"
need NOTICE "internal/core/bls48_581_prefix.h"
need NOTICE "miracl/regenerate.sh"
need miracl/NOTICE.txt "MIRACL"
need miracl/LICENSE.txt "Apache License"

for f in internal/core/gobls48.c internal/core/bls48_581_prefix.h; do
  spdx_mit "$f"
  need "$f" "SPDX-FileCopyrightText: 2026 Nomadic Labs <contact@nomadic-labs.com>"
done

# Our own sources: every Go file, script and C file that is neither vendored
# MIRACL (miracl/, except our doc.go) nor derived from Octez.
for f in miracl/doc.go $(git ls-files --cached --others --exclude-standard \
    '*.go' '*.sh' '*.h' '*.c' '*.ml' '*dune' Makefile | grep -v '^miracl/' \
    | grep -v -x -e internal/core/gobls48.c -e internal/core/bls48_581_prefix.h); do
  [ -f "$f" ] || continue
  spdx_mit "$f"
done
[ $fail -eq 0 ] && echo "check-notice: ok"
exit $fail
