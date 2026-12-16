#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright 2026 Nomadic Labs
#
# Self-test of check-symbols.sh: it must refuse an empty object set, an
# object with an unprefixed global symbol, an object without any gobls48_
# symbol, and an object referencing an unprefixed MIRACL-style name, and
# accept a correctly prefixed one (which may call libc).

set -eu

here=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-$(go env CC)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

expect() { # expect <0|nonzero> <description> <dir>
  if "$here/check-symbols.sh" --objects "$3" >/dev/null 2>&1; then rc=0; else rc=1; fi
  if [ "$1" = 0 ] && [ $rc -ne 0 ]; then echo "FAIL: $2 refused"; fail=1;
  elif [ "$1" != 0 ] && [ $rc -eq 0 ]; then echo "FAIL: $2 accepted"; fail=1;
  else echo "ok: $2"; fi
}

mkdir -p "$tmp/empty" "$tmp/bad" "$tmp/nogobls48" "$tmp/undef" "$tmp/good"
printf 'int gobls48_f(void){return 0;}\nint leaked(void){return 1;}\n' >"$tmp/bad/a.c"
printf 'int bls48_581_f(void){return 0;}\n' >"$tmp/nogobls48/a.c"
printf 'void HMAC(void);\nint gobls48_f(void){HMAC(); return 0;}\n' >"$tmp/undef/a.c"
printf '#include <stdlib.h>\nvoid bls48_581_HMAC(void);\nint gobls48_f(void){bls48_581_HMAC(); free(malloc(1)); return 0;}\nint bls48_581_g(void){return 1;}\nstatic int h(void){return 2;}\nint gobls48_k(void){return h();}\n' >"$tmp/good/a.c"
for d in bad nogobls48 undef good; do "$CC" -c -o "$tmp/$d/a.o" "$tmp/$d/a.c"; done

expect nonzero "empty object set" "$tmp/empty"
expect nonzero "unprefixed symbol" "$tmp/bad"
expect nonzero "no gobls48_ symbol" "$tmp/nogobls48"
expect nonzero "unprefixed MIRACL-style reference" "$tmp/undef"
expect 0 "prefixed symbols" "$tmp/good"
# An nm whose -u pass fails must fail the check, not report no references.
printf '#!/bin/sh\ncase "$1" in -u) exit 1;; esac\nexec %s "$@"\n' "${NM:-nm}" >"$tmp/nm-u-fails"
chmod +x "$tmp/nm-u-fails"
NM="$tmp/nm-u-fails" expect nonzero "failing nm -u" "$tmp/good"
exit $fail
