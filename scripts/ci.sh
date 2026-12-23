#!/bin/sh
# ci.sh: preflight checks, the list of tests this flavour leaves out, then the make ci gate.
#
#   scripts/ci.sh                      default (non-FIPS) flavour: preflight, left-out list, make ci
#   AWSLC_FLAVOUR=fips scripts/ci.sh   FIPS flavour (its archive and gate arrive with the FIPS build)
#   scripts/ci.sh --list-left-out [default|fips]
#                                      print only the tests the flavour leaves out, and exit
#
# Left-out tests are found by scanning build constraints: a *_test.go whose //go:build line contains
# !awslc_fips is not compiled with -tags awslc_fips, so its Test functions do not run in the FIPS flavour;
# a file whose constraint needs awslc_fips does not run in the default flavour.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# left_out <flavour>: print "<file>: <TestName>" for every test the flavour does not compile.
left_out() {
  find . -name '*_test.go' -not -path './.git/*' -not -path './.worktrees/*' | sort | while read -r f; do
    # The constraint is the //go:build line before the package clause.
    c=$(awk '/^package /{exit} /^\/\/go:build /{sub(/^\/\/go:build /, ""); print; exit}' "$f")
    [ -n "$c" ] || continue
    case "$1" in
      fips) echo "$c" | grep -q '!awslc_fips' || continue ;;
      *) echo "$c" | grep -q '!awslc_fips' && continue
         echo "$c" | grep -q 'awslc_fips' || continue ;;
    esac
    sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' "$f" | while read -r t; do
      echo "  ${f#./}: $t ($c)"
    done
  done
}

print_left_out() {
  list=$(left_out "$1")
  if [ "$1" = fips ]; then what="not applicable in the FIPS flavour"; else what="left out of the default flavour"; fi
  if [ -z "$list" ]; then
    echo "ci.sh: tests $what: none"
  else
    echo "ci.sh: tests $what ($(echo "$list" | wc -l)):"
    echo "$list"
  fi
}

if [ "${1:-}" = "--list-left-out" ]; then
  print_left_out "${2:-${AWSLC_FLAVOUR:-default}}"
  exit 0
fi

flavour="${AWSLC_FLAVOUR:-default}"
val() { sed -n "s/^$1=//p" AWSLC_VERSION | head -n 1; }
tag=$(val AWSLC_TAG)
fail() { echo "ci.sh: preflight: $*" >&2; exit 2; }

echo "ci.sh: flavour $flavour, AWS-LC $tag"
print_left_out "$flavour"

case "$flavour" in
  default) ;;
  fips) fail "the FIPS flavour has no archive or gate yet; run the default flavour" ;;
  *) fail "unknown AWSLC_FLAVOUR '$flavour' (default or fips)" ;;
esac

# Preflight: the tools, the archive and its pkg-config file, and OpenSSL 3.5 for the co-link test.
command -v go >/dev/null || fail "go is not on PATH"
command -v pkg-config >/dev/null || fail "pkg-config is not on PATH"
prefix="${AWSLC_PREFIX:-${XDG_CACHE_HOME:-$HOME/.cache}/awslc-go/$tag-default}"
pc="$prefix/lib/pkgconfig"
[ -f "$pc/awslc-go.pc" ] || fail "no $pc/awslc-go.pc: run scripts/build-awslc.sh (AWSLC_PREFIX=$prefix)"
[ -f "$prefix/lib/libcrypto.a" ] || fail "no $prefix/lib/libcrypto.a: run scripts/build-awslc.sh"
export PKG_CONFIG_PATH="$pc${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
have=$(pkg-config --modversion awslc-go)
[ "$have" = "${tag#v}" ] || fail "awslc-go.pc is version $have, AWSLC_VERSION pins ${tag#v}: rebuild with scripts/build-awslc.sh"
ossl=$(pkg-config --modversion libcrypto 2>/dev/null) || fail "no libcrypto (OpenSSL 3.5) on PKG_CONFIG_PATH: the co-link test needs it"
case "$ossl" in 3.5.*) ;; *) fail "libcrypto on PKG_CONFIG_PATH is OpenSSL $ossl, the co-link test needs 3.5.x" ;; esac
echo "ci.sh: go $(go env GOVERSION), awslc-go.pc $have ($prefix), OpenSSL $ossl"

exec make ci AWSLC_PREFIX="$prefix"
