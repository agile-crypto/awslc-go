#!/bin/sh
# ci.sh: preflight checks, the list of tests this flavour leaves out, then the make ci gate.
#
#   scripts/ci.sh                      default (non-FIPS) flavour: preflight, left-out list, make ci
#   AWSLC_FLAVOUR=fips scripts/ci.sh   FIPS flavour: the AWS-LC FIPS 4.0.0 module (AWSLC_FLAVOUR=fips
#                                      scripts/build-awslc.sh); make ci FLAVOUR=fips
#   scripts/ci.sh --require-fips       the FIPS CI job: the FIPS flavour, which must have its archive (no
#                                      archive is an error, not a pass), and every go test runs verbose: any
#                                      skipped test or subtest fails the run
#   scripts/ci.sh --list-left-out [default|fips]
#                                      print only the tests the flavour leaves out, and exit
#
# Left-out tests are found by scanning build constraints: a *_test.go whose //go:build line contains
# !awslc_fips is not compiled with -tags awslc_fips, so its Test, Benchmark and Fuzz functions do not run in the FIPS flavour
# (they are not applicable there, never skipped); a file whose constraint needs awslc_fips does not run in the
# default flavour.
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
    sed -n 's/^func \(\(Test\|Benchmark\|Fuzz\)[A-Za-z0-9_]*\)(.*/\1/p' "$f" | while read -r t; do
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

require_fips=0
case "${1:-}" in
  --require-fips) require_fips=1; AWSLC_FLAVOUR=fips ;;
  "") ;;
  *) echo "ci.sh: unknown argument '$1' (--require-fips or --list-left-out)" >&2; exit 2 ;;
esac

flavour="${AWSLC_FLAVOUR:-default}"
val() { sed -n "s/^$1=//p" AWSLC_VERSION | head -n 1; }
fail() { echo "ci.sh: preflight: $*" >&2; exit 2; }

case "$flavour" in
  default)
    tag=$(val AWSLC_TAG)
    want="${tag#v}"
    dflt_prefix="$tag-default"
    ;;
  fips)
    commit=$(val AWSLC_FIPS_COMMIT)
    tag="$(val AWSLC_FIPS_BRANCH) $(echo "$commit" | cut -c1-8)"
    fipsver=$(val AWSLC_FIPS_VERSION)
    want="fips-${fipsver##* }"
    dflt_prefix="fips-$(echo "$commit" | cut -c1-8)"
    ;;
  *) fail "unknown AWSLC_FLAVOUR '$flavour' (default or fips)" ;;
esac

echo "ci.sh: flavour $flavour, AWS-LC $tag"
print_left_out "$flavour"

# Preflight: the tools, the archive and its pkg-config file, and (default flavour) OpenSSL 3.5 for the
# co-link test. In the FIPS flavour a missing archive is reported as the FIPS tests not run; with
# --require-fips (the FIPS CI job) it fails.
command -v go >/dev/null || fail "go is not on PATH"
command -v pkg-config >/dev/null || fail "pkg-config is not on PATH"
prefix="${AWSLC_PREFIX:-${XDG_CACHE_HOME:-$HOME/.cache}/awslc-go/$dflt_prefix}"
pc="$prefix/lib/pkgconfig"
if [ "$flavour" = fips ] && [ "$require_fips" -eq 0 ] && [ ! -f "$pc/awslc-go.pc" ]; then
  echo "ci.sh: the FIPS archive is not built ($pc/awslc-go.pc): the FIPS tests are skipped, none ran." >&2
  echo "ci.sh: build it with AWSLC_FLAVOUR=fips scripts/build-awslc.sh; the FIPS CI job runs --require-fips." >&2
  exit 0
fi
[ -f "$pc/awslc-go.pc" ] || fail "no $pc/awslc-go.pc: run AWSLC_FLAVOUR=$flavour scripts/build-awslc.sh (AWSLC_PREFIX=$prefix)"
[ -f "$prefix/lib/libcrypto.a" ] || fail "no $prefix/lib/libcrypto.a: run AWSLC_FLAVOUR=$flavour scripts/build-awslc.sh"
export PKG_CONFIG_PATH="$pc${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
have=$(pkg-config --modversion awslc-go)
[ "$have" = "$want" ] || fail "awslc-go.pc is version $have, AWSLC_VERSION pins $want: rebuild with scripts/build-awslc.sh"
if [ "$flavour" = default ]; then
  ossl=$(pkg-config --modversion libcrypto 2>/dev/null) || fail "no libcrypto (OpenSSL 3.5) on PKG_CONFIG_PATH: the co-link test needs it"
  case "$ossl" in 3.5.*) ;; *) fail "libcrypto on PKG_CONFIG_PATH is OpenSSL $ossl, the co-link test needs 3.5.x" ;; esac
  echo "ci.sh: go $(go env GOVERSION), awslc-go.pc $have ($prefix), OpenSSL $ossl"
  exec make ci AWSLC_PREFIX="$prefix"
fi

echo "ci.sh: go $(go env GOVERSION), awslc-go.pc $have ($prefix): $(pkg-config --variable=awslc_fips_version awslc-go)"
if [ "$require_fips" -eq 0 ]; then
  exec make ci FLAVOUR=fips AWSLC_PREFIX="$prefix"
fi
# --require-fips: every go test of the gate runs with -v (TESTFLAGS), and a "--- SKIP" line anywhere in its
# output (a test or a subtest) fails the run, after make ci has finished or failed.
log=$(mktemp "${TMPDIR:-/tmp}/ci-fips.XXXXXX")
trap 'rm -f "$log"' EXIT
status=0
make ci FLAVOUR=fips AWSLC_PREFIX="$prefix" TESTFLAGS=-v 2>&1 | tee "$log" || status=1
# tee hides make's status in a pipe: the gate prints "ci: passed" only when every target passed.
grep -q '^ci: passed$' "$log" || status=1
skips=$(grep -c -- '--- SKIP' "$log" || true)
if [ "$skips" -ne 0 ]; then
  echo "ci.sh: --require-fips: $skips skipped test(s) or subtest(s) in the FIPS flavour:" >&2
  grep -- '--- SKIP' "$log" >&2
  status=1
fi
if [ "$status" -eq 0 ]; then
  echo "ci.sh: --require-fips: the FIPS gate passed and no test skipped"
fi
exit "$status"
