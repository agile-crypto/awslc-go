#!/bin/sh
# test-build-awslc.sh: check that scripts/build-awslc.sh never deletes or overwrites a file it did not
# install (awslc-go#4, review finding F37).
#
#   scripts/test-build-awslc.sh [prefix]
#
# It builds AWS-LC twice (about two minutes, network needed), so it is not part of make ci; run it after
# any change to build-awslc.sh. prefix is a path that does not exist yet (default: a new directory under
# $TMPDIR); it is left in place for inspection.
#
# Cases:
#   1. a fresh build into a new prefix succeeds and writes the inventory .awslc-go-files;
#   2. caller-owned files added inside the installed directories (include/openssl, lib/pkgconfig,
#      lib/crypto/cmake) and beside them survive a rebuild byte for byte, with AWS-LC's own pkg-config
#      names among them; the installed files come back;
#   3. a caller-owned file at a path the install would write makes the rebuild refuse (exit 2) before it
#      touches the prefix;
#   4. a stamped prefix without an inventory (an older recipe) is refused (exit 2), and nothing is deleted.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
build="$root/scripts/build-awslc.sh"
p="${1:-$(mktemp -d "${TMPDIR:-/tmp}/test-build-awslc.XXXXXX")/prefix}"
[ ! -e "$p" ] || { echo "test-build-awslc: $p exists; give a new path" >&2; exit 2; }

fails=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }
same() { [ -f "$1" ] && [ "$(cat "$1")" = "$2" ]; }

echo "== 1. fresh build into $p"
AWSLC_PREFIX="$p" "$build" >/dev/null
[ -f "$p/lib/libcrypto.a" ] && ok "libcrypto.a installed" || bad "no libcrypto.a"
[ -s "$p/.awslc-go-files" ] && ok "inventory has $(wc -l < "$p/.awslc-go-files") entries" || bad "no inventory"
for pc in libcrypto.pc libssl.pc aws-lc.pc openssl.pc; do
  [ ! -e "$p/lib/pkgconfig/$pc" ] || bad "AWS-LC's $pc installed: only awslc-go.pc is meant to be found"
done

echo "== 2. rebuild keeps caller-owned files"
echo user-owned > "$p/include/openssl/qa-user-header.h"
echo user-pc > "$p/lib/pkgconfig/libssl.pc"
echo user-ossl-pc > "$p/lib/pkgconfig/openssl.pc"
echo user-cmake > "$p/lib/crypto/cmake/user.cmake"
mkdir -p "$p/keep"
echo retained > "$p/keep/data.txt"
echo incomplete > "$p/.awslc-go-build"
if AWSLC_PREFIX="$p" "$build" >/dev/null; then ok "rebuild exit 0"; else bad "rebuild exit $?"; fi
for f in "include/openssl/qa-user-header.h user-owned" "lib/pkgconfig/libssl.pc user-pc" \
  "lib/pkgconfig/openssl.pc user-ossl-pc" "lib/crypto/cmake/user.cmake user-cmake" "keep/data.txt retained"; do
  path=${f% *} want=${f##* }
  if same "$p/$path" "$want"; then ok "$path kept"; else bad "$path deleted or changed by the rebuild"; fi
done
[ -f "$p/lib/libcrypto.a" ] && [ -f "$p/include/openssl/boringssl_prefix_symbols.h" ] &&
  [ -f "$p/lib/pkgconfig/awslc-go.pc" ] && ok "installed files back" || bad "installed files missing after rebuild"
if [ ! -f "$p/.awslc-go-files" ]; then
  bad "no inventory after the rebuild"
elif grep -qx 'include/openssl/qa-user-header.h' "$p/.awslc-go-files"; then
  bad "the inventory lists a caller-owned file"
else
  ok "the inventory lists no caller-owned file"
fi

echo "== 3. a caller-owned file at an installed path is refused"
inst=include/openssl/aes.h
mv "$p/$inst" "$p/$inst.orig"
grep -vx "$inst" "$p/.awslc-go-files" > "$p/.inv" && mv "$p/.inv" "$p/.awslc-go-files"
echo user-aes > "$p/$inst"
echo incomplete > "$p/.awslc-go-build"
before=$(cd "$p" && find . -type f | sort | xargs cat | sha256sum)
set +e; AWSLC_PREFIX="$p" "$build" >/dev/null 2>"$p.err"; rc=$?; set -e
after=$(cd "$p" && find . -type f | sort | xargs cat | sha256sum)
[ "$rc" -eq 2 ] && ok "refused with exit 2: $(tail -n 1 "$p.err")" || bad "collision: exit $rc, want 2"
[ "$before" = "$after" ] && ok "prefix unchanged" || bad "the refused rebuild changed the prefix"
same "$p/$inst" user-aes && ok "$inst kept" || bad "$inst overwritten"
rm -f "$p/$inst"
mv "$p/$inst.orig" "$p/$inst"
echo "$inst" >> "$p/.awslc-go-files"

echo "== 4. a stamped prefix without an inventory is refused"
mv "$p/.awslc-go-files" "$p/.awslc-go-files.saved"
set +e; AWSLC_PREFIX="$p" "$build" >/dev/null 2>"$p.err"; rc=$?; set -e
[ "$rc" -eq 2 ] && ok "refused with exit 2: $(tail -n 1 "$p.err")" || bad "no inventory: exit $rc, want 2"
same "$p/include/openssl/qa-user-header.h" user-owned && [ -f "$p/lib/libcrypto.a" ] && ok "nothing deleted" ||
  bad "files deleted"
mv "$p/.awslc-go-files.saved" "$p/.awslc-go-files"

if [ "$fails" -ne 0 ]; then
  echo "test-build-awslc: $fails failed ($p)"
  exit 1
fi
echo "test-build-awslc: all passed ($p)"
