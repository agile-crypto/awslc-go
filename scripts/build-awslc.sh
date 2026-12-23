#!/bin/sh
# build-awslc.sh: build the pinned AWS-LC (AWSLC_VERSION) as a static, symbol-prefixed libcrypto.a and
# install it with an awslc-go.pc pkg-config file.
#
#   scripts/build-awslc.sh            build (or reuse) the archive, print the install prefix on the last line
#   AWSLC_PREFIX=/some/dir scripts/build-awslc.sh
#
# Then: PKG_CONFIG_PATH="$prefix/lib/pkgconfig:$PKG_CONFIG_PATH" go test ./...
#
# Steps:
#   1. fetch the release tarball and check its sha256 against AWSLC_VERSION;
#   2. pass 1: an unprefixed static build, whose symbols util/read_symbols.go lists;
#   3. pass 2: the same build with BORINGSSL_PREFIX and BORINGSSL_PREFIX_SYMBOLS (AWS-LC's BUILDING.md,
#      "Building with Prefixed Symbols"), installed into $AWSLC_PREFIX; the few local (file-scope)
#      EVP_/RSA_/ERR_ symbols the prefix list leaves out are renamed in the archive with objcopy;
#   4. write $AWSLC_PREFIX/lib/pkgconfig/awslc-go.pc. Its Libs name the archive by absolute path, never
#      -L/-lcrypto: a -lcrypto next to ossl-go's -lcrypto could resolve OpenSSL's references to AWS-LC.
#
# Needs: curl, tar, sha256sum, cmake, ninja, a C11/C++ compiler, perl, go, nm and objcopy (binutils).
#
# AWSLC_PREFIX must be new, empty, or a directory this script installed into before (it holds the stamp
# file .awslc-go-build); the script refuses any other directory, and on a rebuild removes only the files it
# installed.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
ver_file="$root/AWSLC_VERSION"
val() { sed -n "s/^$1=//p" "$ver_file" | head -n 1; }
tag=$(val AWSLC_TAG)
sha=$(val AWSLC_SHA256)
sym=$(val AWSLC_PREFIX_SYMBOL)
for v in tag sha sym; do
  eval "x=\$$v"
  [ -n "$x" ] || { echo "build-awslc: $ver_file has no value for $v" >&2; exit 2; }
done
case "$sym" in *[!A-Za-z0-9_]*) echo "build-awslc: bad AWSLC_PREFIX_SYMBOL" >&2; exit 2 ;; esac

prefix="${AWSLC_PREFIX:-${XDG_CACHE_HOME:-$HOME/.cache}/awslc-go/$tag-default}"
stamp="$prefix/.awslc-go-build"
# The stamp names the release and the build recipe: a recipe change (here: local symbols renamed) rebuilds.
recipe=2
want="$tag $sha $sym recipe=$recipe"
if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$want" ] && [ -f "$prefix/lib/libcrypto.a" ]; then
  echo "build-awslc: $prefix is up to date" >&2
  echo "$prefix"
  exit 0
fi
# The prefix is either new, empty, or one this script installed into (it has the stamp). Anything else may
# hold files that are not ours, and a rebuild must never delete them: refuse before any work.
if [ -e "$prefix" ] && [ ! -f "$stamp" ]; then
  if [ ! -d "$prefix" ] || [ -n "$(ls -A "$prefix")" ]; then
    echo "build-awslc: $prefix exists, is not empty and was not made by this script (no .awslc-go-build):" >&2
    echo "build-awslc: refusing to install into it; set AWSLC_PREFIX to a new or empty directory" >&2
    exit 2
  fi
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/build-awslc.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
tarball="$work/aws-lc-$tag.tar.gz"
echo "build-awslc: fetching aws-lc $tag" >&2
curl -fsSL -o "$tarball" "https://github.com/aws/aws-lc/archive/refs/tags/$tag.tar.gz"
got=$(sha256sum "$tarball" | cut -d' ' -f1)
if [ "$got" != "$sha" ]; then
  echo "build-awslc: sha256 mismatch for $tag: got $got, AWSLC_VERSION says $sha" >&2
  exit 1
fi
mkdir -p "$work/src"
tar -xzf "$tarball" -C "$work/src" --strip-components=1
src="$work/src"

flags="-DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DBUILD_LIBSSL=OFF -DBUILD_TOOL=OFF"
flags="$flags -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_LIBDIR=lib"
export GOTOOLCHAIN=local GOFLAGS=-modcacherw

t0=$(date +%s)
echo "build-awslc: pass 1 (unprefixed, for the symbol list)" >&2
# shellcheck disable=SC2086
cmake -GNinja -S "$src" -B "$work/b1" $flags >"$work/b1.log" 2>&1 && ninja -C "$work/b1" crypto >>"$work/b1.log" 2>&1 ||
  { tail -n 40 "$work/b1.log" >&2; exit 1; }
lib1=$(find "$work/b1" -name libcrypto.a | head -n 1)
(cd "$src" && go run ./util/read_symbols.go -out "$work/symbols.txt" "$lib1") ||
  { echo "build-awslc: listing the symbols failed" >&2; exit 1; }
echo "build-awslc: $(wc -l < "$work/symbols.txt") symbols to prefix with ${sym}_" >&2

echo "build-awslc: pass 2 (BORINGSSL_PREFIX=$sym)" >&2
# Remove only what an earlier run of this script installed (the list below and AWS-LC's install tree:
# include/openssl, lib/crypto, lib/libcrypto.a); every other file under the prefix stays. The stamp stays
# too, marked incomplete: the prefix is still ours if this build fails, and never "up to date".
mkdir -p "$prefix"
echo "incomplete" > "$stamp"
rm -f "$prefix/symbols.txt" "$prefix/lib/libcrypto.a" "$prefix/lib/pkgconfig/awslc-go.pc"
rm -rf "$prefix/include/openssl" "$prefix/lib/crypto"
# shellcheck disable=SC2086
cmake -GNinja -S "$src" -B "$work/b2" $flags -DCMAKE_INSTALL_PREFIX="$prefix" \
  -DBORINGSSL_PREFIX="$sym" -DBORINGSSL_PREFIX_SYMBOLS="$work/symbols.txt" >"$work/b2.log" 2>&1 &&
  ninja -C "$work/b2" install >>"$work/b2.log" 2>&1 ||
  { tail -n 40 "$work/b2.log" >&2; exit 1; }
[ -f "$prefix/lib/libcrypto.a" ] || { echo "build-awslc: no $prefix/lib/libcrypto.a after install" >&2; exit 1; }
[ -f "$prefix/include/openssl/boringssl_prefix_symbols.h" ] ||
  { echo "build-awslc: the prefix header was not installed" >&2; exit 1; }
# Drop AWS-LC's own pkg-config files: only awslc-go.pc is meant to be found.
rm -f "$prefix/lib/pkgconfig/libcrypto.pc" "$prefix/lib/pkgconfig/libssl.pc" "$prefix/lib/pkgconfig/aws-lc.pc" \
  "$prefix/lib/pkgconfig/openssl.pc"
cp "$work/symbols.txt" "$prefix/symbols.txt"

# The prefix list holds global symbols only, so a few file-scope (local) symbols keep their EVP_/RSA_ names
# (DEFINE_DATA's helpers in crypto/fipsmodule/delocate.h, static functions such as
# RSA_generate_key_ex_maybe_fips). No other object can bind to a local symbol, but the contract is "no
# unprefixed EVP_/RSA_/ERR_ symbol", so rename them too. A rename touches only the symbol table: code and
# relocations refer to symbols by index, not by name.
nm "$prefix/lib/libcrypto.a" 2>/dev/null |
  awk -v p="${sym}_" 'NF >= 2 && $(NF-1) ~ /^[a-z]$/ && $NF ~ /^(EVP|RSA|ERR)_/ { print $NF, p $NF }' |
  sort -u >"$work/local.txt"
if [ -s "$work/local.txt" ]; then
  objcopy --redefine-syms="$work/local.txt" "$prefix/lib/libcrypto.a" ||
    { echo "build-awslc: renaming the local symbols failed" >&2; exit 1; }
  echo "build-awslc: renamed $(wc -l < "$work/local.txt") local EVP_/RSA_/ERR_ symbols with ${sym}_" >&2
fi
left=$(nm "$prefix/lib/libcrypto.a" 2>/dev/null | awk 'NF >= 2 && $NF ~ /^(EVP|RSA|ERR)_/' | wc -l)
[ "$left" -eq 0 ] || { echo "build-awslc: $left unprefixed EVP_/RSA_/ERR_ symbols left in the archive" >&2; exit 1; }

# The AWS-LC release number without the leading v, as awslc_version_string reports it.
num=${tag#v}
mkdir -p "$prefix/lib/pkgconfig"
cat > "$prefix/lib/pkgconfig/awslc-go.pc" <<EOF
# Generated by awslc-go scripts/build-awslc.sh from AWSLC_VERSION ($tag, commit $(val AWSLC_COMMIT)).
prefix=$prefix
includedir=\${prefix}/include
libdir=\${prefix}/lib
awslc_prefix=$sym

Name: awslc-go
Description: AWS-LC $tag libcrypto, static, symbols prefixed with ${sym}_
Version: $num
Cflags: -I\${includedir} -DBORINGSSL_PREFIX=$sym
Libs: \${libdir}/libcrypto.a -lpthread
EOF
echo "$want" > "$stamp"
echo "build-awslc: built $tag into $prefix in $(( $(date +%s) - t0 )) s" >&2
echo "$prefix"
