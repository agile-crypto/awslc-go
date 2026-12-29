#!/bin/sh
# build-awslc.sh: build the pinned AWS-LC (AWSLC_VERSION) as a static libcrypto.a and install it with an
# awslc-go.pc pkg-config file. Two flavours, each into its own prefix (so its own include path, DESIGN 6.2):
#
#   scripts/build-awslc.sh                      default flavour: v5.18.0, symbol-prefixed
#   AWSLC_FLAVOUR=fips scripts/build-awslc.sh   FIPS flavour: the AWS-LC FIPS 4.0.0 module, unprefixed
#   AWSLC_FLAVOUR=asan scripts/build-awslc.sh   the default flavour's archive built with Clang and AddressSanitizer
#                                               (-DASAN=1), for make asan only; never a release build
#   AWSLC_PREFIX=/some/dir scripts/build-awslc.sh
#
# Each run builds (or reuses) the archive and prints the install prefix on the last line. Then:
#   PKG_CONFIG_PATH="$prefix/lib/pkgconfig:$PKG_CONFIG_PATH" go test ./...                  (default)
#   PKG_CONFIG_PATH="$prefix/lib/pkgconfig:$PKG_CONFIG_PATH" go test -tags awslc_fips ./...  (FIPS)
# with a GOCACHE of the flavour's own: Go's cgo cache kept one archive's object behind a changed include path.
#
# FIPS flavour: the build its Security Policy (certificate #5596) section 11.1 gives, with no addition,
# deletion or alteration of the source set:
#   1. fetch the zip of commit AWSLC_FIPS_COMMIT and check its sha256 against AWSLC_FIPS_SHA256, the value the
#      section gives;
#   2. in the extracted tree: mkdir build; cd build; cmake -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo ..; make
#      (the full make; -j only runs it in parallel);
#   3. ./tool/bssl isfips must print 1, the section's check that the module operates in FIPS mode;
#   4. install the tree's include/ and build/crypto/libcrypto.a unchanged, with an awslc-go.pc whose Cflags
#      define BORINGSSL_FIPS (without it the service indicator reports every call approved) and whose Libs
#      name the archive by absolute path. The module is not prefixed: no binary that links it may link
#      ossl-go or OpenSSL.
#
# Default flavour, steps:
#   1. fetch the release tarball and check its sha256 against AWSLC_VERSION;
#   2. pass 1: an unprefixed static build, whose symbols util/read_symbols.go lists;
#   3. pass 2: the same build with BORINGSSL_PREFIX and BORINGSSL_PREFIX_SYMBOLS (AWS-LC's BUILDING.md,
#      "Building with Prefixed Symbols"), installed into $AWSLC_PREFIX; the few local (file-scope)
#      EVP_/RSA_/ERR_ symbols the prefix list leaves out are renamed in the archive with objcopy;
#   4. write $AWSLC_PREFIX/lib/pkgconfig/awslc-go.pc. Its Libs name the archive by absolute path, never
#      -L/-lcrypto: a -lcrypto next to ossl-go's -lcrypto could resolve OpenSSL's references to AWS-LC.
#
# Needs: curl, sha256sum, cmake, a C11/C++ compiler, perl and go; for the default flavour also tar, ninja, nm
# and objcopy (binutils); for the FIPS flavour also make.
#
# ASan mode (AWSLC_FLAVOUR=asan): the default flavour's steps, same release and prefix symbol, into its own
# prefix (<tag>-asan), with CC=${ASAN_CC:-clang}, CXX=${ASAN_CXX:-clang++} and -DASAN=1. AWS-LC's CMake
# refuses ASAN with any compiler but Clang, and a FIPS ASan build has no integrity check, so there is no FIPS
# ASan mode. Before CMake runs, the script links a one-line program with -fsanitize=address: a Clang without
# its ASan runtime (Debian and Ubuntu ship it in libclang-rt-<N>-dev) stops there with a message that says
# so, rather than at CMake's Threads probe, whose test program CMake links with the same flag and which then
# fails with "Could NOT find Threads". The asan mode prints pass 1's CMake configure output, so a CI log
# shows the Threads probe.
#
# AWSLC_PREFIX must be new, empty, or a directory this script installed into before (it holds the stamp
# file .awslc-go-build and the inventory .awslc-go-files); the script refuses any other directory. The
# build installs into a staging tree first; a rebuild then deletes or overwrites only the files the
# inventory lists, and refuses (exit 2, before any change) when the install would overwrite a file that is
# not on it. Files a caller adds anywhere under the prefix are never touched.
# scripts/test-build-awslc.sh checks this.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
ver_file="$root/AWSLC_VERSION"
val() { sed -n "s/^$1=//p" "$ver_file" | head -n 1; }
flavour="${AWSLC_FLAVOUR:-default}"
case "$flavour" in
  default)
    tag=$(val AWSLC_TAG)
    sha=$(val AWSLC_SHA256)
    sym=$(val AWSLC_PREFIX_SYMBOL)
    for v in tag sha sym; do
      eval "x=\$$v"
      [ -n "$x" ] || { echo "build-awslc: $ver_file has no value for $v" >&2; exit 2; }
    done
    case "$sym" in *[!A-Za-z0-9_]*) echo "build-awslc: bad AWSLC_PREFIX_SYMBOL" >&2; exit 2 ;; esac
    name="$tag-default"
    # The stamp names the release and the build recipe: a recipe change (here: the install inventory) rebuilds.
    recipe=3
    want="$tag $sha $sym recipe=$recipe"
    ;;
  asan)
    tag=$(val AWSLC_TAG)
    sha=$(val AWSLC_SHA256)
    sym=$(val AWSLC_PREFIX_SYMBOL)
    for v in tag sha sym; do
      eval "x=\$$v"
      [ -n "$x" ] || { echo "build-awslc: $ver_file has no value for $v" >&2; exit 2; }
    done
    case "$sym" in *[!A-Za-z0-9_]*) echo "build-awslc: bad AWSLC_PREFIX_SYMBOL" >&2; exit 2 ;; esac
    name="$tag-asan"
    recipe=1
    asan_cc="${ASAN_CC:-clang}"
    asan_cxx="${ASAN_CXX:-clang++}"
    want="$tag $sha $sym asan $asan_cc $asan_cxx recipe=$recipe"
    ;;
  fips)
    commit=$(val AWSLC_FIPS_COMMIT)
    sha=$(val AWSLC_FIPS_SHA256)
    branch=$(val AWSLC_FIPS_BRANCH)
    fipsver=$(val AWSLC_FIPS_VERSION)
    for v in commit sha branch fipsver; do
      eval "x=\$$v"
      [ -n "$x" ] || { echo "build-awslc: $ver_file has no value for $v (FIPS flavour)" >&2; exit 2; }
    done
    case "$commit" in *[!0-9a-f]*) echo "build-awslc: bad AWSLC_FIPS_COMMIT" >&2; exit 2 ;; esac
    tag="fips-$(echo "$commit" | cut -c1-8)"
    name="$tag"
    recipe=1
    want="fips $commit $sha recipe=$recipe"
    ;;
  *) echo "build-awslc: unknown AWSLC_FLAVOUR '$flavour' (default, fips or asan)" >&2; exit 2 ;;
esac

prefix="${AWSLC_PREFIX:-${XDG_CACHE_HOME:-$HOME/.cache}/awslc-go/$name}"
case "$prefix" in /*) ;; *) prefix="$PWD/$prefix" ;; esac
stamp="$prefix/.awslc-go-build"
inventory="$prefix/.awslc-go-files"
if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$want" ] && [ -f "$prefix/lib/libcrypto.a" ] && [ -f "$inventory" ]; then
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
# A rebuild deletes and overwrites only what the inventory lists. A stamped prefix without one (made by an
# older recipe, or damaged) cannot tell its files from a caller's: refuse rather than guess.
if [ -f "$stamp" ] && [ ! -f "$inventory" ]; then
  echo "build-awslc: $prefix has a stamp but no inventory (.awslc-go-files) of the files this script installed:" >&2
  echo "build-awslc: refusing to rebuild into it; remove the directory or set AWSLC_PREFIX to a new one" >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/build-awslc.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
export GOTOOLCHAIN=local GOFLAGS=-modcacherw
t0=$(date +%s)
stage="$work/stage"

if [ "$flavour" = fips ]; then
  zip="$work/aws-lc-$commit.zip"
  echo "build-awslc: fetching aws-lc $commit ($branch)" >&2
  curl -fsSL -o "$zip" "https://github.com/aws/aws-lc/archive/$commit.zip"
  got=$(sha256sum "$zip" | cut -d' ' -f1)
  if [ "$got" != "$sha" ]; then
    echo "build-awslc: sha256 mismatch for $commit.zip: got $got, AWSLC_VERSION (Security Policy 11.1) says $sha" >&2
    exit 1
  fi
  (cd "$work" && cmake -E tar xf "$zip") || { echo "build-awslc: extracting $commit.zip failed" >&2; exit 1; }
  src="$work/aws-lc-$commit"
  [ -f "$src/CMakeLists.txt" ] || { echo "build-awslc: $commit.zip did not extract to aws-lc-$commit" >&2; exit 1; }
  jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
  echo "build-awslc: Security Policy 11.1: cmake -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo ..; make (-j$jobs)" >&2
  mkdir "$src/build"
  (cd "$src/build" && cmake -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo .. && make -j"$jobs") >"$work/fips.log" 2>&1 ||
    { tail -n 40 "$work/fips.log" >&2; exit 1; }
  isfips=$(cd "$src/build" && ./tool/bssl isfips) || { echo "build-awslc: ./tool/bssl isfips failed" >&2; exit 1; }
  if [ "$isfips" != 1 ]; then
    echo "build-awslc: ./tool/bssl isfips printed '$isfips', not 1: the module is not in FIPS mode" >&2
    exit 1
  fi
  echo "build-awslc: ./tool/bssl isfips: $isfips" >&2
  mkdir -p "$stage/lib/pkgconfig"
  cp -R "$src/include" "$stage/include"
  cp "$src/build/crypto/libcrypto.a" "$stage/lib/libcrypto.a"
  cat > "$stage/lib/pkgconfig/awslc-go.pc" <<EOF
# Generated by awslc-go scripts/build-awslc.sh from AWSLC_VERSION ($branch, commit $commit): the Security
# Policy section 11.1 build, unprefixed; ./tool/bssl isfips printed $isfips.
prefix=$prefix
includedir=\${prefix}/include
libdir=\${prefix}/lib
awslc_fips_commit=$commit
awslc_fips_version=$fipsver

Name: awslc-go
Description: $fipsver libcrypto, static, unprefixed (FIPS 140-3 certificate 5596)
Version: fips-${fipsver##* }
Cflags: -I\${includedir} -DBORINGSSL_FIPS
Libs: \${libdir}/libcrypto.a -lpthread
EOF
else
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
if [ "$flavour" = asan ]; then
  # Both passes are built the same way, so the symbol list of pass 1 is the list of the archive pass 2
  # installs. The ASan runtime check comes first: without the runtime CMake fails later, at its Threads probe.
  printf 'int main(void) { return 0; }\n' > "$work/asan-check.c"
  if ! "$asan_cc" -fsanitize=address -o "$work/asan-check" "$work/asan-check.c" >"$work/asan-check.log" 2>&1; then
    cat "$work/asan-check.log" >&2
    echo "build-awslc: $asan_cc cannot link a program with -fsanitize=address: its ASan runtime is missing" >&2
    echo "build-awslc: (Debian, Ubuntu: libclang-rt-<N>-dev for clang-<N>); or set ASAN_CC and ASAN_CXX" >&2
    exit 1
  fi
  echo "build-awslc: asan mode: CC=$asan_cc CXX=$asan_cxx, -DASAN=1 ($("$asan_cc" --version | head -n 1))" >&2
  export CC="$asan_cc" CXX="$asan_cxx"
  flags="$flags -DASAN=1"
fi

echo "build-awslc: pass 1 (unprefixed, for the symbol list)" >&2
# shellcheck disable=SC2086
cmake -GNinja -S "$src" -B "$work/b1" $flags >"$work/b1.log" 2>&1 || { tail -n 40 "$work/b1.log" >&2; exit 1; }
if [ "$flavour" = asan ]; then
  echo "build-awslc: asan mode: pass 1 CMake configure output:" >&2
  sed 's/^/  cmake: /' "$work/b1.log" >&2
fi
ninja -C "$work/b1" crypto >>"$work/b1.log" 2>&1 || { tail -n 40 "$work/b1.log" >&2; exit 1; }
lib1=$(find "$work/b1" -name libcrypto.a | head -n 1)
(cd "$src" && go run ./util/read_symbols.go -out "$work/symbols.txt" "$lib1") ||
  { echo "build-awslc: listing the symbols failed" >&2; exit 1; }
echo "build-awslc: $(wc -l < "$work/symbols.txt") symbols to prefix with ${sym}_" >&2

echo "build-awslc: pass 2 (BORINGSSL_PREFIX=$sym)" >&2
# Pass 2 installs into a staging tree (DESTDIR), not into the prefix: every file this script installs is
# first complete in $stage, and only then copied in, with the inventory of what was copied.
# shellcheck disable=SC2086
cmake -GNinja -S "$src" -B "$work/b2" $flags -DCMAKE_INSTALL_PREFIX="$prefix" \
  -DBORINGSSL_PREFIX="$sym" -DBORINGSSL_PREFIX_SYMBOLS="$work/symbols.txt" >"$work/b2.log" 2>&1 &&
  DESTDIR="$work/destdir" ninja -C "$work/b2" install >>"$work/b2.log" 2>&1 ||
  { tail -n 40 "$work/b2.log" >&2; exit 1; }
mv "$work/destdir$prefix" "$stage"
[ -f "$stage/lib/libcrypto.a" ] || { echo "build-awslc: no lib/libcrypto.a after install" >&2; exit 1; }
[ -f "$stage/include/openssl/boringssl_prefix_symbols.h" ] ||
  { echo "build-awslc: the prefix header was not installed" >&2; exit 1; }
# AWS-LC's own pkg-config files are never installed: only awslc-go.pc is meant to be found.
rm -f "$stage/lib/pkgconfig/libcrypto.pc" "$stage/lib/pkgconfig/libssl.pc" "$stage/lib/pkgconfig/aws-lc.pc" \
  "$stage/lib/pkgconfig/openssl.pc"
cp "$work/symbols.txt" "$stage/symbols.txt"

# The prefix list holds global symbols only, so a few file-scope (local) symbols keep their EVP_/RSA_ names
# (DEFINE_DATA's helpers in crypto/fipsmodule/delocate.h, static functions such as
# RSA_generate_key_ex_maybe_fips). No other object can bind to a local symbol, but the contract is "no
# unprefixed EVP_/RSA_/ERR_ symbol", so rename them too. A rename touches only the symbol table: code and
# relocations refer to symbols by index, not by name.
nm "$stage/lib/libcrypto.a" 2>/dev/null |
  awk -v p="${sym}_" 'NF >= 2 && $(NF-1) ~ /^[a-z]$/ && $NF ~ /^(EVP|RSA|ERR)_/ { print $NF, p $NF }' |
  sort -u >"$work/local.txt"
if [ -s "$work/local.txt" ]; then
  objcopy --redefine-syms="$work/local.txt" "$stage/lib/libcrypto.a" ||
    { echo "build-awslc: renaming the local symbols failed" >&2; exit 1; }
  echo "build-awslc: renamed $(wc -l < "$work/local.txt") local EVP_/RSA_/ERR_ symbols with ${sym}_" >&2
fi
left=$(nm "$stage/lib/libcrypto.a" 2>/dev/null | awk 'NF >= 2 && $NF ~ /^(EVP|RSA|ERR)_/' | wc -l)
[ "$left" -eq 0 ] || { echo "build-awslc: $left unprefixed EVP_/RSA_/ERR_ symbols left in the archive" >&2; exit 1; }

# The AWS-LC release number without the leading v, as awslc_version_string reports it.
num=${tag#v}
asan_desc=""
[ "$flavour" != asan ] || asan_desc=", built with $asan_cc -fsanitize=address (-DASAN=1): for make asan only"
mkdir -p "$stage/lib/pkgconfig"
cat > "$stage/lib/pkgconfig/awslc-go.pc" <<EOF
# Generated by awslc-go scripts/build-awslc.sh from AWSLC_VERSION ($tag, commit $(val AWSLC_COMMIT)).
prefix=$prefix
includedir=\${prefix}/include
libdir=\${prefix}/lib
awslc_prefix=$sym

Name: awslc-go
Description: AWS-LC $tag libcrypto, static, symbols prefixed with ${sym}_$asan_desc
Version: $num
Cflags: -I\${includedir} -DBORINGSSL_PREFIX=$sym
Libs: \${libdir}/libcrypto.a -lpthread
EOF
fi

# Install. The inventory lists every file this script installed, one path relative to the prefix per line;
# it is the only list a rebuild deletes or overwrites from. Files a caller added anywhere under the prefix,
# inside include/openssl or lib/pkgconfig too, are not on it and are never touched.
(cd "$stage" && find . \( -type f -o -type l \) | sed 's|^\./||' | LC_ALL=C sort) > "$work/new.txt"
case "$(cat "$work/new.txt")" in *.awslc-go-*) echo "build-awslc: the install tree has a .awslc-go- file" >&2; exit 1 ;; esac
: > "$work/old.txt"
[ ! -f "$inventory" ] || LC_ALL=C sort -u "$inventory" > "$work/old.txt"
# A path the install writes that exists in the prefix but is not on the inventory is a caller's file:
# refuse before the prefix is changed.
LC_ALL=C comm -23 "$work/new.txt" "$work/old.txt" | while IFS= read -r f; do
  if [ -e "$prefix/$f" ] || [ -L "$prefix/$f" ]; then echo "$f"; fi
done > "$work/clash.txt"
if [ -s "$work/clash.txt" ]; then
  echo "build-awslc: $prefix holds $(wc -l < "$work/clash.txt") file(s) this script did not install at paths it" \
    "installs, first: $(head -n 1 "$work/clash.txt")" >&2
  echo "build-awslc: refusing to overwrite them; move them away or set AWSLC_PREFIX to a new directory" >&2
  exit 2
fi
mkdir -p "$prefix"
# Until the install is complete the stamp says incomplete (never "up to date"), and the inventory lists the
# old and the new files, so that a run cut short here leaves every file of ours on it.
echo "incomplete" > "$stamp"
LC_ALL=C sort -u "$work/old.txt" "$work/new.txt" > "$inventory"
# Files an earlier run installed and this one does not are removed; then the new files are copied in.
LC_ALL=C comm -23 "$work/old.txt" "$work/new.txt" | while IFS= read -r f; do
  rm -f "$prefix/$f"
done
while IFS= read -r f; do
  mkdir -p "$prefix/$(dirname "$f")"
  rm -f "$prefix/$f"
  cp -P "$stage/$f" "$prefix/$f"
done < "$work/new.txt"
cp "$work/new.txt" "$inventory"
echo "$want" > "$stamp"
echo "build-awslc: built $tag into $prefix in $(( $(date +%s) - t0 )) s ($(wc -l < "$inventory") files)" >&2
echo "$prefix"
