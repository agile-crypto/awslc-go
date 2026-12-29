#!/bin/sh
# consumer-check.sh: build and run a module that consumes awslc-go the way another repository would, in both
# flavours, by following RELEASING.md ("Using awslc-go from another module") and nothing else.
#
#   scripts/consumer-check.sh            both flavours: default, then fips
#   scripts/consumer-check.sh default    one flavour
#   scripts/consumer-check.sh fips
#
# For each flavour, in a new temporary directory outside this checkout:
#   1. a module example.com/awslc-consumer that requires github.com/agile-crypto/awslc-go, with a replace to
#      this checkout (a released consumer has no replace: it pins the tag);
#   2. the archive, built with the checkout's scripts/build-awslc.sh, run through sh from the directory go
#      list -m reports for the module (in a module cache that file is not executable), into the flavour's
#      own prefix (AWSLC_PREFIX, default ~/.cache/awslc-go/<name>, which the script reuses when it is up to
#      date), with PKG_CONFIG_PATH set to that prefix's awslc-go.pc only;
#   3. go build with the flavour's own GOCACHE (and -tags awslc_fips for the FIPS flavour), then the program:
#      it signs and verifies with Ed25519, seals and opens with AES-256-GCM, checks that a changed message or
#      ciphertext fails, and checks that awslc.FIPS() and NewContext(RequireApproved) match the flavour (the
#      first shows which archive is linked, the second that the build tag was set).
# It exits non-zero if any step fails. CONSUMER_KEEP=1 keeps the temporary directories.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cache="${XDG_CACHE_HOME:-$HOME/.cache}/awslc-go"
flavours="${1:-default fips}"

check() {
  flavour=$1
  work=$(mktemp -d "${TMPDIR:-/tmp}/awslc-consumer-$flavour.XXXXXX")
  case "$work" in "$root"/*) echo "consumer-check: $work is inside the checkout" >&2; exit 2 ;; esac
  if [ "${CONSUMER_KEEP:-}" != 1 ]; then
    trap 'rm -rf "$work"' EXIT INT TERM
  fi
  echo "consumer-check: $flavour flavour in $work"

  mkdir -p "$work/consumer"
  cat > "$work/consumer/go.mod" <<EOF
module example.com/awslc-consumer

go 1.25

require github.com/agile-crypto/awslc-go v0.1.0

replace github.com/agile-crypto/awslc-go => $root
EOF
  cat > "$work/consumer/main.go" <<'EOF'
// Command awslc-consumer is consumer-check.sh's program: one module using awslc-go as a dependency.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/agile-crypto/awslc-go/awslc"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "awslc-consumer:", err)
		os.Exit(1)
	}
}

func run() error {
	wantFIPS := len(os.Args) > 1 && os.Args[1] == "fips"
	if awslc.FIPS() != wantFIPS {
		return fmt.Errorf("FIPS() = %v in the %s flavour", awslc.FIPS(), os.Args[1])
	}
	fmt.Printf("awslc-consumer: %s (FIPS %v)\n", awslc.Version(), awslc.FIPS())
	// The build tag, not only the linked archive: RequireApproved constructs only in an awslc_fips build.
	strict, err := awslc.NewContext(awslc.RequireApproved)
	if wantFIPS {
		if err != nil {
			return fmt.Errorf("NewContext(RequireApproved) in the fips flavour: %w (built without -tags awslc_fips?)", err)
		}
		strict.Close()
	} else if !errors.Is(err, awslc.ErrUnavailable) {
		return fmt.Errorf("NewContext(RequireApproved) in the default flavour = %v, want ErrUnavailable", err)
	}

	msg := []byte("a consumer of awslc-go")
	k, err := awslc.Default.GenerateKey(awslc.Ed25519)
	if err != nil {
		return err
	}
	defer k.Close()
	sig, err := k.Sign(msg, nil)
	if err != nil {
		return err
	}
	pub, err := k.Public()
	if err != nil {
		return err
	}
	defer pub.Close()
	if err := pub.Verify(msg, sig, nil); err != nil {
		return fmt.Errorf("Ed25519 Verify: %w", err)
	}
	if err := pub.Verify(append(msg, '!'), sig, nil); !errors.Is(err, awslc.ErrVerification) {
		return fmt.Errorf("Ed25519 Verify of another message = %v, want ErrVerification", err)
	}
	fmt.Printf("awslc-consumer: Ed25519 sign and verify: ok (%d-byte signature)\n", len(sig))

	key := make([]byte, 32)
	a, err := awslc.Default.NewAEAD(awslc.AES256GCM, key)
	if err != nil {
		return err
	}
	defer a.Close()
	nonce := make([]byte, a.NonceSize())
	ct, err := a.SealErr(nil, nonce, msg, []byte("aad"))
	if err != nil {
		return err
	}
	pt, err := a.Open(nil, nonce, ct, []byte("aad"))
	if err != nil {
		return fmt.Errorf("AES-256-GCM Open: %w", err)
	}
	if !bytes.Equal(pt, msg) {
		return errors.New("AES-256-GCM Open returned other bytes")
	}
	ct[0] ^= 1
	if _, err := a.Open(nil, nonce, ct, []byte("aad")); !errors.Is(err, awslc.ErrVerification) {
		return fmt.Errorf("AES-256-GCM Open of a changed ciphertext = %v, want ErrVerification", err)
	}
	fmt.Printf("awslc-consumer: AES-256-GCM seal and open: ok (%d-byte ciphertext)\n", len(ct))
	return nil
}
EOF

  cd "$work/consumer"
  # The consumer's own environment: nothing from the caller's Go or pkg-config setup.
  unset GOFLAGS CGO_CFLAGS CGO_LDFLAGS
  export GOTOOLCHAIN=local GOWORK=off
  go mod tidy
  # RELEASING.md, step 2: the module's own build script, from where Go put the module.
  dir=$(go list -m -f '{{.Dir}}' github.com/agile-crypto/awslc-go)
  [ -f "$dir/scripts/build-awslc.sh" ] || { echo "consumer-check: no scripts/build-awslc.sh in $dir" >&2; exit 1; }
  prefix=$(AWSLC_FLAVOUR=$flavour sh "$dir/scripts/build-awslc.sh") ||
    { echo "consumer-check: $flavour: scripts/build-awslc.sh failed" >&2; exit 1; }
  prefix=$(printf '%s\n' "$prefix" | tail -n 1)
  [ -f "$prefix/lib/pkgconfig/awslc-go.pc" ] || { echo "consumer-check: no awslc-go.pc under $prefix" >&2; exit 1; }
  # RELEASING.md, step 3: that awslc-go.pc only, the flavour's own GOCACHE, the tag for FIPS.
  export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
  export GOCACHE="$cache/gocache-$flavour"
  tags=""
  [ "$flavour" = default ] || tags="-tags=awslc_fips"
  echo "consumer-check: $flavour: PKG_CONFIG_PATH=$PKG_CONFIG_PATH GOCACHE=$GOCACHE $tags"
  # shellcheck disable=SC2086
  go build $tags -o "$work/awslc-consumer" .
  "$work/awslc-consumer" "$flavour"
  echo "consumer-check: $flavour flavour: passed"
  cd "$root"
  if [ "${CONSUMER_KEEP:-}" != 1 ]; then
    rm -rf "$work"
    trap - EXIT INT TERM
  fi
}

for f in $flavours; do
  case "$f" in
    default | fips) (check "$f") ;;
    *) echo "consumer-check: unknown flavour '$f' (default or fips)" >&2; exit 2 ;;
  esac
done
echo "consumer-check: passed ($flavours)"
