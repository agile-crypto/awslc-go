//go:build cgo && !awslc_fips

package awslc

// The non-FIPS flavour links the static, symbol-prefixed AWS-LC that scripts/build-awslc.sh builds. Its
// awslc-go.pc carries -DBORINGSSL_PREFIX, so every AWS-LC name this package's C code uses is renamed to the
// prefixed symbol, and Libs names the archive by path, so nothing here resolves against another libcrypto.

/*
#cgo pkg-config: awslc-go
#include <openssl/crypto.h>

static void awslc_link_init(void) { CRYPTO_library_init(); }
*/
import "C"

// fipsBuild is the flavour of this build: false for the default, symbol-prefixed, non-FIPS archive.
const fipsBuild = false

func init() {
	C.awslc_link_init()
}
