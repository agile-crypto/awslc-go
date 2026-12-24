//go:build cgo && !awslc_fips

package awslc

// The non-FIPS flavour links the static, symbol-prefixed AWS-LC that scripts/build-awslc.sh builds. Its
// awslc-go.pc carries -DBORINGSSL_PREFIX, so every AWS-LC name this package's C code uses is renamed to the
// prefixed symbol, and Libs names the archive by path, so nothing here resolves against another libcrypto.
//
// -z now binds every libc function when the program starts. Bound lazily, a function's first call goes
// through glibc's resolver, which saves the caller's vector registers on the thread's stack and leaves them
// there; AWS-LC calls memcpy, memset and calloc with key material in those registers, so the first such
// call of a process left a copy of a password or key in dead stack, where AWSLC_END's register clear cannot
// reach it (TestNoLazyBinding).

/*
#cgo pkg-config: awslc-go
#cgo LDFLAGS: -Wl,-z,now
#include <openssl/crypto.h>

static void awslc_link_init(void) { CRYPTO_library_init(); }
*/
import "C"

// fipsBuild is the flavour of this build: false for the default, symbol-prefixed, non-FIPS archive.
const fipsBuild = false

func init() {
	C.awslc_link_init()
}
