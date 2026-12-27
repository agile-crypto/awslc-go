//go:build cgo && awslc_fips

package awslc

// The FIPS flavour (build tag awslc_fips) links the AWS-LC FIPS 4.0.0 module that `AWSLC_FLAVOUR=fips
// scripts/build-awslc.sh` builds exactly as its Security Policy (certificate #5596) section 11.1 says: static
// and unprefixed. Its awslc-go.pc carries -DBORINGSSL_FIPS, without which the service indicator reports every
// call approved, and names the archive by path. The module's symbols are not prefixed, so no binary that
// links this flavour may link ossl-go or OpenSSL (TestFIPSBinaryHasNoOpenSSL).
//
// -z now binds every libc function when the program starts, for the reason link.go gives (TestNoLazyBinding).

/*
#cgo pkg-config: awslc-go
#cgo LDFLAGS: -Wl,-z,now
#include <openssl/crypto.h>

#if !defined(BORINGSSL_FIPS)
#error "the awslc_fips build needs the FIPS module's awslc-go.pc (AWSLC_FLAVOUR=fips scripts/build-awslc.sh)"
#endif

static void awslc_link_init(void) { CRYPTO_library_init(); }
*/
import "C"

// fipsBuild is the flavour of this build: true for the FIPS module.
const fipsBuild = true

func init() {
	C.awslc_link_init()
}
