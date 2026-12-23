//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import "fmt"

// Version returns the version string of the AWS-LC linked into this binary, for example "AWS-LC 5.18.0".
func Version() string { return C.GoString(C.awslc_runtime_version()) }

// BuildVersion returns the version string of the AWS-LC headers this package was compiled against.
func BuildVersion() string { return C.GoString(C.awslc_build_version()) }

// FIPS reports whether the linked AWS-LC is the FIPS module (FIPS_mode()). It is false in the default
// flavour, which is the non-FIPS build.
func FIPS() bool { return C.awslc_fips_mode() == 1 }

// CheckVersion returns an error when the linked AWS-LC is not the release the headers belong to, or when
// its FIPS mode does not match this build's flavour (the awslc_fips build tag).
func CheckVersion() error {
	return checkVersion(BuildVersion(), Version(), FIPS(), fipsBuild)
}

func checkVersion(build, runtime string, fipsMode, fipsFlavour bool) error {
	if build != runtime {
		return fmt.Errorf("awslc: compiled against %q, linked %q", build, runtime)
	}
	if fipsMode != fipsFlavour {
		return fmt.Errorf("awslc: FIPS_mode() is %v in a build whose flavour is FIPS %v", fipsMode, fipsFlavour)
	}
	return nil
}

// SelfTest runs AWS-LC's known-answer self tests (BORINGSSL_self_test). It returns an *Error when one
// fails.
func SelfTest() error {
	res := C.awslc_self_test()
	return resultError("SelfTest", &res)
}
