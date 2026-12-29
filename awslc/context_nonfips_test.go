//go:build !awslc_fips

package awslc

import (
	"errors"
	"testing"
)

// TestRequireApprovedRefusedInNonFIPSBuild checks that a strict context is never built where the FIPS
// module is not linked: there is nothing to approve with. The file's build constraint keeps it out of the
// FIPS flavour, where RequireApproved must construct; scripts/ci.sh lists it as not applicable there.
func TestRequireApprovedRefusedInNonFIPSBuild(t *testing.T) {
	if fipsBuild {
		t.Fatal("fipsBuild is true in a build without the awslc_fips tag")
	}
	c, err := NewContext(RequireApproved)
	if err == nil || c != nil {
		t.Fatalf("NewContext(RequireApproved) = %v, %v; want nil and an error", c, err)
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("error %v does not wrap ErrUnavailable", err)
	}
}
