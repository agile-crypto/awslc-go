//go:build cgo

package awslc

import (
	"os"
	"strings"
	"testing"
)

// TestCheckVersion checks that the linked AWS-LC is the release AWSLC_VERSION pins, that the headers this
// package was compiled with agree, and that a mismatch is reported.
func TestCheckVersion(t *testing.T) {
	if err := CheckVersion(); err != nil {
		t.Fatalf("CheckVersion() = %v", err)
	}
	b, err := os.ReadFile("../AWSLC_VERSION")
	if err != nil {
		t.Fatal(err)
	}
	var tag string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "AWSLC_TAG="); ok {
			tag = strings.TrimSpace(v)
		}
	}
	if tag == "" {
		t.Fatal("AWSLC_VERSION has no AWSLC_TAG")
	}
	want := "AWS-LC " + strings.TrimPrefix(tag, "v")
	if got := Version(); got != want {
		t.Errorf("Version() = %q, want %q (AWSLC_VERSION %s)", got, want, tag)
	}
	if got := BuildVersion(); got != want {
		t.Errorf("BuildVersion() = %q, want %q", got, want)
	}
	if FIPS() != fipsBuild {
		t.Errorf("FIPS() = %v in a build with fipsBuild = %v", FIPS(), fipsBuild)
	}
	if fipsBuild {
		t.Errorf("fipsBuild is true in the default flavour")
	}
	if err := checkVersion("AWS-LC 5.18.0", "AWS-LC 5.17.0", false, false); err == nil {
		t.Error("checkVersion accepted a runtime version that differs from the headers")
	}
	if err := checkVersion("AWS-LC 5.18.0", "AWS-LC 5.18.0", true, false); err == nil {
		t.Error("checkVersion accepted FIPS mode in a non-FIPS build")
	}
	if err := checkVersion("AWS-LC 5.18.0", "AWS-LC 5.18.0", false, false); err != nil {
		t.Errorf("checkVersion of matching values = %v", err)
	}
	if err := SelfTest(); err != nil {
		t.Errorf("SelfTest() = %v", err)
	}
	t.Logf("Version %q, BuildVersion %q, FIPS %v", Version(), BuildVersion(), FIPS())
}
