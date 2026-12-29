//go:build cgo

package awslc

import (
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// TestCheckVersion checks that the linked AWS-LC is the release AWSLC_VERSION pins, that the headers this
// package was compiled with agree, and that a mismatch is reported. In the FIPS flavour the pin is
// AWSLC_FIPS_VERSION ("AWS-LC FIPS 4.0.0") and fipsBuild is true; the checkVersion cases are the same.
func TestCheckVersion(t *testing.T) {
	if err := CheckVersion(); err != nil {
		t.Fatalf("CheckVersion() = %v", err)
	}
	b, err := os.ReadFile("../AWSLC_VERSION")
	if err != nil {
		t.Fatal(err)
	}
	var tag, fipsVersion string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "AWSLC_TAG="); ok {
			tag = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "AWSLC_FIPS_VERSION="); ok {
			fipsVersion = strings.TrimSpace(v)
		}
	}
	if tag == "" {
		t.Fatal("AWSLC_VERSION has no AWSLC_TAG")
	}
	want := "AWS-LC " + strings.TrimPrefix(tag, "v")
	if fipsBuild {
		if fipsVersion == "" {
			t.Fatal("AWSLC_VERSION has no AWSLC_FIPS_VERSION")
		}
		want, tag = fipsVersion, "AWSLC_FIPS_VERSION"
	}
	if got := Version(); got != want {
		t.Errorf("Version() = %q, want %q (AWSLC_VERSION %s)", got, want, tag)
	}
	if got := BuildVersion(); got != want {
		t.Errorf("BuildVersion() = %q, want %q", got, want)
	}
	if FIPS() != fipsBuild {
		t.Errorf("FIPS() = %v in a build with fipsBuild = %v", FIPS(), fipsBuild)
	}
	if fipsBuild != buildTagged("awslc_fips") {
		t.Errorf("fipsBuild is %v in a build whose awslc_fips tag is %v", fipsBuild, buildTagged("awslc_fips"))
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

// buildTagged reports whether this test binary was built with the build tag tag. It reads the build
// settings the go command records in the binary (-tags), not fipsBuild, so it checks fipsBuild independently.
func buildTagged(tag string) bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-tags" {
			return slices.Contains(strings.Split(s.Value, ","), tag)
		}
	}
	return false
}

// TestFIPSModeMatchesTag: FIPS() is true exactly in the awslc_fips build, in both flavours. The tag is read
// from the test binary's build settings, and fipsBuild must agree with it, so a FIPS() that followed
// fipsBuild and not the linked module would still fail in one of the two flavours (F-40).
func TestFIPSModeMatchesTag(t *testing.T) {
	tagged := buildTagged("awslc_fips")
	if FIPS() != tagged {
		t.Errorf("FIPS() = %v in a build whose awslc_fips tag is %v", FIPS(), tagged)
	}
	if fipsBuild != tagged {
		t.Errorf("fipsBuild = %v in a build whose awslc_fips tag is %v", fipsBuild, tagged)
	}
	t.Logf("F-40: build tag awslc_fips %v, FIPS() %v, Version() %q", tagged, FIPS(), Version())
}

// TestSelfTest: SelfTest runs the module's known-answer tests (BORINGSSL_self_test) in one cgo call and
// passes, in both flavours, and the module is still in the same FIPS mode after it.
func TestSelfTest(t *testing.T) {
	mode := FIPS()
	before := runtime.NumCgoCall()
	err := SelfTest()
	if n := runtime.NumCgoCall() - before; n != 1 {
		t.Errorf("SelfTest made %d cgo calls, want 1", n)
	}
	if err != nil {
		t.Fatalf("SelfTest() = %v", err)
	}
	if FIPS() != mode {
		t.Errorf("FIPS() changed from %v to %v across SelfTest", mode, FIPS())
	}
	t.Logf("SelfTest passed (FIPS %v, %s)", FIPS(), Version())
}
