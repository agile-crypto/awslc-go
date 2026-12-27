//go:build cgo && awslc_fips

package awslc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The checks of R17 that the FIPS flavour runs in place of TestSymbolsArePrefixed (which needs the prefixed
// default archive and runs only there).

// TestFIPSModuleStaticallyLinked is the Security Policy's section 11.1 check of the static module: `nm` on
// the application shows awslc_version_string with type T, and the "show version" service returns
// "AWS-LC FIPS 4.0.0" (F-40). It runs `go tool nm` on this test binary (relinked with the same build settings
// when go test stripped its symbol table, as TestSymbolsArePrefixed does).
func TestFIPSModuleStaticallyLinked(t *testing.T) {
	out := testBinarySymbols(t)
	var line string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[len(f)-1] == "awslc_version_string" {
			line = strings.TrimSpace(l)
			if f[len(f)-2] != "T" {
				t.Errorf("awslc_version_string has type %s, want T (statically linked): %s", f[len(f)-2], line)
			}
		}
	}
	if line == "" {
		t.Fatal("go tool nm lists no awslc_version_string in the test binary")
	}
	if got := Version(); got != "AWS-LC FIPS 4.0.0" {
		t.Errorf("Version() = %q, want \"AWS-LC FIPS 4.0.0\"", got)
	}
	if !FIPS() {
		t.Error("FIPS() is false in the awslc_fips build")
	}
	t.Logf("F-40: go tool nm: %s; awslc_version_string() = %q; FIPS() = %v", line, Version(), FIPS())
}

// TestFIPSBinaryHasNoOpenSSL: no FIPS test binary of the module depends on ossl-go (`go list -deps -test
// -tags awslc_fips ./...` names no github.com/agile-crypto/ossl-go package), and this test binary loads no
// OpenSSL at run time (`readelf -d` lists no libcrypto.so or libssl.so as NEEDED). The module is not
// symbol-prefixed, so OpenSSL in the same process would take over its names (R17, F-33).
func TestFIPSBinaryHasNoOpenSSL(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "-test", "-tags", "awslc_fips", "./...")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps -test -tags awslc_fips ./...: %v\n%s", err, out)
	}
	pkgs := strings.Fields(string(out))
	self := false
	for _, p := range pkgs {
		if p == "github.com/agile-crypto/ossl-go" || strings.HasPrefix(p, "github.com/agile-crypto/ossl-go/") {
			t.Errorf("a FIPS test binary depends on %s", p)
		}
		if p == "github.com/agile-crypto/awslc-go/awslc" {
			self = true
		}
	}
	if !self {
		t.Fatalf("go list named %d packages, not github.com/agile-crypto/awslc-go/awslc: the check would prove nothing", len(pkgs))
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dyn, err := exec.Command("readelf", "-d", exe).CombinedOutput()
	if err != nil {
		t.Fatalf("readelf -d %s: %v\n%s", exe, err, dyn)
	}
	var needed []string
	for _, l := range strings.Split(string(dyn), "\n") {
		if !strings.Contains(l, "(NEEDED)") {
			continue
		}
		needed = append(needed, strings.TrimSpace(l[strings.Index(l, "(NEEDED)")+len("(NEEDED)"):]))
		if strings.Contains(l, "libcrypto.so") || strings.Contains(l, "libssl.so") {
			t.Errorf("the FIPS test binary loads OpenSSL: %s", strings.TrimSpace(l))
		}
	}
	if len(needed) == 0 {
		t.Fatalf("readelf -d lists no NEEDED entry for %s: the check would prove nothing", exe)
	}
	t.Logf("R17: %d packages in the FIPS test builds, none from ossl-go; NEEDED: %s", len(pkgs), strings.Join(needed, " "))
}
