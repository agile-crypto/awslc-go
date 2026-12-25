//go:build cgo && !awslc_fips

package awslc

import (
	"bufio"
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// unprefixedAWSLC matches the AWS-LC names that, left unprefixed, take over OpenSSL's names in a binary that
// also links ossl-go. In this package's test binary nothing else defines or references them.
var unprefixedAWSLC = regexp.MustCompile(`^(EVP|RSA|ERR)_`)

// pinnedValue returns key's value in ../AWSLC_VERSION, the file scripts/build-awslc.sh builds from, so the
// tests follow a version bump without being edited.
func pinnedValue(t *testing.T, key string) string {
	t.Helper()
	b, err := os.ReadFile("../AWSLC_VERSION")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("AWSLC_VERSION has no %s", key)
	return ""
}

// testBinarySymbols, relinkArgs and linkSettings are in binsyms_test.go, shared with the FIPS flavour's
// TestFIPSModuleStaticallyLinked.

// TestSymbolsArePrefixed runs go tool nm on this package's test binary. It fails on every EVP_, RSA_ or ERR_
// symbol, whatever its kind (global, undefined or local), and it requires at least one defined symbol with
// the prefix AWSLC_VERSION pins, so a binary that links no AWS-LC code cannot pass.
func TestSymbolsArePrefixed(t *testing.T) {
	prefix := pinnedValue(t, "AWSLC_PREFIX_SYMBOL")
	out := testBinarySymbols(t)
	var bad []string
	defined := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		name, kind := f[len(f)-1], f[len(f)-2]
		if unprefixedAWSLC.MatchString(name) {
			bad = append(bad, kind+" "+name)
		}
		if strings.HasPrefix(name, prefix+"_") && kind != "U" {
			defined++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		n := len(bad)
		if n > 20 {
			bad = bad[:20]
		}
		t.Errorf("%d unprefixed AWS-LC symbols in the test binary, among them:\n%s", n, strings.Join(bad, "\n"))
	}
	if defined == 0 {
		t.Errorf("no defined %s_ symbol in the test binary: AWS-LC is not linked, or not prefixed with %s", prefix, prefix)
	}
	t.Logf("defined %s_ symbols: %d; unprefixed EVP_/RSA_/ERR_ symbols of any kind: %d", prefix, defined, len(bad))
}
