//go:build cgo && !awslc_fips

package awslc

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// prefixSymbol is AWSLC_VERSION's AWSLC_PREFIX_SYMBOL: every AWS-LC symbol of the non-FIPS archive starts
// with it and an underscore.
const prefixSymbol = "awslc_5_18_0"

// unprefixedAWSLC matches the AWS-LC names that, left unprefixed, take over OpenSSL's names in a binary that
// also links ossl-go. In this package's test binary nothing else defines or references them.
var unprefixedAWSLC = regexp.MustCompile(`^(EVP|RSA|ERR)_`)

// testBinarySymbols returns go tool nm's output for this package's test binary. go test runs a binary
// linked without its symbol table; then the same package is linked again with go test -c, which keeps it.
func testBinarySymbols(t *testing.T) []byte {
	t.Helper()
	nm := func(bin string) ([]byte, string, error) {
		cmd := exec.Command("go", "tool", "nm", bin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		return out, stderr.String(), err
	}
	out, stderr, err := nm(os.Args[0])
	if err == nil {
		return out
	}
	if !strings.Contains(stderr, "no symbol") {
		t.Fatalf("go tool nm %s: %v\n%s", os.Args[0], err, stderr)
	}
	bin := filepath.Join(t.TempDir(), "awslc.test")
	build := exec.Command("go", "test", "-c", "-o", bin, ".")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, b)
	}
	t.Logf("%s has no symbol table; checked a go test -c build of this package", filepath.Base(os.Args[0]))
	out, stderr, err = nm(bin)
	if err != nil {
		t.Fatalf("go tool nm %s: %v\n%s", bin, err, stderr)
	}
	return out
}

// TestSymbolsArePrefixed runs go tool nm on this package's test binary. It fails on any global or undefined
// EVP_, RSA_ or ERR_ symbol, and it requires at least one defined prefixed AWS-LC symbol, so a binary that
// links no AWS-LC code cannot pass. Local symbols (a lower-case kind: file-scope statics inside AWS-LC, such
// as EVP_MD_pctx_ops_once) are logged and not counted: a linker never binds another object's reference to a
// local symbol, so they cannot take over OpenSSL's names.
func TestSymbolsArePrefixed(t *testing.T) {
	out := testBinarySymbols(t)
	var bad, local []string
	defined := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		name, kind := f[len(f)-1], f[len(f)-2]
		if unprefixedAWSLC.MatchString(name) {
			if isLocal(kind) {
				local = append(local, kind+" "+name)
			} else {
				bad = append(bad, kind+" "+name)
			}
		}
		if strings.HasPrefix(name, prefixSymbol+"_") && kind != "U" {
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
		t.Errorf("no defined %s_ symbol in the test binary: AWS-LC is not linked, or not prefixed with %s", prefixSymbol, prefixSymbol)
	}
	t.Logf("defined %s_ symbols: %d; global or undefined unprefixed EVP_/RSA_/ERR_ symbols: %d", prefixSymbol, defined, len(bad))
	if len(local) > 0 {
		t.Logf("local (file-scope) unprefixed symbols, not bindable from outside their object: %s", strings.Join(local, ", "))
	}
}

// isLocal reports whether an nm symbol kind is local: nm prints local symbols in lower case (t, d, b, r),
// global ones in upper case, and undefined ones as U.
func isLocal(kind string) bool {
	return len(kind) == 1 && kind[0] >= 'a' && kind[0] <= 'z'
}
