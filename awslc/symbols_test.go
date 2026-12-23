//go:build cgo && !awslc_fips

package awslc

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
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

// testBinarySymbols returns go tool nm's output for this package's test binary. A plain go test links its
// binary without a symbol table (cmd/go adds -s -w unless -c or -o is given); then the package is linked
// again with go test -c and the build settings of the running binary (its build info: flags such as
// -ldflags and -tags, and variables such as CGO_LDFLAGS). The test fails unless the relinked binary records
// exactly the same settings, so it never checks a link other than the one that runs.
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
	self, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("the test binary has no build info: it cannot be relinked with the same settings")
	}
	bin := filepath.Join(t.TempDir(), "awslc.test")
	args, env := relinkArgs(self.Settings)
	build := exec.Command("go", append(append([]string{"test", "-c", "-o", bin}, args...), ".")...)
	build.Env = append(os.Environ(), env...)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", build, err, b)
	}
	relinked, err := buildinfo.ReadFile(bin)
	if err != nil {
		t.Fatalf("build info of the relinked binary: %v", err)
	}
	if want, got := linkSettings(self.Settings), linkSettings(relinked.Settings); !slices.Equal(want, got) {
		t.Fatalf("the relinked binary has other build settings than the running one:\n running:  %q\n relinked: %q", want, got)
	}
	t.Logf("%s has no symbol table; checked %s, which has the same build settings",
		filepath.Base(os.Args[0]), strings.Join(build.Args, " "))
	out, stderr, err = nm(bin)
	if err != nil {
		t.Fatalf("go tool nm %s: %v\n%s", bin, err, stderr)
	}
	return out
}

// relinkArgs turns build settings into the go test flags and the environment that reproduce them: a key
// that starts with "-" is a build flag, any other key an environment variable. DefaultGODEBUG and vcs.* are
// results of the build, not inputs.
func relinkArgs(settings []debug.BuildSetting) (args, env []string) {
	for _, s := range settings {
		switch {
		case strings.HasPrefix(s.Key, "-"):
			args = append(args, s.Key+"="+s.Value)
		case s.Key == "DefaultGODEBUG" || strings.HasPrefix(s.Key, "vcs."):
		default:
			env = append(env, s.Key+"="+s.Value)
		}
	}
	return args, env
}

// linkSettings is the sorted key=value list of a binary's build settings, vcs.* left out.
func linkSettings(settings []debug.BuildSetting) []string {
	var out []string
	for _, s := range settings {
		if !strings.HasPrefix(s.Key, "vcs.") {
			out = append(out, s.Key+"="+s.Value)
		}
	}
	slices.Sort(out)
	return out
}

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
