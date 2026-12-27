//go:build cgo

package awslc

import (
	"bytes"
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// The symbol-table helpers both flavours' link checks use: TestSymbolsArePrefixed (default flavour) and
// TestFIPSModuleStaticallyLinked (FIPS flavour).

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
