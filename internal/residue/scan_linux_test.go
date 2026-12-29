//go:build linux

package residue

import (
	"bytes"
	"crypto/rand"
	"os"
	"runtime"
	"testing"
)

func maskedRandom(t *testing.T, n int) []byte {
	t.Helper()
	m := make([]byte, n)
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	return m // random either way; it stands for pattern ^ 0xA5
}

// TestScannerFindsPatternPastItsHead plants the plain pattern in ordinary Go memory with its first 32 bytes
// overwritten, as a freed glibc chunk has them, and expects the scanner to find it.
func TestScannerFindsPatternPastItsHead(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	p := New(t, maskedRandom(t, 64))
	plain := make([]byte, 64)
	p.Plain(plain)
	for i := range 32 {
		plain[i] = 0
	}
	hits := p.Count(t)
	if len(hits) == 0 {
		t.Fatal("the scanner did not find a pattern planted on the Go heap")
	}
	t.Logf("planted copy found: %v", hits)
	runtime.KeepAlive(plain)
}

// TestScannerIgnoresItsOwnMemory expects no hit when nothing but the probe holds the pattern: the masked copy
// on the Go heap and the probe's own mappings must not count.
func TestScannerIgnoresItsOwnMemory(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	p := New(t, maskedRandom(t, 64))
	if hits := p.Count(t); len(hits) != 0 {
		t.Fatalf("hits with nothing planted: %v", hits)
	}
	// Twice: Count must leave nothing behind it can find later.
	if hits := p.Count(t); len(hits) != 0 {
		t.Fatalf("hits on the second scan: %v", hits)
	}
}

// TestScannerSeesWipedCopyAsGone plants a copy, wipes it and expects the hit to go away.
func TestScannerSeesWipedCopyAsGone(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	p := New(t, maskedRandom(t, 64))
	plain := make([]byte, 64)
	p.Plain(plain)
	if len(p.Count(t)) == 0 {
		t.Fatal("setup: planted copy not found")
	}
	clear(plain)
	if hits := p.Count(t); len(hits) != 0 {
		t.Fatalf("hits after the copy was wiped: %v", hits)
	}
	runtime.KeepAlive(plain)
}

// TestRunInChildRunsTheTestInAChild checks the child runner itself: the body runs in another process, and
// only there.
func TestRunInChildRunsTheTestInAChild(t *testing.T) {
	parent := os.Getpid()
	if !RunInChild(t) {
		if InChild() {
			t.Fatal("RunInChild returned false inside the child")
		}
		return
	}
	if !InChild() {
		t.Fatal("RunInChild returned true outside a child")
	}
	if os.Getpid() == parent && os.Getenv(childEnv) == "" {
		t.Fatal("the body ran in the parent process")
	}
	if !bytes.Equal([]byte(os.Getenv(childEnv)), []byte(t.Name())) {
		t.Fatalf("child marker %q, want %q", os.Getenv(childEnv), t.Name())
	}
}
