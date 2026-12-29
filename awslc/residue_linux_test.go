//go:build cgo && linux

package awslc

import (
	"crypto/rand"
	"runtime"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// TestResidueScannerFindsPlantedCopy is the scanner's control test: it must see a secret that a C buffer
// kept after a plain free, before any residue test relies on a clean result. Through the arena's SECRET kind,
// which wipes before it frees, the same pattern must be gone. Each case runs in its own process.
func TestResidueScannerFindsPlantedCopy(t *testing.T) {
	newProbe := func(t *testing.T) (*residue.Probe, []byte) {
		m := make([]byte, 64)
		if _, err := rand.Read(m); err != nil {
			t.Fatal(err)
		}
		p := residue.New(t, m)
		secret := make([]byte, 64)
		p.Plain(secret)
		return p, secret
	}

	t.Run("PlainFree", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		p, secret := newProbe(t)
		testPlantPlainFree(secret)
		Zero(secret)
		runtime.GC()
		hits := p.Count(t)
		if len(hits) == 0 {
			t.Fatal("the scanner found no copy of a secret freed with plain free(): it cannot see a leak")
		}
		t.Logf("copies left by plain free(): %d: %v", len(hits), hits)
	})

	// AWS-LC's OPENSSL_free wipes every allocation itself, so with its default allocator a missing arena
	// wipe leaves nothing to find. Both arena cases therefore run with OPENSSL_malloc and OPENSSL_free made
	// plain malloc and free (testPlainOpenSSLMem): then only the arena's own wipe stands between the secret
	// and the freed heap. ArenaBytes is the control on that same path: the BYTES kind is not wiped, and the
	// scanner must find it.
	//
	// Right after the copy the thread signals itself (testSignalSelf, on the same OS thread): the kernel
	// saves every register in a signal frame on the thread's signal stack, which is Go heap the scanner
	// reads. A copy that leaves the secret in vector registers (glibc's memcpy: ymm16/ymm17 on AVX-512, q2/q3
	// on arm64) shows up there on every run, not only when the runtime happens to preempt the thread
	// (awslc-go#14 review F32).
	arenaCase := func(t *testing.T, kind int) []residue.Hit {
		if !testPlainOpenSSLMem() {
			t.Fatal("CRYPTO_set_mem_functions refused the plain allocator")
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		p, secret := newProbe(t)
		a := newArena()
		a.copy(secret, kind)
		testSignalSelf()
		a.free()
		Zero(secret)
		runtime.GC()
		return p.Count(t)
	}

	t.Run("ArenaBytes", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		hits := arenaCase(t, arenaBytes)
		if len(hits) == 0 {
			t.Fatal("the scanner found no copy after the arena freed an unwiped BYTES copy: the SECRET case below proves nothing")
		}
		t.Logf("copies left after the arena's BYTES kind (not wiped, control): %d: %v", len(hits), hits)
	})

	t.Run("ArenaSecret", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		if hits := arenaCase(t, arenaSecret); len(hits) != 0 {
			t.Fatalf("copies left after the arena's SECRET kind freed the buffer: %d: %v", len(hits), hits)
		}
		t.Log("copies left after the arena's SECRET kind: 0")
	})
}
