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

	t.Run("ArenaSecret", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		p, secret := newProbe(t)
		a := newArena()
		a.secret(secret)
		a.free()
		Zero(secret)
		runtime.GC()
		if hits := p.Count(t); len(hits) != 0 {
			t.Fatalf("copies left after the arena's SECRET kind freed the buffer: %d: %v", len(hits), hits)
		}
		t.Log("copies left after the arena's SECRET kind: 0")
	})
}
