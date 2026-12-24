//go:build linux

package residue

import (
	"bytes"
	"crypto/rand"
	"os"
	"syscall"
	"testing"
	"time"
)

// TestScannerIgnoresNeedleInSignalFrames expects no hit when nothing but the probe holds the pattern while
// signals keep arriving during the scan. A signal saves every register in a frame on the thread's signal
// stack, which is Go heap the scan reads; a search that holds the needle in a register would then find
// its own needle there. A 48-byte pattern is used: its 16-byte needle is what bytes.Index keeps whole in
// one vector register.
func TestScannerIgnoresNeedleInSignalFrames(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	p := New(t, maskedRandom(t, 48))
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		pid := os.Getpid()
		for {
			select {
			case <-stop:
				return
			default:
			}
			// SIGURG is the Go runtime's preemption signal; it takes it and ignores it when it did not ask.
			syscall.Kill(pid, syscall.SIGURG)
			time.Sleep(20 * time.Microsecond)
		}
	}()
	defer func() { close(stop); <-done }()
	for i := 0; i < 400; i++ {
		if hits := p.Count(t); len(hits) != 0 {
			t.Fatalf("scan %d: hits with nothing planted, signals arriving during the scan: %v", i, hits)
		}
	}
}

// TestIndexNoVectorMatchesBytesIndex checks the scan's search against bytes.Index on random haystacks with
// planted needles, near misses, needles at both ends, zero pages and needles that start with zero bytes.
func TestIndexNoVectorMatchesBytesIndex(t *testing.T) {
	rnd := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	cases := 0
	for round := 0; round < 3000; round++ {
		n := 1 + round%40
		needle := rnd(n)
		if round%7 == 0 {
			needle[0] = 0
		}
		if round%11 == 0 {
			for i := range needle {
				needle[i] = 0xff * byte(i%2)
			}
		}
		hay := rnd(round % 300)
		if round%5 == 0 {
			hay = make([]byte, round%300) // zero page
		}
		switch {
		case len(hay) >= n && round%3 == 0:
			copy(hay[round%(len(hay)-n+1):], needle)
		case len(hay) >= n && round%3 == 1:
			copy(hay[len(hay)-n:], needle)
			hay[len(hay)-1] ^= 1 // near miss at the end
		}
		if got, want := indexNoVector(hay, needle), bytes.Index(hay, needle); got != want {
			t.Fatalf("round %d: indexNoVector = %d, bytes.Index = %d (needle %x, haystack %d bytes)", round, got, want, needle, len(hay))
		}
		cases++
	}
	t.Logf("%d cases agree with bytes.Index", cases)
}
