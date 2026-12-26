//go:build linux

package residue

import (
	"bytes"
	"crypto/rand"
	"fmt"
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

// TestScannerNeverReadsItsOwnMappings expects Count to read no byte of the probe's own mappings (the plain
// needle and the scan buffer). Reading the needle's mapping puts the plain pattern in the scan buffer, and
// the search's vector loads of that chunk (bytes.IndexByte) then hold the pattern in a register; a signal
// that arrives meanwhile saves that register in a frame on the thread's signal stack, which is Go heap, and
// a later scan finds the pattern there. Dropping the hits that fall inside the probe's mappings, after the
// read, cannot help: the copy is in the signal frame, outside them.
func TestScannerNeverReadsItsOwnMappings(t *testing.T) {
	p := New(t, maskedRandom(t, 48))
	own := p.ownRanges()
	if len(own) != 2 {
		t.Fatalf("ownRanges = %v, want the needle's and the scan buffer's mappings", own)
	}
	pg := uint64(os.Getpagesize())
	for _, o := range own {
		if o[0]%pg != 0 || o[1]%pg != 0 || o[1] <= o[0] {
			t.Fatalf("own range [%#x, %#x) is not whole pages: the rest of its page would be read", o[0], o[1])
		}
	}
	var bad []string
	reads := 0
	readHook = func(off, n uint64) {
		reads++
		for _, o := range own {
			if off < o[1] && o[0] < off+n {
				bad = append(bad, fmt.Sprintf("read [%#x, %#x) overlaps [%#x, %#x)", off, off+n, o[0], o[1]))
			}
		}
	}
	defer func() { readHook = nil }()
	_ = p.Count(t)
	if reads == 0 {
		t.Fatal("Count read nothing")
	}
	if len(bad) != 0 {
		t.Fatalf("Count read the probe's own mappings: %v", bad)
	}
}

// TestScannerFindsPatternNextToItsOwnMappings plants the pattern on both sides of the probe's mappings, in
// anonymous mappings the kernel may merge with them into one region, and expects the scan to find both: the
// probe's mappings are cut out of a region, the rest of the region is still read.
func TestScannerFindsPatternNextToItsOwnMappings(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	p := New(t, maskedRandom(t, 48))
	pg := uint64(os.Getpagesize())
	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	plain := make([]byte, p.Len())
	var planted []uint64
	for _, o := range p.ownRanges() {
		for _, at := range []uint64{o[0] - pg, o[1]} {
			if mmapFixedNoReplace(at, pg) != nil {
				continue // the page next to it is taken: nothing to plant there
			}
			p.Plain(plain)
			_, err := mem.WriteAt(plain, int64(at))
			clear(plain)
			if err != nil {
				t.Fatalf("planting at %#x: %v", at, err)
			}
			planted = append(planted, at)
		}
	}
	if len(planted) == 0 {
		t.Fatal("setup: no free page next to the probe's mappings")
	}
	hits := p.Count(t)
	for _, a := range planted {
		found := false
		for _, h := range hits {
			if uint64(h.Addr) == a+headSkip {
				found = true
			}
		}
		if !found {
			t.Errorf("the copy planted at %#x was not found; hits %v", a, hits)
		}
	}
	t.Logf("%d copies planted next to the probe's mappings, hits %v", len(planted), hits)
}

// mmapFixedNoReplace maps n bytes of private anonymous memory at exactly addr, or fails. The pages stay
// mapped until the process ends (the test runs in a child process).
func mmapFixedNoReplace(addr, n uint64) error {
	const mapFixedNoReplace = 0x100000 // MAP_FIXED_NOREPLACE, Linux 4.17
	r, _, e := syscall.Syscall6(syscall.SYS_MMAP, uintptr(addr), uintptr(n),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|mapFixedNoReplace, ^uintptr(0), 0)
	if e != 0 {
		return e
	}
	if uint64(r) != addr { // a kernel older than 4.17 takes the flag as a hint
		syscall.Syscall(syscall.SYS_MUNMAP, r, uintptr(n), 0)
		return syscall.EEXIST
	}
	return nil
}

// TestCutOut checks that cutOut removes exactly the probe's ranges from a region and keeps the rest.
func TestCutOut(t *testing.T) {
	own := [][2]uint64{{0x2000, 0x3000}, {0x5000, 0x6000}}
	for _, c := range []struct {
		lo, hi uint64
		want   [][2]uint64
	}{
		{0x0000, 0x1000, [][2]uint64{{0x0000, 0x1000}}},                                     // apart
		{0x1000, 0x2000, [][2]uint64{{0x1000, 0x2000}}},                                     // ends where own starts
		{0x3000, 0x4000, [][2]uint64{{0x3000, 0x4000}}},                                     // starts where own ends
		{0x2000, 0x3000, nil},                                                               // is own
		{0x1000, 0x4000, [][2]uint64{{0x1000, 0x2000}, {0x3000, 0x4000}}},                   // own in the middle
		{0x2000, 0x4000, [][2]uint64{{0x3000, 0x4000}}},                                     // own at the start
		{0x1000, 0x3000, [][2]uint64{{0x1000, 0x2000}}},                                     // own at the end
		{0x2800, 0x2900, nil},                                                               // inside own
		{0x1000, 0x7000, [][2]uint64{{0x1000, 0x2000}, {0x3000, 0x5000}, {0x6000, 0x7000}}}, // both
	} {
		got := cutOut(c.lo, c.hi, own)
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("cutOut(%#x, %#x) = %x, want %x", c.lo, c.hi, got, c.want)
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
