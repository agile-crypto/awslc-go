//go:build linux

package residue

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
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
// the same anonymous region as them, and expects the scan to find every copy and nothing else: the probe's
// mappings are cut out of a region, the rest of the region is still read. The test maps one contiguous region
// itself, [plant][needle][plant][plant][scan buffer][plant], and puts the probe's needle and scan buffer
// inside it, so the layout does not depend on which addresses next to a kernel-chosen mapping are free. One
// mmap is one region of /proc/self/maps: the case where the kernel merged the probe's mappings with their
// neighbours.
func TestScannerFindsPatternNextToItsOwnMappings(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	masked := maskedRandom(t, 48)
	pg := os.Getpagesize()
	nlen := (len(masked) + pg - 1) / pg * pg
	nAt := pg                // the needle's pages
	bAt := nAt + nlen + 2*pg // the scan buffer
	size := bAt + scanBufSize + pg
	region, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(region)
	p := &Probe{
		masked: masked,
		needle: region[nAt : nAt+len(masked) : nAt+nlen],
		buf:    region[bAt : bAt+scanBufSize : bAt+scanBufSize],
	}
	base := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(region))))
	own := p.ownRanges()
	want := [][2]uint64{{base + uint64(nAt), base + uint64(nAt+nlen)}, {base + uint64(bAt), base + uint64(bAt+scanBufSize)}}
	if len(own) != 2 || own[0] != want[0] || own[1] != want[1] {
		t.Fatalf("setup: ownRanges = %x, want %x", own, want)
	}
	plants := []int{nAt - pg, nAt + nlen, bAt - pg, bAt + scanBufSize}
	defer func() {
		for _, at := range plants {
			clear(region[at : at+len(masked)])
		}
	}()
	for _, at := range plants {
		p.Plain(region[at:])
	}
	hits := p.Count(t)
	for _, at := range plants {
		a := base + uint64(at)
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
	if len(hits) != len(plants) {
		t.Errorf("%d hits, want the %d planted copies: %v", len(hits), len(plants), hits)
	}
	t.Logf("%d copies planted next to the probe's mappings, hits %v", len(plants), hits)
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

// TestScannerLeavesNoCopyOfWhatItFound plants many copies of the pattern in a mapping, scans while signals hit
// the scanning thread during the reads of that mapping, wipes and unmaps the copies, and expects the next
// scan to find nothing. The search must not load the haystack into a vector register: a chunk that holds the
// pattern would then be in a register, a signal saves every register in a frame on the thread's signal stack
// (Go heap the scan reads), and the next scan finds the pattern there, the copy the scan itself made. That is
// how TestResidueSecureExport found one copy in [anon: Go: heap] after both SecureBuffers were closed: its
// first scan had found the copies inside them. The copies are 65 bytes apart, so each search step starts one
// byte past a copy's anchor and the next anchor is near the start of the block it loads.
func TestScannerLeavesNoCopyOfWhatItFound(t *testing.T) {
	if !RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	p := New(t, maskedRandom(t, 48))
	pg := os.Getpagesize()
	pid, tid := syscall.Getpid(), syscall.Gettid()
	var on, quit atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !quit.Load() {
			if on.Load() {
				_ = syscall.Tgkill(pid, tid, syscall.SIGURG) // the runtime takes it and ignores it
			}
			time.Sleep(2 * time.Microsecond)
		}
	}()
	defer func() { quit.Store(true); <-done }()
	defer func() { readHook = nil }()
	const rounds = 20
	for round := 0; round < rounds; round++ {
		m, err := syscall.Mmap(-1, 0, 64*pg, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err != nil {
			t.Fatal(err)
		}
		lo := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(m))))
		hi := lo + uint64(len(m))
		planted := 0
		for off := 0; off+p.Len() <= len(m); off += 65 {
			p.Plain(m[off:])
			planted++
		}
		readHook = func(off, n uint64) { on.Store(off < hi && lo < off+n) }
		found := len(p.Count(t))
		on.Store(false)
		readHook = nil
		clear(m)
		_ = syscall.Munmap(m)
		if found != planted {
			t.Fatalf("round %d: %d hits, want the %d planted copies", round, found, planted)
		}
		if hits := p.Count(t); len(hits) != 0 {
			t.Fatalf("round %d: hits after the planted copies were wiped and unmapped: %v", round, hits)
		}
	}
}

// TestScanRangeChunkBoundaries runs scanRange over a file, which it reads as it reads /proc/self/mem, through
// the probe's real 1 MiB scan buffer. Each chunk after the first starts len(needle)-1 bytes before the end of
// the one before it, so a copy that straddles a chunk boundary is read whole by exactly one chunk and a copy
// in the overlap is not counted twice. The plants are: a copy at the first byte of the range (offset zero of
// the first chunk), a copy at the first byte of the second chunk (which also straddles the first boundary by
// len(needle)-1 bytes), copies straddling the next boundaries by 1 and by half the needle, a copy that ends
// on the last byte of a chunk (in the next chunk's overlap but not whole in it), and a copy that ends on the
// last byte of the range. The test expects one hit at each planted address and nothing else.
func TestScanRangeChunkBoundaries(t *testing.T) {
	p := New(t, maskedRandom(t, 64))
	needle := p.needle[headSkip:]
	n := uint64(len(needle))
	step := uint64(scanBufSize) - (n - 1)                      // how far each chunk starts after the one before it
	lo := uint64(3 * 4096)                                     // a range that does not start at offset 0
	c := func(i uint64) uint64 { return lo + i*step }          // the first byte of chunk i
	end := func(i uint64) uint64 { return c(i) + scanBufSize } // one past the last byte of chunk i
	hi := end(4) + 100
	plants := []uint64{
		lo,           // offset zero of the first chunk
		c(1),         // offset zero of the second chunk: straddles the first boundary by n-1 bytes
		end(1) - 1,   // straddles the second boundary by 1 byte
		end(2) - n/2, // straddles the third boundary by half the needle
		end(3) - n,   // ends on the last byte of chunk 3, inside chunk 4's overlap
		hi - n,       // ends on the last byte of the range
	}
	if c(1) != end(0)-(n-1) {
		t.Fatalf("setup: chunk 1 starts at %d, want %d", c(1), end(0)-(n-1))
	}

	p.Plain(p.needle)
	defer clear(p.needle)
	f, err := os.CreateTemp(t.TempDir(), "scan")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data := make([]byte, hi+4096) // zeros, and a page past hi that the scan must not read
	for _, at := range plants {
		copy(data[at:], needle)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}

	var reads [][2]uint64
	readHook = func(off, want uint64) { reads = append(reads, [2]uint64{off, want}) }
	defer func() { readHook = nil }()
	hits := p.scanRange(f, lo, hi, "file", nil)

	got := make([]uint64, len(hits))
	for i, h := range hits {
		got[i] = uint64(h.Addr)
		if h.Region != "file" {
			t.Errorf("hit %d is in %q, want \"file\"", i, h.Region)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(plants) {
		t.Errorf("hits at %v, want one at each planted address %v", got, plants)
	}
	for i, r := range reads {
		if r[0] != c(uint64(i)) {
			t.Errorf("read %d starts at %d, want %d (chunk %d)", i, r[0], c(uint64(i)), i)
		}
	}
	if last := reads[len(reads)-1]; last[0]+last[1] != hi {
		t.Errorf("the last read ends at %d, want hi %d", last[0]+last[1], hi)
	}
	t.Logf("%d reads of up to %d bytes, each %d after the last; hits at %v", len(reads), scanBufSize, step, got)
}
