//go:build linux

// Package residue finds copies of a secret left in the memory of the current process. It is a test helper:
// each residue test plants a secret, runs the code under test, wipes the caller's copy, closes every object,
// and then asks the scanner how many copies are left anywhere in the process.
//
// It is the scanner of ossl-go#7 (repro_scan_test.go), ported as a package:
//
//   - It reads every private, writable, anonymous mapping (Go heap, C heap and thread arenas, stacks)
//     through /proc/self/mem.
//   - The secret is kept on the Go heap only XOR-masked with 0xA5. The plain pattern is rebuilt, for the
//     length of one scan, in a private mmap that the scan skips, as is the scan buffer.
//   - It searches for the pattern minus its first 32 bytes, because glibc writes free-list pointers into
//     the start of a freed chunk; patterns must therefore be longer than 32 bytes.
//   - Each residue test runs in its own process (RunInChild), so tests cannot leave residue for each other.
package residue

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// headSkip is how many leading bytes of the pattern the scan ignores (glibc's free-list pointers).
const headSkip = 32

// scanBufSize is the size of the private scan buffer.
const scanBufSize = 1 << 20

// Probe holds one secret pattern and the private mappings it scans with.
type Probe struct {
	masked []byte // pattern ^ 0xA5: safe on the Go heap
	needle []byte // the plain pattern while a scan runs, zero otherwise; in a private mmap
	buf    []byte // scan buffer, in a private mmap
}

// Hit is one copy of the pattern found in process memory.
type Hit struct {
	Addr   uintptr
	Region string // the mapping's name in /proc/self/maps, or [anon]
}

func (h Hit) String() string { return fmt.Sprintf("%#x in %s", h.Addr, h.Region) }

// New returns a probe for the pattern masked ^ 0xA5. masked must be longer than 32 bytes. The probe's
// mappings are released when the test ends.
func New(tb testing.TB, masked []byte) *Probe {
	tb.Helper()
	if len(masked) <= headSkip {
		tb.Fatalf("residue: a pattern of %d bytes is too short: the scan skips the first %d", len(masked), headSkip)
	}
	pg := os.Getpagesize()
	nlen := (len(masked) + pg - 1) / pg * pg
	n, err := syscall.Mmap(-1, 0, nlen, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		tb.Fatalf("residue: mmap: %v", err)
	}
	b, err := syscall.Mmap(-1, 0, scanBufSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		_ = syscall.Munmap(n)
		tb.Fatalf("residue: mmap: %v", err)
	}
	tb.Cleanup(func() {
		_ = syscall.Munmap(n)
		_ = syscall.Munmap(b)
	})
	return &Probe{masked: masked, needle: n[:len(masked)], buf: b}
}

// readHook, when set by a test, is called with each range Count reads from /proc/self/mem, before it reads.
var readHook func(off, n uint64)

// ownRanges returns the probe's own mappings, the plain needle's and the scan buffer's, as [start, end)
// address ranges, each a whole number of pages.
func (p *Probe) ownRanges() [][2]uint64 {
	r := func(m []byte) [2]uint64 {
		s := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(m))))
		return [2]uint64{s, s + uint64(cap(m))}
	}
	return [][2]uint64{r(p.needle), r(p.buf)}
}

// Plain writes the plain pattern into dst, which the caller owns and must wipe, without making any other
// copy. dst must be at least as long as the pattern.
func (p *Probe) Plain(dst []byte) {
	for i := range p.masked {
		dst[i] = p.masked[i] ^ 0xA5
	}
}

// Len is the pattern's length.
func (p *Probe) Len() int { return len(p.masked) }

// Count scans every private, writable, anonymous mapping of the process for the pattern (minus its first 32
// bytes) and returns where it was found. The probe's own mappings are never read.
func (p *Probe) Count(tb testing.TB) []Hit {
	tb.Helper()
	full := p.needle
	for i := range p.masked {
		full[i] = p.masked[i] ^ 0xA5
	}
	defer func() {
		clear(full)
		clear(p.buf)
	}()
	own := p.ownRanges()

	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		tb.Fatalf("residue: %v", err)
	}
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		tb.Fatalf("residue: %v", err)
	}
	defer mem.Close()

	var hits []Hit
	sc := bufio.NewScanner(bytes.NewReader(maps))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// address perms offset dev inode [name]; private writable mappings have perms "rw?p".
		if len(f) < 5 || len(f[1]) < 4 || f[1][0] != 'r' || f[1][1] != 'w' || f[1][3] != 'p' {
			continue
		}
		name := "[anon]"
		if len(f) >= 6 {
			name = strings.Join(f[5:], " ")
		}
		if strings.HasPrefix(name, "/") || name == "[vvar]" || name == "[vsyscall]" || name == "[vdso]" {
			continue
		}
		r := strings.SplitN(f[0], "-", 2)
		lo, err1 := strconv.ParseUint(r[0], 16, 64)
		hi, err2 := strconv.ParseUint(r[1], 16, 64)
		if err1 != nil || err2 != nil {
			tb.Fatalf("residue: bad maps line %q", sc.Text())
		}
		for _, s := range cutOut(lo, hi, own) {
			hits = p.scanRange(mem, s[0], s[1], name, hits)
		}
	}
	return hits
}

// cutOut returns [lo, hi) minus the ranges in own, as the ranges that are left, in order. The kernel may
// merge the probe's anonymous mappings with their neighbours into one region of /proc/self/maps, so the
// probe's mappings are cut out of every region before it is read: reading them would copy the plain pattern
// into the scan buffer and from there into the search's vector registers (TestScannerNeverReadsItsOwnMappings).
func cutOut(lo, hi uint64, own [][2]uint64) [][2]uint64 {
	segs := [][2]uint64{{lo, hi}}
	for _, o := range own {
		var next [][2]uint64
		for _, s := range segs {
			if o[1] <= s[0] || s[1] <= o[0] {
				next = append(next, s)
				continue
			}
			if s[0] < o[0] {
				next = append(next, [2]uint64{s[0], o[0]})
			}
			if o[1] < s[1] {
				next = append(next, [2]uint64{o[1], s[1]})
			}
		}
		segs = next
	}
	return segs
}

// scanRange reads [lo, hi) of mem through the scan buffer and appends a Hit for every copy of the needle.
func (p *Probe) scanRange(mem *os.File, lo, hi uint64, name string, hits []Hit) []Hit {
	needle := p.needle[headSkip:]
	overlap := uint64(len(needle) - 1)
	for off := lo; off < hi; {
		want := min(uint64(len(p.buf)), hi-off)
		if readHook != nil {
			readHook(off, want)
		}
		n, _ := mem.ReadAt(p.buf[:want], int64(off))
		if n <= 0 {
			break
		}
		chunk := p.buf[:n]
		for i := 0; ; {
			j := indexNoVector(chunk[i:], needle)
			if j < 0 {
				break
			}
			hits = append(hits, Hit{uintptr(off) + uintptr(i+j), name})
			i += j + 1
		}
		if uint64(n) < want || off+uint64(n) >= hi {
			break
		}
		off += uint64(n) - overlap
	}
	return hits
}

// indexNoVector is bytes.Index(s, needle) without ever holding the needle, or a block of s, in a register.
// A signal that arrives during the search (the Go runtime's own preemption signal) saves every register in
// a frame on the thread's signal stack, which is Go heap that a later scan reads. bytes.Index keeps the first
// 16 bytes of the needle in a vector register for the whole search: the scan then found its own needle
// there, about one run in fifty (TestScannerIgnoresNeedleInSignalFrames). bytes.IndexByte loads s 32 bytes at
// a time into vector registers: when s holds a copy of the pattern, a signal frame then holds it too, and the
// next scan finds there the copy the last scan found (TestScannerLeavesNoCopyOfWhatItFound). Here one anchor
// byte of the needle is found by a loop that loads s a byte at a time, and each candidate is compared a byte
// at a time, so a register never holds more than one byte of the needle or of s. The anchor is a byte that
// is rare in memory (not 0x00 or 0xff), so pages of zeros do not make every position a candidate. It reads
// only the scan buffer, which this goroutine alone writes, so it is not instrumented by the race detector
// (go:norace): instrumented, its byte loads made one scan of the process about six times slower under -race
// (1.3 s instead of 0.22 s for 420 MB on linux/amd64; bytes.IndexByte took 0.11 s).
//
//go:norace
func indexNoVector(s, needle []byte) int {
	n := len(needle)
	if len(s) < n {
		return -1
	}
	a := -1
	for k, b := range needle {
		if b != 0x00 && b != 0xff {
			a = k
			break
		}
	}
	if a < 0 {
		return bytes.Index(s, needle) // a needle of only 0x00 and 0xff bytes: no pattern the probes make
	}
	anchor := needle[a]
	last := len(s) - n                  // the last start position
	for j, b := range s[a : last+a+1] { // range: no bounds check per byte
		if b != anchor {
			continue
		}
		start := j
		k := 0
		for k < n && s[start+k] == needle[k] {
			k++
		}
		if k == n {
			return start
		}
	}
	return -1
}

// childEnv names the test a child process was started for.
const childEnv = "AWSLC_RESIDUE_CHILD"

// InChild reports whether this process is a child started by RunInChild or StartChild.
func InChild() bool { return os.Getenv(childEnv) != "" }

// RunInChild runs the calling test again in a child process: os/exec of the test binary with
// -test.run=^<name>$. In the parent it waits for the child, fails the test when the child does not exit 0,
// logs the child's output and returns false; the test must then return. In the child it returns true, and
// the test runs its body.
func RunInChild(t *testing.T) bool {
	t.Helper()
	inChild, state, out := StartChild(t, nil)
	if inChild {
		return true
	}
	if !state.Success() {
		t.Errorf("child process %s: %s\n%s", t.Name(), state, out)
	} else {
		t.Logf("child process %s: %s\n%s", t.Name(), state, out)
	}
	return false
}

// StartChild is RunInChild for a test that judges the child's exit itself (a child that must die from a
// signal, say). In the child it returns true and nothing else. In the parent it runs the child with extra
// environment entries env ("KEY=value") and returns its final state and combined output.
func StartChild(t *testing.T, env []string) (inChild bool, state *os.ProcessState, out []byte) {
	t.Helper()
	if os.Getenv(childEnv) == t.Name() {
		return true, nil, nil
	}
	if InChild() {
		t.Fatalf("residue: %s started a child from inside the child of %s", t.Name(), os.Getenv(childEnv))
	}
	parts := strings.Split(t.Name(), "/")
	for i, s := range parts {
		parts[i] = "^" + regexp.QuoteMeta(s) + "$"
	}
	cmd := exec.Command(os.Args[0], "-test.run="+strings.Join(parts, "/"), "-test.count=1", "-test.v")
	cmd.Env = append(append(os.Environ(), childEnv+"="+t.Name()), env...)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatalf("residue: starting the child for %s: %v", t.Name(), err)
	}
	return false, cmd.ProcessState, out
}
