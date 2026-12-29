//go:build cgo && linux

package awslc

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// TestSecureBufferBalance checks the exact balance counter: every NewSecureBuffer adds one, every first
// Close takes one away, and a second Close changes nothing.
func TestSecureBufferBalance(t *testing.T) {
	if n := testSecureLive(); n != 0 {
		t.Fatalf("live secure buffers at start = %d, want 0", n)
	}
	a, err := NewSecureBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecureBuffer(os.Getpagesize() * 3)
	if err != nil {
		t.Fatal(err)
	}
	if n := testSecureLive(); n != 2 {
		t.Fatalf("live = %d with two open buffers, want 2", n)
	}
	if a.Len() != 32 || len(a.Bytes()) != 32 || b.Len() != os.Getpagesize()*3 || len(b.Bytes()) != os.Getpagesize()*3 {
		t.Fatalf("open buffers: Len %d and %d, len(Bytes) %d and %d; want 32 and %d", a.Len(), b.Len(),
			len(a.Bytes()), len(b.Bytes()), os.Getpagesize()*3)
	}
	var nilBuf *SecureBuffer
	if nilBuf.Len() != 0 || nilBuf.Bytes() != nil || nilBuf.Close() != nil {
		t.Fatal("nil *SecureBuffer: want Len 0, Bytes nil, Close nil")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if n := testSecureLive(); n != 1 {
		t.Fatalf("live = %d after one Close, want 1", n)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	if n := testSecureLive(); n != 1 {
		t.Fatalf("live = %d after a second Close of the same buffer, want 1", n)
	}
	c, err := NewSecureBuffer(1)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	_ = c.Close()
	if n := testSecureLive(); n != 0 {
		t.Fatalf("live = %d after every buffer closed, want 0", n)
	}
	if a.Bytes() != nil || a.Len() != 0 {
		t.Fatalf("closed buffer: Bytes %v, Len %d; want nil, 0", a.Bytes(), a.Len())
	}
	for _, n := range []int{0, -1, 64<<20 + 1} {
		if sb, err := NewSecureBuffer(n); err == nil || sb != nil {
			t.Errorf("NewSecureBuffer(%d) = %v, %v; want nil and an error", n, sb, err)
		}
	}
	if n := testSecureLive(); n != 0 {
		t.Fatalf("live = %d after refused sizes, want 0", n)
	}
	// The size bounds themselves: 1 and 64 MiB are allowed, 0 and 64 MiB + 1 refused. Checked on the bound,
	// not with NewSecureBuffer, because locking 64 MiB needs an RLIMIT_MEMLOCK few hosts give.
	for n, ok := range map[int]bool{-1: false, 0: false, 1: true, 64 << 20: true, 64<<20 + 1: false} {
		if err := checkSecureLen(n); (err == nil) != ok {
			t.Errorf("checkSecureLen(%d) = %v, want allowed %v", n, err, ok)
		}
	}
}

// TestSecureBufferGuardPagesFault writes one byte just before the first byte and, in a second child, one
// byte just after the last byte of a page-sized buffer. Each child must die from SIGSEGV: the guard pages are
// there and unmapped for access.
func TestSecureBufferGuardPagesFault(t *testing.T) {
	pg := os.Getpagesize()
	for _, c := range []struct {
		name string
		off  int
	}{{"Before", -1}, {"After", pg}} {
		t.Run(c.name, func(t *testing.T) {
			inChild, state, out := residue.StartChild(t, nil)
			if inChild {
				b, err := NewSecureBuffer(pg)
				if err != nil {
					t.Fatal(err)
				}
				testSecureWrite(b, c.off) // must not return
				t.Fatalf("a write at offset %d of a %d-byte secure buffer did not fault", c.off, pg)
				return
			}
			ws, ok := state.Sys().(syscall.WaitStatus)
			if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGSEGV {
				t.Fatalf("child writing at offset %d: %s, want killed by SIGSEGV\n%s", c.off, state, out)
			}
			t.Logf("child writing at offset %d: %s", c.off, state)
		})
	}
}

// TestSecureBufferLockedAndNoDump reads the kernel's view of a live buffer: its smaps entry shows every data
// page locked and the VmFlags lo (locked) and dd (do not dump), and VmLck in /proc/self/status grows by at
// least the data pages while it is open and drops back after Close.
func TestSecureBufferLockedAndNoDump(t *testing.T) {
	pg := os.Getpagesize()
	n := 3*pg + 1
	dataKB := 4 * pg / 1024
	before := vmLckKB(t)
	b, err := NewSecureBuffer(n)
	if err != nil {
		t.Fatal(err)
	}
	addr := uintptr(unsafe.Pointer(unsafe.SliceData(b.Bytes())))
	locked, flags, size := smapsEntry(t, addr)
	during := vmLckKB(t)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	after := vmLckKB(t)
	t.Logf("data mapping at %#x: Size %d kB, Locked %d kB, VmFlags %s; VmLck before %d kB, open %d kB, after Close %d kB",
		addr, size, locked, strings.Join(flags, " "), before, during, after)

	if size != dataKB || locked != dataKB {
		t.Errorf("smaps: Size %d kB, Locked %d kB, want both %d kB (the data pages, no guard page)", size, locked, dataKB)
	}
	for _, f := range []string{"lo", "dd"} {
		if !contains(flags, f) {
			t.Errorf("VmFlags %v lack %q", flags, f)
		}
	}
	if during-before < dataKB {
		t.Errorf("VmLck grew by %d kB while open, want at least %d kB", during-before, dataKB)
	}
	if after != before {
		t.Errorf("VmLck after Close = %d kB, want %d kB as before", after, before)
	}
}

// TestSecureBufferWipedOnClose fills a buffer with 0xA5, closes it through a hook that keeps the mapping
// readable after Close's wipe, and checks every data byte is zero.
func TestSecureBufferWipedOnClose(t *testing.T) {
	pg := os.Getpagesize()
	b, err := NewSecureBuffer(2 * pg)
	if err != nil {
		t.Fatal(err)
	}
	data := b.Bytes()
	for i := range data {
		data[i] = 0xA5
	}
	view, unmap := testSecureCloseKeepMapped(b)
	defer unmap()
	if len(view) != 2*pg {
		t.Fatalf("kept mapping has %d data bytes, want %d", len(view), 2*pg)
	}
	nonzero := 0
	for _, c := range view {
		if c != 0 {
			nonzero++
		}
	}
	if nonzero != 0 {
		t.Fatalf("%d of %d data bytes non-zero after Close", nonzero, len(view))
	}
	if b.Bytes() != nil || testSecureLive() != 0 {
		t.Fatalf("after Close: Bytes %v, live %d; want nil, 0", b.Bytes(), testSecureLive())
	}
}

// TestSecureBufferMlockFailureIsError lowers RLIMIT_MEMLOCK below one page in a child process: NewSecureBuffer
// must fail with an error that names the errno, return no buffer, and leave the counter at 0. A weaker,
// unlocked buffer is never returned.
func TestSecureBufferMlockFailureIsError(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	if err := testSetMemlockLimit(1024); err != nil {
		t.Fatalf("setrlimit(RLIMIT_MEMLOCK): %v", err)
	}
	if os.Geteuid() == 0 {
		t.Log("running as root: CAP_IPC_LOCK lets mlock ignore RLIMIT_MEMLOCK, so this test cannot see the failure")
	}
	b, err := NewSecureBuffer(64)
	if err == nil || b != nil {
		t.Fatalf("NewSecureBuffer under a 1 KiB RLIMIT_MEMLOCK = %v, %v; want nil and an error", b, err)
	}
	if !errors.Is(err, syscall.ENOMEM) && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EAGAIN) {
		t.Errorf("error %v does not wrap ENOMEM, EPERM or EAGAIN", err)
	}
	if n := testSecureLive(); n != 0 {
		t.Fatalf("live = %d after a failed NewSecureBuffer, want 0", n)
	}
	t.Logf("NewSecureBuffer under RLIMIT_MEMLOCK 1 KiB: %v", err)
}

// gcLoop runs runtime.GC for at least d, so that any cleanup of an unreachable *SecureBuffer has had its
// chance to run.
func gcLoop(d time.Duration) {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSecureBufferViewOutlivesHandle drops the *SecureBuffer without Close and keeps only its Bytes view.
// Bytes is valid until Close and nothing else (D-16): after a GC loop of 2 s every byte of the view must
// still read the pattern, and the buffer must still be counted live. It runs in a child process because the
// buffer is never released, and an unmapped view would kill the process.
func TestSecureBufferViewOutlivesHandle(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	const n = 4096 + 17
	view := func() []byte {
		b, err := NewSecureBuffer(n)
		if err != nil {
			t.Fatal(err)
		}
		v := b.Bytes()
		for i := range v {
			v[i] = byte(i*7 + 0x5A)
		}
		return v
	}()
	addr := uintptr(unsafe.Pointer(unsafe.SliceData(view)))
	gcLoop(2 * time.Second)
	if !mapped(t, addr) {
		t.Fatalf("the view's pages at %#x were unmapped while the view is still in use; Close was never called", addr)
	}
	bad := 0
	for i, c := range view {
		if c != byte(i*7+0x5A) {
			bad++
		}
	}
	if bad != 0 {
		t.Fatalf("%d of %d view bytes changed after the handle was dropped; Close was never called", bad, n)
	}
	if got := testSecureLive(); got != 1 {
		t.Fatalf("live = %d with one buffer dropped without Close, want 1", got)
	}
	t.Logf("view at %#x: %d bytes intact after a 2 s GC loop, live = 1", addr, n)
	runtime.KeepAlive(view)
}

// TestSecureBufferDroppedStaysMapped drops a buffer without Close and keeps no view: after the same GC loop
// it is still counted live, and its data mapping is still in /proc/self/smaps with every data page locked
// (D-16). A forgotten Close leaves the buffer locked until the process exits, and the balance counter shows it.
func TestSecureBufferDroppedStaysMapped(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	n := 2*os.Getpagesize() + 1
	addr := func() uintptr {
		b, err := NewSecureBuffer(n)
		if err != nil {
			t.Fatal(err)
		}
		return uintptr(unsafe.Pointer(unsafe.SliceData(b.Bytes())))
	}()
	gcLoop(2 * time.Second)
	if got := testSecureLive(); got != 1 {
		t.Fatalf("live = %d with one buffer dropped without Close, want 1", got)
	}
	if !mapped(t, addr) {
		t.Fatalf("the dropped buffer's data pages at %#x were unmapped; Close was never called", addr)
	}
	locked, flags, size := smapsEntry(t, addr)
	dataKB := testSecureDataLen(n) / 1024
	if size != dataKB || locked != dataKB {
		t.Fatalf("dropped buffer's mapping: Size %d kB, Locked %d kB, want both %d kB", size, locked, dataKB)
	}
	t.Logf("dropped buffer at %#x: Size %d kB, Locked %d kB, VmFlags %s, live = 1", addr, size, locked,
		strings.Join(flags, " "))
}

// mapped reports whether addr lies in a mapping listed in /proc/self/maps.
func mapped(t *testing.T, addr uintptr) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		r, _, _ := strings.Cut(line, " ")
		lo, hi, ok := strings.Cut(r, "-")
		if !ok {
			continue
		}
		l, e1 := strconv.ParseUint(lo, 16, 64)
		h, e2 := strconv.ParseUint(hi, 16, 64)
		if e1 == nil && e2 == nil && uint64(addr) >= l && uint64(addr) < h {
			return true
		}
	}
	return false
}

// TestZero checks the exported wipe for plain slices.
func TestZero(t *testing.T) {
	b := bytes.Repeat([]byte{0xFF}, 33)
	Zero(b)
	if !bytes.Equal(b, make([]byte, 33)) {
		t.Fatalf("Zero left %x", b)
	}
	Zero(nil)
}

func vmLckKB(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmLck:"); ok {
			return kb(t, v)
		}
	}
	t.Fatal("no VmLck in /proc/self/status")
	return 0
}

// smapsEntry returns Locked (kB), VmFlags and Size (kB) of the mapping that holds addr.
func smapsEntry(t *testing.T, addr uintptr) (locked int, flags []string, size int) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	in, found := false, false
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) > 0 && strings.Contains(f[0], "-") && !strings.HasSuffix(f[0], ":") {
			r := strings.SplitN(f[0], "-", 2)
			lo, err1 := strconv.ParseUint(r[0], 16, 64)
			hi, err2 := strconv.ParseUint(r[1], 16, 64)
			in = err1 == nil && err2 == nil && uint64(addr) >= lo && uint64(addr) < hi
			found = found || in
			continue
		}
		if !in {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Size:"):
			size = kb(t, strings.TrimPrefix(line, "Size:"))
		case strings.HasPrefix(line, "Locked:"):
			locked = kb(t, strings.TrimPrefix(line, "Locked:"))
		case strings.HasPrefix(line, "VmFlags:"):
			flags = strings.Fields(strings.TrimPrefix(line, "VmFlags:"))
		}
	}
	if !found {
		t.Fatalf("no smaps entry holds %#x", addr)
	}
	return locked, flags, size
}

func kb(t *testing.T, v string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(v), " kB"))
	if err != nil {
		t.Fatalf("bad kB value %q", v)
	}
	return n
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
