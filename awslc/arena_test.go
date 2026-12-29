//go:build cgo

package awslc

import (
	"bytes"
	"runtime"
	"strconv"
	"testing"
	"unsafe"
)

// TestArenaLIFO allocates one item of each kind the arena makes itself, plus an adopted library buffer, and
// checks that free releases them in reverse order, every one of them, in one cgo call.
func TestArenaLIFO(t *testing.T) {
	a := newArena()
	var want []unsafe.Pointer
	want = append(want, unsafe.Pointer(a.bytes([]byte("plain bytes"))))
	want = append(want, unsafe.Pointer(a.secret(bytes.Repeat([]byte{0xA5}, 48))))
	want = append(want, unsafe.Pointer(a.cstr("a C string")))
	want = append(want, unsafe.Pointer(a.bn([]byte{0x01, 0x00, 0x01})))
	buf := testNewOSSLBuf(32, 0x5A)
	a.own(buf, arenaOSSLBuf, 32)
	want = append(want, buf)

	testArenaLogStart()
	before := runtime.NumCgoCall()
	a.free()
	calls := runtime.NumCgoCall() - before
	log := testArenaLogStop()

	if calls != 1 {
		t.Errorf("free made %d cgo calls, want 1", calls)
	}
	if len(log) != len(want) {
		t.Fatalf("free released %d items, want %d: %+v", len(log), len(want), log)
	}
	for i, e := range log {
		w := want[len(want)-1-i]
		if e.ptr != w {
			t.Errorf("free #%d released %p (kind %d), want %p: not last-in first-out", i, e.ptr, e.kind, w)
		}
	}
	kinds := make([]int, len(log))
	for i, e := range log {
		kinds[i] = e.kind
	}
	wantKinds := []int{arenaOSSLBuf, arenaBN, arenaBytes, arenaSecret, arenaBytes}
	for i := range wantKinds {
		if kinds[i] != wantKinds[i] {
			t.Errorf("free order kinds = %v, want %v", kinds, wantKinds)
			break
		}
	}
}

// TestArenaDisown checks that disown is a transfer: a disowned pointer is not freed by free, and the new
// owner (here the test) frees it.
func TestArenaDisown(t *testing.T) {
	a := newArena()
	kept := a.bytes([]byte("stays with the arena"))
	moved := testNewOSSLBuf(16, 0x11)
	a.own(moved, arenaOSSLBuf, 16)
	a.disown(moved)

	testArenaLogStart()
	a.free()
	log := testArenaLogStop()
	if len(log) != 1 || log[0].ptr != unsafe.Pointer(kept) {
		t.Fatalf("free released %+v, want only %p", log, kept)
	}
	if testOSSLBufByte(moved, 15) != 0x11 {
		t.Fatal("the disowned buffer was changed by free")
	}
	testFreeOSSL(moved)

	// disown of a pointer the arena does not own is a bug in the caller.
	b := newArena()
	defer b.free()
	mustPanic(t, "disown of an unknown pointer", func() { b.disown(unsafe.Pointer(kept)) })

	// The search covers every record, not only the last: with three records, disown the first and then the
	// middle one; free releases only the last. A single-record arena gives up its only (first) record.
	c := newArena()
	var bufs [3]unsafe.Pointer
	for i := range bufs {
		bufs[i] = testNewOSSLBuf(8, byte(0x20+i))
		c.own(bufs[i], arenaOSSLBuf, 8)
	}
	c.disown(bufs[0])
	c.disown(bufs[1])
	testArenaLogStart()
	c.free()
	log = testArenaLogStop()
	if len(log) != 1 || log[0].ptr != bufs[2] {
		t.Errorf("after disowning records 0 and 1 of 3, free released %+v, want only %p", log, bufs[2])
	}
	testFreeOSSL(bufs[0])
	testFreeOSSL(bufs[1])

	d := newArena()
	only := testNewOSSLBuf(8, 0x30)
	d.own(only, arenaOSSLBuf, 8)
	d.disown(only)
	testArenaLogStart()
	d.free()
	if log := testArenaLogStop(); len(log) != 0 {
		t.Errorf("after disowning the only record, free released %+v, want nothing", log)
	}
	testFreeOSSL(only)
}

// TestArenaSecretWiped checks that the SECRET and OSSLBUF kinds hold no non-zero byte at the moment they are
// freed, and that the BYTES kind, which is not wiped, still does (the negative control: it shows the log can
// see a buffer that was not wiped).
func TestArenaSecretWiped(t *testing.T) {
	a := newArena()
	a.secret(bytes.Repeat([]byte{0xA5}, 64))
	buf := testNewOSSLBuf(64, 0x5A)
	a.own(buf, arenaOSSLBuf, 64)
	a.bytes(bytes.Repeat([]byte{0x3C}, 64))

	testArenaLogStart()
	a.free()
	log := testArenaLogStop()
	if len(log) != 3 {
		t.Fatalf("free released %d items, want 3", len(log))
	}
	for _, e := range log {
		switch e.kind {
		case arenaSecret, arenaOSSLBuf:
			// A SECRET copy is the 64 bytes plus the NUL the arena adds; an OSSLBUF is what own was told.
			want := 64
			if e.kind == arenaSecret {
				want = 65
			}
			if e.nonzero != 0 || e.len != want {
				t.Errorf("kind %d: %d of %d bytes non-zero just before free, want 0 of %d", e.kind, e.nonzero, e.len, want)
			}
		case arenaBytes:
			if e.nonzero != 64 {
				t.Errorf("BYTES (control): %d of 64 bytes non-zero just before free, want 64 (not wiped)", e.nonzero)
			}
		default:
			t.Errorf("unexpected kind %d", e.kind)
		}
	}
}

// TestArenaUseAfterFreePanics checks that every method of a freed arena panics, free included: a freed arena
// is never used again, and a second use is a bug that must be loud.
func TestArenaUseAfterFreePanics(t *testing.T) {
	a := newArena()
	a.bytes([]byte("x"))
	a.free()
	buf := testNewOSSLBuf(8, 1)
	defer testFreeOSSL(buf)
	for name, f := range map[string]func(){
		"bytes":   func() { a.bytes([]byte("x")) },
		"secret":  func() { a.secret([]byte("x")) },
		"cstr":    func() { a.cstr("x") },
		"bn":      func() { a.bn([]byte{1}) },
		"own":     func() { a.own(buf, arenaOSSLBuf, 8) },
		"disown":  func() { a.disown(buf) },
		"copyOut": func() { a.copyOut(buf, 8) },
		"free":    func() { a.free() },
	} {
		mustPanic(t, name+" after free", f)
	}
}

// TestArenaCopyOut checks that copyOut returns a Go copy and the arena keeps owning the C buffer.
func TestArenaCopyOut(t *testing.T) {
	a := newArena()
	buf := testNewOSSLBuf(8, 0x7E)
	a.own(buf, arenaOSSLBuf, 8)
	got := a.copyOut(buf, 8)
	if !bytes.Equal(got, bytes.Repeat([]byte{0x7E}, 8)) {
		t.Fatalf("copyOut = %x", got)
	}
	testArenaLogStart()
	a.free()
	if log := testArenaLogStop(); len(log) != 1 || log[0].ptr != buf {
		t.Fatalf("free released %+v, want the copied-out buffer", log)
	}
	if !bytes.Equal(got, bytes.Repeat([]byte{0x7E}, 8)) {
		t.Fatal("the Go copy changed when the arena freed the C buffer")
	}

	// Length bounds: 0 is a valid empty copy; a negative length and one past a C int panic; the largest C
	// int passes the bound (copyOutLen, so no 2 GiB copy is made).
	e := newArena()
	defer e.free()
	small := testNewOSSLBuf(1, 0x01)
	e.own(small, arenaOSSLBuf, 1)
	if got := e.copyOut(small, 0); len(got) != 0 {
		t.Errorf("copyOut(p, 0) = %x, want an empty copy", got)
	}
	mustPanic(t, "copyOut(p, -1)", func() { e.copyOut(small, -1) })
	if got := copyOutLen(0); got != 0 {
		t.Errorf("copyOutLen(0) = %d", got)
	}
	if got := copyOutLen(2147483647); got != 2147483647 {
		t.Errorf("copyOutLen(MaxInt32) = %d, want 2147483647", got)
	}
	mustPanic(t, "copyOutLen(-1)", func() { copyOutLen(-1) })
	if strconv.IntSize == 64 {
		past := int64(2147483647) + 1 // a variable: on a 32-bit int the constant would not compile
		mustPanic(t, "copyOutLen(MaxInt32+1)", func() { copyOutLen(int(past)) })
	}
}

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s did not panic", what)
		}
	}()
	f()
}
