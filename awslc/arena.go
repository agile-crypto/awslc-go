//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"math"
	"sync"
	"unsafe"
)

// Arena kinds: each is one destructor in awslc_arena_free (shim.c).
const (
	arenaBytes   = int(C.AWSLC_OWN_BYTES)   // copy of public bytes
	arenaSecret  = int(C.AWSLC_OWN_SECRET)  // copy of a secret: wiped, then freed
	arenaBN      = int(C.AWSLC_OWN_BN)      // BIGNUM: BN_clear_free
	arenaPKey    = int(C.AWSLC_OWN_PKEY)    // EVP_PKEY
	arenaECSig   = int(C.AWSLC_OWN_ECSIG)   // ECDSA_SIG
	arenaECKey   = int(C.AWSLC_OWN_ECKEY)   // EC_KEY
	arenaOSSLBuf = int(C.AWSLC_OWN_OSSLBUF) // library output that may hold a secret: wiped, then freed
)

// arena owns every C allocation made while one operation's inputs are assembled in Go, or while its outputs
// wait to be copied into Go. One deferred free releases all of them, last first, in a single cgo call:
//
//	a := newArena()
//	defer a.free()
//	p := a.secret(key)          // C keeps the bytes: a wiped copy
//	...
//	a.disown(pkey)              // ownership moved to an owning Go type
//
// It is for variable shapes only. A fixed-shape construction lives in one shim with goto-cleanup, so that one
// operation stays one cgo call (R1). The slices hold C pointers and integers only, which cgo allows in Go
// memory passed to C. After free, every method panics.
type arena struct {
	s     *arenaSlices
	freed bool
}

// arenaSlices are an arena's records. They go back to arenaPool on free; the header does not, so a stale
// *arena always panics instead of reaching records another operation now uses. C memory is never pooled.
type arenaSlices struct {
	ptrs  []unsafe.Pointer
	kinds []C.int
	lens  []C.size_t
}

var arenaPool = sync.Pool{New: func() any { return new(arenaSlices) }}

func newArena() *arena {
	return &arena{s: arenaPool.Get().(*arenaSlices)}
}

func (a *arena) live() {
	if a.freed {
		panic("awslc: arena used after free")
	}
}

func (a *arena) add(p unsafe.Pointer, kind int, n int) {
	a.s.ptrs = append(a.s.ptrs, p)
	a.s.kinds = append(a.s.kinds, C.int(kind))
	a.s.lens = append(a.s.lens, C.size_t(n))
}

func (a *arena) copy(b []byte, kind int) *C.uint8_t {
	a.live()
	var src *C.uint8_t
	if len(b) > 0 {
		src = (*C.uint8_t)(unsafe.Pointer(&b[0]))
	}
	p := C.awslc_arena_copy(src, C.size_t(len(b)))
	if p == nil {
		panic("awslc: out of C memory")
	}
	a.add(unsafe.Pointer(p), kind, len(b)+1)
	return p
}

// bytes returns a C copy of b (plus a NUL byte) that the arena frees.
func (a *arena) bytes(b []byte) *C.uint8_t { return a.copy(b, arenaBytes) }

// secret returns a C copy of the secret b that the arena wipes and frees. Use it only when C keeps the
// bytes after the call; otherwise pass the Go slice to the shim directly.
func (a *arena) secret(b []byte) *C.uint8_t { return a.copy(b, arenaSecret) }

// cstr returns s as a NUL-terminated C string that the arena frees.
func (a *arena) cstr(s string) *C.char {
	return (*C.char)(unsafe.Pointer(a.copy(unsafe.Slice(unsafe.StringData(s), len(s)), arenaBytes)))
}

// bn returns a BIGNUM of the big-endian bytes b that the arena frees with BN_clear_free.
func (a *arena) bn(b []byte) unsafe.Pointer {
	a.live()
	var src *C.uint8_t
	if len(b) > 0 {
		src = (*C.uint8_t)(unsafe.Pointer(&b[0]))
	}
	p := C.awslc_arena_bn(src, C.size_t(len(b)))
	if p == nil {
		panic("awslc: BN_bin2bn failed")
	}
	a.add(p, arenaBN, 0)
	return p
}

// own adopts p, a C object of the given kind (n bytes for the buffer kinds), so that free releases it.
func (a *arena) own(p unsafe.Pointer, kind int, n int) {
	a.live()
	if p == nil {
		return
	}
	a.add(p, kind, n)
}

// disown removes p from the arena: its ownership has moved (a set0 call succeeded, or p now belongs to an
// owning Go type). It panics when the arena does not own p.
func (a *arena) disown(p unsafe.Pointer) {
	a.live()
	for i := len(a.s.ptrs) - 1; i >= 0; i-- {
		if a.s.ptrs[i] == p {
			a.s.ptrs[i] = nil
			return
		}
	}
	panic("awslc: arena disown of a pointer it does not own")
}

// copyOut returns a Go copy of n bytes at p, which the arena keeps owning until free.
func (a *arena) copyOut(p unsafe.Pointer, n int) []byte {
	a.live()
	return C.GoBytes(p, C.int(copyOutLen(n)))
}

// copyOutLen is n when C.GoBytes can take it (0 <= n <= math.MaxInt32, a C int) and panics otherwise. It
// is its own function so that both bounds are tested without a 2 GiB copy.
func copyOutLen(n int) int {
	if n < 0 || n > math.MaxInt32 {
		panic("awslc: arena copyOut length out of range")
	}
	return n
}

// free releases everything the arena owns, last first, in one cgo call. A second free, and any other method
// after free, panics.
func (a *arena) free() {
	a.live()
	a.freed = true
	s := a.s
	a.s = nil
	if n := len(s.ptrs); n > 0 {
		C.awslc_arena_free(&s.ptrs[0], &s.kinds[0], &s.lens[0], C.size_t(n))
	}
	clear(s.ptrs)
	s.ptrs, s.kinds, s.lens = s.ptrs[:0], s.kinds[:0], s.lens[:0]
	arenaPool.Put(s)
}
