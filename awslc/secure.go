//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// maxSecureLen bounds one SecureBuffer: locked memory is scarce (RLIMIT_MEMLOCK), and a size that arrives
// in a request must not turn into an out-of-memory kill.
const maxSecureLen = 64 << 20

// secureLive is the exact balance counter: buffers made and not yet closed. A buffer dropped without Close
// stays counted, which is how a test sees the leak (D-16).
var secureLive atomic.Int64

// SecureBuffer is memory for secrets outside the Go heap: its own mapping with a guard page on each side,
// locked into RAM (mlock), excluded from core dumps (MADV_DONTDUMP) and, where the kernel supports it, from
// forked children (MADV_WIPEONFORK). Close wipes, unlocks and unmaps it.
//
// SecureBuffer is Linux only; elsewhere NewSecureBuffer returns ErrUnavailable. A buffer that cannot be
// locked is an error, never a weaker buffer. Bytes is a view of the buffer, valid until Close: do not keep
// it past Close, and do not append to it (append would copy the secret onto the Go heap).
//
// Only Close releases a SecureBuffer. Unlike the binding's other owning types it registers no
// runtime.AddCleanup net, because a Bytes view does not keep the *SecureBuffer reachable and a net would
// unmap pages the view still uses. A buffer dropped without Close stays mapped, locked, excluded from core
// dumps and unwiped until the process exits; leaked buffers count against RLIMIT_MEMLOCK, past which
// NewSecureBuffer fails.
type SecureBuffer struct {
	mu   sync.Mutex
	data *C.uint8_t
	n    int
}

// NewSecureBuffer returns a locked, zeroed buffer of n bytes, 0 < n <= 64 MiB. A failed mmap, mlock or
// madvise returns an error that wraps the errno (for example syscall.ENOMEM when RLIMIT_MEMLOCK is too
// low) and no buffer.
func NewSecureBuffer(n int) (*SecureBuffer, error) {
	if err := checkSecureLen(n); err != nil {
		return nil, err
	}
	var data *C.uint8_t
	var errnum C.int
	res := C.awslc_secure_alloc(C.size_t(n), &data, &errnum)
	if res.rc != C.AWSLC_OK {
		if errnum < 0 {
			return nil, fmt.Errorf("awslc: NewSecureBuffer: %w (SecureBuffer is Linux only)", ErrUnavailable)
		}
		return nil, fmt.Errorf("awslc: NewSecureBuffer: locked mapping of %d bytes: %w", n, syscall.Errno(errnum))
	}
	secureLive.Add(1)
	return &SecureBuffer{data: data, n: n}, nil
}

// checkSecureLen refuses a size outside 1..maxSecureLen. It is its own function so that both bounds are
// tested without locking 64 MiB, which RLIMIT_MEMLOCK rarely allows.
func checkSecureLen(n int) error {
	if n <= 0 || n > maxSecureLen {
		return fmt.Errorf("awslc: NewSecureBuffer: size %d outside 1..%d", n, maxSecureLen)
	}
	return nil
}

// Bytes returns the buffer's memory, or nil after Close. It is a view, not a copy.
func (b *SecureBuffer) Bytes() []byte {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(b.data)), b.n)
}

// Len is the buffer's size in bytes, 0 after Close.
func (b *SecureBuffer) Len() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return 0
	}
	return b.n
}

// Close wipes the buffer, unlocks it and unmaps it. It is idempotent.
func (b *SecureBuffer) Close() error {
	return b.close(false)
}

// close releases the buffer; keep leaves the wiped mapping in place for testSecureCloseKeepMapped.
func (b *SecureBuffer) close(keep bool) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return nil
	}
	k := C.int(0)
	if keep {
		k = 1
	}
	C.awslc_secure_free(b.data, C.size_t(b.n), k)
	b.data = nil
	secureLive.Add(-1)
	return nil
}

// Zero overwrites b with zeros in a way the compiler does not remove. Use it on plain []byte secrets; Go may
// still have left other copies (a slice that grew, a stack copy), which is what SecureBuffer is for.
func Zero(b []byte) {
	if len(b) == 0 {
		return
	}
	C.awslc_cleanse(unsafe.Pointer(&b[0]), C.size_t(len(b)))
}
