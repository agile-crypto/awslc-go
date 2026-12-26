//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"hash"
	"runtime"
	"sync"
	"unsafe"
)

// maxXOFLen bounds one XOF output (SumXOF, DigestXOF): 64 MiB, as ossl-go's maxOutputLength, so that a
// length that arrives in a request cannot become an out-of-memory kill.
const maxXOFLen = 64 << 20

// Hash is a message digest over one EVP_MD_CTX. It satisfies hash.Hash.
//
// hash.Hash gives Sum no error return, so a failure there (Sum on an XOF, a closed Hash) returns b unchanged
// and is latched for Err; Digest checks it for you. An XOF (SHAKE128, SHAKE256) has no natural length: Sum
// refuses it, and SumXOF and DigestXOF take the length explicitly.
//
// A Hash is not for concurrent use, but Close is safe against a method running on another goroutine: it
// waits for it, and that method or the next one returns ErrClosed. Call Close when finished; a Hash dropped
// without Close is freed by a cleanup (D-3). After Close, Write and SumXOF return ErrClosed, and Sum and
// Reset latch ErrClosed for Err. Err itself reports only what was latched: right after Close, before Sum or
// Reset ran, it is still the error from before Close (nil if there was none). Size, BlockSize, Name and
// IsXOF have no error channel, touch no C object and keep answering what the Hash was built with, as
// ossl-go's do.
type Hash struct {
	mu      sync.Mutex
	ctx     *C.EVP_MD_CTX
	cleanup runtime.Cleanup
	name    DigestName
	policy  Policy
	size    int
	block   int
	xof     bool
	err     error
}

var _ hash.Hash = (*Hash)(nil)

// NewHash returns a Hash for name under the context's policy.
func (c *Context) NewHash(name DigestName) (*Hash, error) {
	var h *Hash
	err := c.open(func() error {
		var err error
		h, err = newHash(name, c.policy)
		return err
	})
	return h, err
}

func newHash(name DigestName, p Policy) (*Hash, error) {
	if err := checkDigestName(name); err != nil {
		return nil, err
	}
	var ctx *C.EVP_MD_CTX
	var size, block C.size_t
	res := C.awslc_hash_new(C.int(name), &ctx, &size, &block)
	if err := resultError("NewHash("+name.String()+")", &res); err != nil {
		return nil, err
	}
	h := &Hash{ctx: ctx, name: name, policy: p, size: int(size), block: int(block), xof: size == 0}
	h.cleanup = runtime.AddCleanup(h, func(ctx *C.EVP_MD_CTX) { C.awslc_hash_free(ctx) }, ctx)
	return h, nil
}

// checkDigestName refuses a value that is not one of the DigestName constants, in Go, before any C call.
func checkDigestName(name DigestName) error {
	if name < SHA1 || name > MD5 {
		return fmt.Errorf("awslc: unknown digest %v", name)
	}
	return nil
}

// IsXOF reports whether the digest is an extendable-output function (SHAKE128, SHAKE256).
func (h *Hash) IsXOF() bool { return h != nil && h.xof }

// Name returns the digest's name.
func (h *Hash) Name() DigestName {
	if h == nil {
		return 0
	}
	return h.name
}

// Size returns the digest's length in bytes; 0 for an XOF.
func (h *Hash) Size() int {
	if h == nil {
		return 0
	}
	return h.size
}

// BlockSize returns the digest's block size in bytes.
func (h *Hash) BlockSize() int {
	if h == nil {
		return 0
	}
	return h.block
}

// Write adds p to the message. It returns ErrClosed after Close.
func (h *Hash) Write(p []byte) (int, error) {
	if h == nil {
		return 0, ErrClosed
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx == nil {
		return 0, ErrClosed
	}
	res := C.awslc_hash_update(h.ctx, bytesPtr(p), C.size_t(len(p)))
	if err := resultError("Hash.Write", &res); err != nil {
		h.latch(err)
		return 0, err
	}
	return len(p), nil
}

// Sum appends the digest of the message so far to b and leaves the state unchanged, so more can be written.
// On an XOF or a closed Hash it returns b unchanged and Err reports why.
func (h *Hash) Sum(b []byte) []byte {
	if h == nil {
		return b
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx == nil {
		h.err = ErrClosed
		return b
	}
	if h.xof {
		h.latch(fmt.Errorf("awslc: %v is an extendable-output function: use SumXOF(n), not Sum", h.name))
		return b
	}
	var out [C.EVP_MAX_MD_SIZE]byte
	res := C.awslc_hash_sum(h.ctx, (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)))
	if err := serviceResult("Hash.Sum", "awslc_hash_sum", h.policy, &res, out[:]); err != nil {
		h.latch(err)
		return b
	}
	return append(b, out[:res.outlen]...)
}

// SumXOF returns n bytes of output of an extendable-output function over the message so far, 1 <= n <=
// 64 MiB, and leaves the state unchanged. It is an error on a fixed-length digest.
func (h *Hash) SumXOF(n int) ([]byte, error) {
	if h == nil {
		return nil, ErrClosed
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx == nil {
		return nil, ErrClosed
	}
	if !h.xof {
		return nil, fmt.Errorf("awslc: %v is not an extendable-output function: use Sum", h.name)
	}
	if err := checkXOFLen(n); err != nil {
		return nil, err
	}
	out := make([]byte, n)
	res := C.awslc_hash_xof(h.ctx, (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(n))
	if err := serviceResult("Hash.SumXOF", "awslc_hash_xof", h.policy, &res, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Reset starts a new message. After Close it latches ErrClosed for Err.
func (h *Hash) Reset() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx == nil {
		h.err = ErrClosed
		return
	}
	res := C.awslc_hash_reset(h.ctx, C.int(h.name))
	if err := resultError("Hash.Reset", &res); err != nil {
		h.latch(err)
	}
}

// Err returns the first error Write, Sum or Reset latched, or ErrClosed once Sum or Reset ran after Close.
// Write and SumXOF after Close return ErrClosed themselves and latch nothing.
func (h *Hash) Err() error {
	if h == nil {
		return ErrClosed
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

func (h *Hash) latch(err error) {
	if h.err == nil {
		h.err = err
	}
}

// Close wipes the digest state and frees it. It is idempotent.
func (h *Hash) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx == nil {
		return nil
	}
	h.cleanup.Stop()
	C.awslc_hash_free(h.ctx)
	h.ctx = nil
	return nil
}

// Digest returns the digest name of data, in one cgo call. An XOF is an error: use DigestXOF.
func Digest(name DigestName, data []byte) ([]byte, error) {
	if err := checkDigestName(name); err != nil {
		return nil, err
	}
	if name == SHAKE128 || name == SHAKE256 {
		return nil, fmt.Errorf("awslc: %v is an extendable-output function: use DigestXOF", name)
	}
	var out [C.EVP_MAX_MD_SIZE]byte
	res := C.awslc_digest_oneshot(C.int(name), bytesPtr(data), C.size_t(len(data)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)))
	if err := serviceResult("Digest("+name.String()+")", "awslc_digest_oneshot", General, &res, out[:]); err != nil {
		return nil, err
	}
	return append([]byte(nil), out[:res.outlen]...), nil
}

// DigestXOF returns n bytes of the extendable-output function name (SHAKE128, SHAKE256) over data, 1 <= n
// <= 64 MiB, in one cgo call.
func DigestXOF(name DigestName, data []byte, n int) ([]byte, error) {
	if err := checkDigestName(name); err != nil {
		return nil, err
	}
	if name != SHAKE128 && name != SHAKE256 {
		return nil, fmt.Errorf("awslc: %v is not an extendable-output function: use Digest", name)
	}
	if err := checkXOFLen(n); err != nil {
		return nil, err
	}
	out := make([]byte, n)
	res := C.awslc_digest_xof_oneshot(C.int(name), bytesPtr(data), C.size_t(len(data)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(n))
	if err := serviceResult("DigestXOF("+name.String()+")", "awslc_digest_xof_oneshot", General, &res, out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkXOFLen(n int) error {
	if n < 1 || n > maxXOFLen {
		return fmt.Errorf("awslc: XOF output length %d outside 1..%d", n, maxXOFLen)
	}
	return nil
}

// bytesPtr is &b[0] as a C pointer, or NULL for an empty slice (where &b[0] would panic).
func bytesPtr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}
