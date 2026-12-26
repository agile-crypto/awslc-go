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

// maxMACKeyLen bounds an HMAC key, so that a size that arrives in a request is refused before C sees it.
const maxMACKeyLen = 64 << 20

// MACParams names what a MAC runs over: Digest for HMAC, Cipher (AES128CBC, AES192CBC or AES256CBC) for
// CMAC. The other field must be zero. AWS-LC has no KMAC and no GMAC, so neither is offered.
type MACParams struct {
	Digest DigestName
	Cipher CipherName
}

// MAC is a message authentication code (HMAC or CMAC) over one C context, keyed once when it is built. It
// keeps no Go copy of the key: Reset restarts the message under the key the C context holds. It satisfies
// hash.Hash; Sum's failures are latched for Err, as for Hash.
//
// A MAC is not for concurrent use, but Close is safe against a method running on another goroutine. Call
// Close when finished: it wipes the key schedule. A MAC dropped without Close is freed by a cleanup (D-3).
type MAC struct {
	mu      sync.Mutex
	ctx     unsafe.Pointer // HMAC_CTX or CMAC_CTX
	cleanup runtime.Cleanup
	kind    MACName
	policy  Policy
	size    int
	block   int
	err     error
}

var _ hash.Hash = (*MAC)(nil)

// macCtx is what a MAC's cleanup frees.
type macCtx struct {
	kind C.int
	ctx  unsafe.Pointer
}

// NewMAC returns a MAC keyed with key: HMAC over p.Digest, or CMAC over p.Cipher. The key is copied into the
// C context and nowhere else; the caller may wipe its slice as soon as NewMAC returns. An HMAC key is at most
// 64 MiB (maxMACKeyLen), refused in Go before any cgo call; ossl-go sets no such limit. A CMAC key is the
// cipher's key size.
func (c *Context) NewMAC(algorithm MACName, key []byte, p MACParams) (*MAC, error) {
	var m *MAC
	err := c.open(func() error {
		var err error
		m, err = newMAC(algorithm, key, p, c.policy)
		return err
	})
	return m, err
}

func newMAC(algorithm MACName, key []byte, p MACParams, pol Policy) (*MAC, error) {
	alg, err := checkMACParams(algorithm, key, p)
	if err != nil {
		return nil, err
	}
	var ctx unsafe.Pointer
	var size, block C.size_t
	res := C.awslc_mac_new(C.int(algorithm), C.int(alg), bytesPtr(key), C.size_t(len(key)), &ctx, &size, &block)
	runtime.KeepAlive(key)
	if err := resultError("NewMAC("+algorithm.String()+")", &res); err != nil {
		return nil, err
	}
	m := &MAC{ctx: ctx, kind: algorithm, policy: pol, size: int(size), block: int(block)}
	m.cleanup = runtime.AddCleanup(m, func(x macCtx) { C.awslc_mac_free(x.kind, x.ctx) }, macCtx{C.int(algorithm), ctx})
	return m, nil
}

// checkMACParams validates the algorithm, its parameters and the key length in Go, before any C call, and
// returns the digest or cipher id the shim takes.
func checkMACParams(algorithm MACName, key []byte, p MACParams) (int, error) {
	switch algorithm {
	case HMAC:
		if p.Cipher != 0 {
			return 0, fmt.Errorf("awslc: HMAC takes a digest, not a cipher (%v)", p.Cipher)
		}
		if err := checkDigestName(p.Digest); err != nil {
			return 0, err
		}
		if p.Digest == SHAKE128 || p.Digest == SHAKE256 {
			return 0, fmt.Errorf("awslc: HMAC over the extendable-output function %v", p.Digest)
		}
		if len(key) > maxMACKeyLen {
			return 0, fmt.Errorf("awslc: HMAC key of %d bytes exceeds %d", len(key), maxMACKeyLen)
		}
		return int(p.Digest), nil
	case CMAC:
		if p.Digest != 0 {
			return 0, fmt.Errorf("awslc: CMAC takes a cipher, not a digest (%v)", p.Digest)
		}
		want := map[CipherName]int{AES128CBC: 16, AES192CBC: 24, AES256CBC: 32}[p.Cipher]
		if want == 0 {
			return 0, fmt.Errorf("awslc: CMAC over %v: want AES128CBC, AES192CBC or AES256CBC", p.Cipher)
		}
		if len(key) != want {
			return 0, fmt.Errorf("awslc: CMAC over %v takes a %d-byte key, not %d", p.Cipher, want, len(key))
		}
		return int(p.Cipher), nil
	default:
		return 0, fmt.Errorf("awslc: unknown MAC %v", algorithm)
	}
}

// Name returns the MAC's algorithm.
func (m *MAC) Name() MACName {
	if m == nil {
		return 0
	}
	return m.kind
}

// Size returns the MAC's length in bytes.
func (m *MAC) Size() int {
	if m == nil {
		return 0
	}
	return m.size
}

// BlockSize returns the block size of the underlying digest or cipher.
func (m *MAC) BlockSize() int {
	if m == nil {
		return 0
	}
	return m.block
}

// Write adds p to the message. It returns ErrClosed after Close.
func (m *MAC) Write(p []byte) (int, error) {
	if m == nil {
		return 0, ErrClosed
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil {
		return 0, ErrClosed
	}
	res := C.awslc_mac_update(C.int(m.kind), m.ctx, bytesPtr(p), C.size_t(len(p)))
	if err := resultError("MAC.Write", &res); err != nil {
		m.latch(err)
		return 0, err
	}
	return len(p), nil
}

// Sum appends the MAC of the message so far to b and leaves the state unchanged. After Close it returns b
// unchanged and Err reports ErrClosed.
func (m *MAC) Sum(b []byte) []byte {
	if m == nil {
		return b
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil {
		m.err = ErrClosed
		return b
	}
	var out [C.EVP_MAX_MD_SIZE]byte
	res := C.awslc_mac_sum(C.int(m.kind), m.ctx, (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)))
	if err := serviceResult("MAC.Sum", "awslc_mac_sum", m.policy, &res, out[:]); err != nil {
		m.latch(err)
		return b
	}
	return append(b, out[:res.outlen]...)
}

// Reset starts a new message under the same key.
func (m *MAC) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil {
		m.err = ErrClosed
		return
	}
	res := C.awslc_mac_reset(C.int(m.kind), m.ctx)
	if err := resultError("MAC.Reset", &res); err != nil {
		m.latch(err)
	}
}

// Err returns the first error Write, Sum or Reset latched, or ErrClosed once Sum or Reset ran after Close.
// Write after Close returns ErrClosed itself and latches nothing.
func (m *MAC) Err() error {
	if m == nil {
		return ErrClosed
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func (m *MAC) latch(err error) {
	if m.err == nil {
		m.err = err
	}
}

// Close wipes the C context, the key schedule included, and frees it. It is idempotent.
func (m *MAC) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil {
		return nil
	}
	m.cleanup.Stop()
	C.awslc_mac_free(C.int(m.kind), m.ctx)
	m.ctx = nil
	return nil
}
