//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// KeyWrap is AES key wrap: RFC 3394 (KW, NIST SP 800-38F) or, with padding, RFC 5649 (KWP). The KEK's
// encryption and decryption key schedules live in a SecureBuffer (locked, excluded from core dumps, wiped on
// Close); the binding keeps no Go copy of the KEK.
//
// Wrap and Unwrap are safe for concurrent use, and Close is safe against them. Unwrap returns the key in a
// fresh slice, wipes it on failure, and an input that does not unwrap is exactly ErrVerification. Call Close
// when done; a KeyWrap dropped without Close is freed by a cleanup (D-3).
type KeyWrap struct {
	mu      sync.RWMutex
	closed  bool
	padded  bool
	name    CipherName
	policy  Policy
	ks      *SecureBuffer
	cleanup runtime.Cleanup
}

// NewKeyWrap returns a KeyWrap under kek (16, 24 or 32 bytes): RFC 5649 with padding when padded, RFC 3394
// otherwise. The caller may wipe kek as soon as NewKeyWrap returns.
func (c *Context) NewKeyWrap(kek []byte, padded bool) (*KeyWrap, error) {
	var w *KeyWrap
	err := c.open(func() error {
		var err error
		w, err = newKeyWrap(kek, padded, c.policy)
		return err
	})
	return w, err
}

func newKeyWrap(kek []byte, padded bool, p Policy) (*KeyWrap, error) {
	names := map[int][2]CipherName{16: {AES128Wrap, AES128WrapPad}, 24: {AES192Wrap, AES192WrapPad}, 32: {AES256Wrap, AES256WrapPad}}
	pair, ok := names[len(kek)]
	if !ok {
		return nil, fmt.Errorf("awslc: key wrap takes a 16, 24 or 32-byte KEK, not %d", len(kek))
	}
	name := pair[0]
	if padded {
		name = pair[1]
	}
	ks, err := NewSecureBuffer(int(C.awslc_keywrap_size()))
	if err != nil {
		return nil, fmt.Errorf("awslc: NewKeyWrap: the key schedules' locked memory: %w", err)
	}
	res := C.awslc_keywrap_init((*C.uint8_t)(unsafe.Pointer(&ks.Bytes()[0])), bytesPtr(kek), C.size_t(len(kek)))
	runtime.KeepAlive(kek)
	if err := resultError("NewKeyWrap", &res); err != nil {
		ks.Close()
		return nil, err
	}
	w := &KeyWrap{padded: padded, name: name, policy: p, ks: ks}
	w.cleanup = addCleanup(w, "KeyWrap", func(b *SecureBuffer) { b.Close() }, ks)
	return w, nil
}

// Name returns AES{128,192,256}Wrap or AES{128,192,256}WrapPad.
func (w *KeyWrap) Name() CipherName {
	if w == nil {
		return 0
	}
	return w.name
}

// Wrap wraps key: RFC 3394 takes 16 bytes or more in whole 8-byte blocks; RFC 5649 takes 1 byte or more.
func (w *KeyWrap) Wrap(key []byte) ([]byte, error) {
	if w == nil {
		return nil, ErrClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return nil, ErrClosed
	}
	if err := cLen(len(key), 16); err != nil {
		return nil, fmt.Errorf("awslc: %v: %w", w.name, err)
	}
	var size int
	if w.padded {
		if len(key) == 0 {
			return nil, fmt.Errorf("awslc: %v: nothing to wrap", w.name)
		}
		size = (len(key)+7)/8*8 + 8
	} else {
		if len(key) < 16 || len(key)%8 != 0 {
			return nil, fmt.Errorf("awslc: %v wraps 16 bytes or more in whole 8-byte blocks, not %d", w.name, len(key))
		}
		size = len(key) + 8
	}
	return w.run(key, size, true)
}

// Unwrap recovers a key wrapped under the same KEK. An input that is not a well-formed wrap, or whose
// integrity check fails, returns exactly ErrVerification.
func (w *KeyWrap) Unwrap(wrapped []byte) ([]byte, error) {
	if w == nil {
		return nil, ErrClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return nil, ErrClosed
	}
	if err := cLen(len(wrapped), 0); err != nil {
		return nil, fmt.Errorf("awslc: %v: %w", w.name, err)
	}
	min := 24
	if w.padded {
		min = 16
	}
	if len(wrapped) < min || len(wrapped)%8 != 0 {
		return nil, ErrVerification
	}
	return w.run(wrapped, len(wrapped)-8, false)
}

// run makes the one shim call, into a fresh out of size bytes, under the read lock.
func (w *KeyWrap) run(in []byte, size int, wrap bool) ([]byte, error) {
	out := make([]byte, size)
	var p, wr C.int
	if w.padded {
		p = 1
	}
	if wrap {
		wr = 1
	}
	res := C.awslc_keywrap_run((*C.uint8_t)(unsafe.Pointer(&w.ks.Bytes()[0])), p, wr, bytesPtr(in), C.size_t(len(in)),
		bytesPtr(out), C.size_t(len(out)))
	runtime.KeepAlive(in)
	if err := serviceResult(w.name.String()+map[bool]string{false: " Unwrap", true: " Wrap"}[wrap], "awslc_keywrap_run", w.policy, &res, out); err != nil {
		clear(out) // a failed wrap or unwrap was wiped in C (the shim), a RequireApproved refusal by gate; no second cgo call (R1)
		return nil, err
	}
	return out[:res.outlen], nil
}

// Close wipes the key schedules and frees them, after any Wrap or Unwrap in flight has returned. It is
// idempotent.
func (w *KeyWrap) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	w.cleanup.Stop()
	w.ks.Close()
	w.ks = nil
	return nil
}
