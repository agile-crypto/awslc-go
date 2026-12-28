//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"unsafe"
)

// maxCInt is the largest length a shim may pass on as a C int (R8).
const maxCInt = math.MaxInt32

// errTooLong is the error of a length over maxCInt.
var errTooLong = errors.New("length exceeds the 2^31-1 bytes one call can take")

// cLen checks that n bytes, plus extra bytes the operation adds (a tag, a padding block), fit in a C int, the
// one bound every length that reaches C as an int goes through (R8). It runs in Go, before any cgo call.
func cLen(n, extra int) error {
	if n < 0 || n > maxCInt-extra {
		return errTooLong
	}
	return nil
}

// sliceForAppend extends in by n bytes: head is the whole result, tail the n new bytes. It reuses in's spare
// capacity when there is enough, as crypto/cipher does, so a caller that passes ciphertext[:0] decrypts in
// place.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

// inexactOverlap reports whether x and y share memory at any but the same start (in-place use is allowed).
func inexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	xs, ys := uintptr(unsafe.Pointer(&x[0])), uintptr(unsafe.Pointer(&y[0]))
	return xs < ys+uintptr(len(y)) && ys < xs+uintptr(len(x))
}

// PaddingScheme is the padding of a block cipher mode (CBC). AWS-LC offers PKCS#7 and none, so those are
// the two schemes; ossl-go's ISO 7816-4, X9.23 and zero paddings have no AWS-LC counterpart.
type PaddingScheme int

const (
	// PaddingPKCS7 is PKCS#7 (RFC 5652 §6.3): Encrypt always adds 1 to 16 bytes, Decrypt checks and strips
	// them. The default.
	PaddingPKCS7 PaddingScheme = iota
	// PaddingNone adds nothing: the input of CBC must be whole blocks.
	PaddingNone
)

func (p PaddingScheme) String() string {
	switch p {
	case PaddingPKCS7:
		return "PKCS#7"
	case PaddingNone:
		return "none"
	default:
		return fmt.Sprintf("PaddingScheme(%d)", int(p))
	}
}

// CipherOption configures NewCipher.
type CipherOption func(*cipherConfig)

type cipherConfig struct {
	padding PaddingScheme
}

// WithPadding sets the padding of a CBC cipher; CTR, a stream mode, takes none.
func WithPadding(p PaddingScheme) CipherOption { return func(c *cipherConfig) { c.padding = p } }

// Cipher is an unauthenticated block cipher mode: AES-CBC or AES-CTR. The key is installed in C once, in
// NewCipher, into key schedules that each operation copies and wipes; the binding keeps no Go copy.
//
// Encrypt and Decrypt are safe for concurrent use, and Close is safe against them. Decrypt writes the
// plaintext into dst's spare capacity and wipes it on failure; bad padding is exactly ErrVerification. Call
// Close when done; a Cipher dropped without Close is freed by a cleanup (D-3).
type Cipher struct {
	mu      sync.RWMutex
	closed  bool
	name    CipherName
	padding PaddingScheme
	cbc     bool
	policy  Policy
	enc     *C.EVP_CIPHER_CTX
	dec     *C.EVP_CIPHER_CTX // CBC only; CTR decrypts with enc
	cleanup runtime.Cleanup
}

type cipherState struct{ enc, dec *C.EVP_CIPHER_CTX }

func (s cipherState) free() {
	C.awslc_cipher_ctx_free(s.enc)
	C.awslc_cipher_ctx_free(s.dec)
}

// NewCipher returns a Cipher for name (AES128CBC, AES192CBC, AES256CBC, AES128CTR, AES192CTR or AES256CTR)
// keyed with key. The caller may wipe key as soon as NewCipher returns.
func (c *Context) NewCipher(name CipherName, key []byte, opts ...CipherOption) (*Cipher, error) {
	var x *Cipher
	err := c.open(func() error {
		var err error
		x, err = newCipher(name, key, c.policy, opts)
		return err
	})
	return x, err
}

func newCipher(name CipherName, key []byte, p Policy, opts []CipherOption) (*Cipher, error) {
	keyLen, cbc, ok := cipherKeyLen(name)
	if !ok {
		return nil, fmt.Errorf("awslc: %v is not a CBC or CTR cipher (use NewAEAD for the AEADs, NewKeyWrap for key wrap)", name)
	}
	if len(key) != keyLen {
		return nil, fmt.Errorf("awslc: %v takes a %d-byte key, not %d", name, keyLen, len(key))
	}
	cfg := cipherConfig{padding: PaddingPKCS7}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.padding != PaddingPKCS7 && cfg.padding != PaddingNone {
		return nil, fmt.Errorf("awslc: unknown padding %v", cfg.padding)
	}
	if !cbc && cfg.padding != PaddingPKCS7 {
		return nil, fmt.Errorf("awslc: %v is a stream mode and takes no padding option", name)
	}
	nopad := C.int(0)
	if !cbc || cfg.padding == PaddingNone {
		nopad = 1
	}
	var enc, dec *C.EVP_CIPHER_CTX
	res := C.awslc_cipher_new(C.int(name), bytesPtr(key), C.size_t(len(key)), nopad, &enc, &dec)
	runtime.KeepAlive(key)
	if err := resultError("NewCipher("+name.String()+")", &res); err != nil {
		return nil, err
	}
	x := &Cipher{name: name, padding: cfg.padding, cbc: cbc, policy: p, enc: enc, dec: dec}
	x.cleanup = addCleanup(x, "Cipher", cipherState.free, cipherState{enc, dec})
	return x, nil
}

func cipherKeyLen(name CipherName) (keyLen int, cbc, ok bool) {
	switch name {
	case AES128CBC:
		return 16, true, true
	case AES192CBC:
		return 24, true, true
	case AES256CBC:
		return 32, true, true
	case AES128CTR:
		return 16, false, true
	case AES192CTR:
		return 24, false, true
	case AES256CTR:
		return 32, false, true
	}
	return 0, false, false
}

// IVSize returns the IV length in bytes: 16.
func (x *Cipher) IVSize() int {
	if x == nil {
		return 0
	}
	return 16
}

// BlockSize returns 16 for CBC and 1 for CTR, a stream mode.
func (x *Cipher) BlockSize() int {
	if x == nil {
		return 0
	}
	if x.cbc {
		return 16
	}
	return 1
}

// Name returns the cipher's name.
func (x *Cipher) Name() CipherName {
	if x == nil {
		return 0
	}
	return x.name
}

// Padding returns the padding scheme (PaddingPKCS7 for CTR, which pads nothing).
func (x *Cipher) Padding() PaddingScheme {
	if x == nil {
		return 0
	}
	return x.padding
}

// Encrypt encrypts plaintext under the 16-byte iv and appends the ciphertext to dst. With PKCS#7 the
// ciphertext is 1 to 16 bytes longer than the plaintext; with no padding the plaintext must be whole blocks.
func (x *Cipher) Encrypt(dst, iv, plaintext []byte) ([]byte, error) {
	return x.run(dst, iv, plaintext, false)
}

// Decrypt decrypts ciphertext under the 16-byte iv into dst's spare capacity and appends the plaintext. A
// CBC ciphertext that is not whole blocks, or whose padding is wrong, returns exactly ErrVerification, and
// nothing of the decryption is left in dst.
func (x *Cipher) Decrypt(dst, iv, ciphertext []byte) ([]byte, error) {
	return x.run(dst, iv, ciphertext, true)
}

func (x *Cipher) run(dst, iv, in []byte, decrypt bool) ([]byte, error) {
	if x == nil {
		return nil, ErrClosed
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.closed {
		return nil, ErrClosed
	}
	if len(iv) != 16 {
		return nil, fmt.Errorf("awslc: %v IV must be 16 bytes, not %d", x.name, len(iv))
	}
	extra := 0
	if x.cbc && x.padding == PaddingPKCS7 && !decrypt {
		extra = 16
	}
	if err := cLen(len(in), extra); err != nil {
		return nil, fmt.Errorf("awslc: %v: %w", x.name, err)
	}
	if x.cbc && len(in)%16 != 0 && (decrypt || x.padding == PaddingNone) {
		if decrypt {
			return nil, ErrVerification
		}
		return nil, fmt.Errorf("awslc: %v with no padding takes whole 16-byte blocks, not %d bytes", x.name, len(in))
	}
	if x.cbc && decrypt && x.padding == PaddingPKCS7 && len(in) == 0 {
		return nil, ErrVerification
	}
	ret, out := sliceForAppend(dst, len(in)+extra)
	if inexactOverlap(out, in) {
		return nil, fmt.Errorf("awslc: %v: dst overlaps the input other than in place", x.name)
	}
	t, d := x.enc, C.int(0)
	if decrypt {
		d = 1
		if x.cbc {
			t = x.dec
		}
	}
	var scratch [1]byte
	outp := bytesPtr(out)
	if outp == nil {
		outp = (*C.uint8_t)(unsafe.Pointer(&scratch[0])) // an empty CTR message still needs a buffer
	}
	res := C.awslc_cipher_run(t, d, bytesPtr(iv), bytesPtr(in), C.size_t(len(in)), outp)
	runtime.KeepAlive(iv)
	runtime.KeepAlive(in)
	if err := serviceResult(x.name.String()+map[bool]string{false: " Encrypt", true: " Decrypt"}[decrypt], "awslc_cipher_run", x.policy, &res, out); err != nil {
		// A failed Decrypt was wiped in C (the shim) and a RequireApproved refusal by gate; a failed Encrypt
		// is wiped only here. clear is Go, no second cgo call (R1).
		clear(out)
		return nil, err
	}
	if n := int(res.outlen); n < len(out) {
		clear(out[n:]) // the shim wiped the dropped padding in C already
		ret = ret[:len(ret)-len(out)+n]
	}
	return ret, nil
}

// Close wipes the key schedules and frees them, after any operation in flight has returned. It is idempotent.
func (x *Cipher) Close() error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return nil
	}
	x.closed = true
	x.cleanup.Stop()
	cipherState{x.enc, x.dec}.free()
	x.enc, x.dec = nil, nil
	return nil
}
