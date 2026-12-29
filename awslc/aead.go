//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"crypto/cipher"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// aeadCtxSize is the size of AWS-LC's public EVP_AEAD_CTX struct (aead.h), which an AEAD keeps in a
// SecureBuffer of exactly that size (D-6, F-05).
const aeadCtxSize = int(C.sizeof_EVP_AEAD_CTX)

// AEADOption overrides an AEAD's default nonce or tag size.
type AEADOption func(*aeadConfig)

type aeadConfig struct {
	nonce, tag int
}

// WithIVSize sets the nonce length in bytes: 7 to 13 for AES-CCM (NIST SP 800-38C), at least 1 for AES-GCM,
// and only 12 for ChaCha20-Poly1305.
func WithIVSize(n int) AEADOption { return func(c *aeadConfig) { c.nonce = n } }

// WithTagSize sets the tag length in bytes: an even 4 to 16 for AES-CCM, where it is a parameter of the MAC;
// 12 to 16 for AES-GCM and ChaCha20-Poly1305, where a shorter tag is a truncation, held to 96 bits.
func WithTagSize(n int) AEADOption { return func(c *aeadConfig) { c.tag = n } }

// AEAD is authenticated encryption with associated data: AES-GCM, AES-CCM or ChaCha20-Poly1305. It satisfies
// crypto/cipher.AEAD. The default nonce is 12 bytes and the default tag 16 for all three; for AES-CCM the
// binding always sets both, so AWS-LC's own CCM default tag of 14 bytes never applies.
//
// The key is installed in C once, in NewAEAD; the binding keeps no Go copy. For AES-GCM and
// ChaCha20-Poly1305 the key schedule lives in an EVP_AEAD_CTX inside a SecureBuffer (locked, excluded from
// core dumps). AES-CCM, which AWS-LC offers only as an EVP_CIPHER, keeps a keyed cipher context that each
// operation copies and wipes.
//
// Seal and Open are safe for concurrent use, and Close is safe against them: it waits for operations in
// flight, and later ones return ErrClosed. Open writes the plaintext into dst's spare capacity, wipes it on
// failure, and a failure to authenticate is exactly ErrVerification. Call Close when done; an AEAD dropped
// without Close is freed by a cleanup (D-3).
type AEAD struct {
	mu      sync.RWMutex
	closed  bool
	name    CipherName
	ccm     bool
	random  bool // NewAEADRandomNonce: the module picks the nonce, which follows the tag (F-10)
	nonce   int
	tag     int
	policy  Policy
	buf     *SecureBuffer     // GCM, ChaCha20-Poly1305: holds ctx
	ctx     *C.EVP_AEAD_CTX   // GCM, ChaCha20-Poly1305
	tmpl    *C.EVP_CIPHER_CTX // CCM
	cleanup runtime.Cleanup
}

var _ cipher.AEAD = (*AEAD)(nil)

// aeadState is what an AEAD's cleanup frees; it does not reference the AEAD.
type aeadState struct {
	buf  *SecureBuffer
	ctx  *C.EVP_AEAD_CTX
	tmpl *C.EVP_CIPHER_CTX
}

func (s aeadState) free() {
	if s.ctx != nil {
		C.awslc_aead_cleanup(s.ctx)
		s.buf.Close() // wipes the key schedule, unlocks and unmaps
	}
	if s.tmpl != nil {
		C.awslc_cipher_ctx_free(s.tmpl)
	}
}

// NewAEAD returns an AEAD for name (AES128GCM, AES192GCM, AES256GCM, AES128CCM, AES192CCM, AES256CCM or
// ChaCha20Poly1305) keyed with key. The caller may wipe key as soon as NewAEAD returns.
func (c *Context) NewAEAD(name CipherName, key []byte, opts ...AEADOption) (*AEAD, error) {
	var a *AEAD
	err := c.open(func() error {
		var err error
		a, err = newAEAD(name, key, c.policy, opts)
		return err
	})
	return a, err
}

func newAEAD(name CipherName, key []byte, p Policy, opts []AEADOption) (*AEAD, error) {
	if err := aeadUnavailable(name); err != nil {
		return nil, err
	}
	keyLen, ccm, ok := aeadKeyLen(name)
	if !ok {
		return nil, fmt.Errorf("awslc: %v is not an AEAD (want AES-GCM, AES-CCM or ChaCha20-Poly1305)", name)
	}
	if len(key) != keyLen {
		return nil, fmt.Errorf("awslc: %v takes a %d-byte key, not %d", name, keyLen, len(key))
	}
	cfg := aeadConfig{nonce: 12, tag: 16}
	for _, o := range opts {
		o(&cfg)
	}
	if err := validateAEADSizes(name, ccm, cfg); err != nil {
		return nil, err
	}
	a := &AEAD{name: name, ccm: ccm, nonce: cfg.nonce, tag: cfg.tag, policy: p}
	if ccm {
		var t *C.EVP_CIPHER_CTX
		res := C.awslc_ccm_new(C.int(name), bytesPtr(key), C.size_t(len(key)), &t)
		runtime.KeepAlive(key)
		if err := resultError("NewAEAD("+name.String()+")", &res); err != nil {
			return nil, err
		}
		a.tmpl = t
	} else {
		buf, err := NewSecureBuffer(aeadCtxSize)
		if err != nil {
			return nil, fmt.Errorf("awslc: NewAEAD(%v): the key schedule's locked memory: %w", name, err)
		}
		ctx := (*C.EVP_AEAD_CTX)(unsafe.Pointer(&buf.Bytes()[0]))
		res := C.awslc_aead_init(ctx, C.int(name), bytesPtr(key), C.size_t(len(key)), C.size_t(cfg.tag))
		runtime.KeepAlive(key)
		if err := resultError("NewAEAD("+name.String()+")", &res); err != nil {
			buf.Close()
			return nil, err
		}
		a.buf, a.ctx = buf, ctx
	}
	a.cleanup = addCleanup(a, "AEAD", aeadState.free, aeadState{a.buf, a.ctx, a.tmpl})
	return a, nil
}

// aeadUnavailable refuses, in Go before any cgo call, an AEAD this flavour does not offer: ChaCha20-Poly1305
// in the FIPS flavour (D-18 item 7), which the module does not approve. Every constructor that takes an AEAD
// name calls it first.
func aeadUnavailable(name CipherName) error {
	if fipsBuild && name == ChaCha20Poly1305 {
		return fmt.Errorf("awslc: %v: %w in the FIPS flavour (not an approved algorithm of the module)", name, ErrUnavailable)
	}
	return nil
}

// aeadKeyLen is the key length of an AEAD name and whether it is CCM.
func aeadKeyLen(name CipherName) (keyLen int, ccm, ok bool) {
	switch name {
	case AES128GCM:
		return 16, false, true
	case AES192GCM:
		return 24, false, true
	case AES256GCM, ChaCha20Poly1305:
		return 32, false, true
	case AES128CCM:
		return 16, true, true
	case AES192CCM:
		return 24, true, true
	case AES256CCM:
		return 32, true, true
	}
	return 0, false, false
}

// ccmMaxPayload is the longest payload AES-CCM takes with a nonce of nonceLen bytes: the length field is
// L = 15 - nonceLen bytes (NIST SP 800-38C §A.1, RFC 3610 §2), so a payload is below 2^(8·L). nonceLen is 7
// to 13 (validateAEADSizes); from L = 4 on, the limit is above maxCInt, which cLen already enforces.
func ccmMaxPayload(nonceLen int) int {
	if l := 15 - nonceLen; l < 4 {
		return 1<<(8*l) - 1
	}
	return maxCInt
}

// validateAEADSizes refuses nonce and tag lengths the standards do not allow, at construction, in Go (R13):
// CCM's nonce 7 to 13 bytes and tag an even 4 to 16 (SP 800-38C); GCM's nonce at least 1 byte and tag 12 to
// 16; ChaCha20-Poly1305's nonce exactly 12 and tag 12 to 16. As ossl-go's validateAEADSizes.
func validateAEADSizes(name CipherName, ccm bool, cfg aeadConfig) error {
	if ccm {
		if cfg.nonce < 7 || cfg.nonce > 13 {
			return fmt.Errorf("awslc: %v nonce must be 7 to 13 bytes (NIST SP 800-38C), not %d", name, cfg.nonce)
		}
		if cfg.tag < 4 || cfg.tag > 16 || cfg.tag%2 != 0 {
			return fmt.Errorf("awslc: %v tag must be an even 4 to 16 bytes (NIST SP 800-38C), not %d", name, cfg.tag)
		}
		return nil
	}
	if name == ChaCha20Poly1305 && cfg.nonce != 12 {
		return fmt.Errorf("awslc: %v nonce must be 12 bytes, not %d", name, cfg.nonce)
	}
	if cfg.nonce < 1 || cfg.nonce > maxCInt {
		return fmt.Errorf("awslc: %v nonce must be at least 1 byte, not %d", name, cfg.nonce)
	}
	if cfg.tag < 12 || cfg.tag > 16 {
		return fmt.Errorf("awslc: %v tag must be 12 to 16 bytes, not %d", name, cfg.tag)
	}
	return nil
}

// NonceSize returns the nonce length in bytes.
func (a *AEAD) NonceSize() int {
	if a == nil {
		return 0
	}
	return a.nonce
}

// Overhead returns the tag length in bytes.
func (a *AEAD) Overhead() int {
	if a == nil {
		return 0
	}
	return a.tag
}

// Name returns the AEAD's name.
func (a *AEAD) Name() CipherName {
	if a == nil {
		return 0
	}
	return a.name
}

// Seal encrypts and authenticates plaintext and aad and appends ciphertext and tag to dst, as
// crypto/cipher.AEAD. It panics on any error, as that interface has no error return; use SealErr for one.
// dst may be plaintext[:0] (in place) and must not overlap plaintext otherwise.
func (a *AEAD) Seal(dst, nonce, plaintext, aad []byte) []byte {
	out, err := a.SealErr(dst, nonce, plaintext, aad)
	if err != nil {
		panic(err)
	}
	return out
}

// SealErr is Seal with an error instead of a panic.
func (a *AEAD) SealErr(dst, nonce, plaintext, aad []byte) ([]byte, error) {
	if a != nil && a.random {
		return nil, fmt.Errorf("awslc: %v from NewAEADRandomNonce takes no caller nonce: use SealRandom", a.name)
	}
	return a.seal(dst, nonce, plaintext, aad)
}

// NewAEADRandomNonce returns an AES-GCM AEAD whose nonce the module generates (EVP_aead_aes_*_gcm_randnonce),
// for AES128GCM or AES256GCM with a 16- or 32-byte key: the AES-GCM encryption the FIPS module approves
// (F-10, Q-3). AES-192-GCM has no such mode in AWS-LC (F-53) and returns ErrUnavailable, as does any other
// name, before any cgo call. The tag is 16 bytes and the nonce 12. Seal with SealRandom; Open takes a nil
// nonce and SealRandom's output (ciphertext || tag || nonce); Seal and SealErr are errors.
func (c *Context) NewAEADRandomNonce(name CipherName, key []byte) (*AEAD, error) {
	var a *AEAD
	err := c.open(func() error {
		if name != AES128GCM && name != AES256GCM {
			return fmt.Errorf("awslc: NewAEADRandomNonce(%v): %w: the module-generated nonce exists for AES-128-GCM and AES-256-GCM only", name, ErrUnavailable)
		}
		keyLen, _, _ := aeadKeyLen(name)
		if len(key) != keyLen {
			return fmt.Errorf("awslc: %v takes a %d-byte key, not %d", name, keyLen, len(key))
		}
		buf, err := NewSecureBuffer(aeadCtxSize)
		if err != nil {
			return fmt.Errorf("awslc: NewAEADRandomNonce(%v): the key schedule's locked memory: %w", name, err)
		}
		ctx := (*C.EVP_AEAD_CTX)(unsafe.Pointer(&buf.Bytes()[0]))
		res := C.awslc_aead_init_randnonce(ctx, C.int(name), bytesPtr(key), C.size_t(len(key)))
		runtime.KeepAlive(key)
		if err := resultError("NewAEADRandomNonce("+name.String()+")", &res); err != nil {
			buf.Close()
			return err
		}
		a = &AEAD{name: name, random: true, nonce: 0, tag: 16 + randomNonceLen, policy: c.policy, buf: buf, ctx: ctx}
		a.cleanup = addCleanup(a, "AEAD", aeadState.free, aeadState{a.buf, a.ctx, nil})
		return nil
	})
	return a, err
}

// randomNonceLen is the length of the nonce a random-nonce AEAD appends after the tag (F-10).
const randomNonceLen = 12

// SealRandom encrypts and authenticates plaintext and aad with a nonce the module generates, and appends
// ciphertext || 16-byte tag || 12-byte nonce to dst. Only an AEAD from NewAEADRandomNonce has it.
func (a *AEAD) SealRandom(dst, plaintext, aad []byte) ([]byte, error) {
	if a != nil && !a.random {
		return nil, fmt.Errorf("awslc: %v: SealRandom needs an AEAD from NewAEADRandomNonce", a.name)
	}
	return a.seal(dst, nil, plaintext, aad)
}

// seal is SealErr and SealRandom: for a random-nonce AEAD the nonce is nil and the output carries it.
func (a *AEAD) seal(dst, nonce, plaintext, aad []byte) ([]byte, error) {
	if a == nil {
		return nil, ErrClosed
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}
	if len(nonce) != a.nonce {
		return nil, fmt.Errorf("awslc: %v nonce must be %d bytes, not %d", a.name, a.nonce, len(nonce))
	}
	if err := cLen(len(plaintext), a.tag); err != nil {
		return nil, fmt.Errorf("awslc: %v plaintext: %w", a.name, err)
	}
	if err := cLen(len(aad), 0); err != nil {
		return nil, fmt.Errorf("awslc: %v additional data: %w", a.name, err)
	}
	if a.ccm && len(plaintext) > ccmMaxPayload(a.nonce) {
		return nil, fmt.Errorf("awslc: %v plaintext of %d bytes is over %d, the most a %d-byte nonce allows (NIST SP 800-38C)",
			a.name, len(plaintext), ccmMaxPayload(a.nonce), a.nonce)
	}
	ret, out := sliceForAppend(dst, len(plaintext)+a.tag)
	if inexactOverlap(out, plaintext) {
		return nil, fmt.Errorf("awslc: %v: dst overlaps plaintext other than in place", a.name)
	}
	var res C.awslc_res
	if a.ccm {
		res = C.awslc_ccm_seal(a.tmpl, C.size_t(a.tag), bytesPtr(nonce), C.size_t(len(nonce)), bytesPtr(plaintext),
			C.size_t(len(plaintext)), bytesPtr(aad), C.size_t(len(aad)), bytesPtr(out))
	} else {
		res = C.awslc_aead_seal(a.ctx, bytesPtr(out), C.size_t(len(out)), bytesPtr(nonce), C.size_t(len(nonce)),
			bytesPtr(plaintext), C.size_t(len(plaintext)), bytesPtr(aad), C.size_t(len(aad)))
	}
	runtime.KeepAlive(nonce)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	shim := "awslc_aead_seal"
	if a.ccm {
		shim = "awslc_ccm_seal"
	}
	if err := serviceResult(a.name.String()+" Seal", shim, a.policy, &res, out); err != nil {
		return nil, err
	}
	if int(res.outlen) != len(out) {
		return nil, fmt.Errorf("awslc: %v Seal wrote %d bytes, not %d", a.name, res.outlen, len(out))
	}
	return ret, nil
}

// Open authenticates ciphertext (with its tag) and aad and appends the plaintext to dst, decrypting straight
// into dst's spare capacity. dst may be ciphertext[:0] (in place) and must not overlap ciphertext otherwise.
// A ciphertext that does not authenticate, or is shorter than the tag, returns exactly ErrVerification, and
// the bytes Open would have appended are zero.
func (a *AEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if a == nil {
		return nil, ErrClosed
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}
	if len(nonce) != a.nonce {
		return nil, fmt.Errorf("awslc: %v nonce must be %d bytes, not %d", a.name, a.nonce, len(nonce))
	}
	if err := cLen(len(ciphertext), 0); err != nil {
		return nil, fmt.Errorf("awslc: %v ciphertext: %w", a.name, err)
	}
	if err := cLen(len(aad), 0); err != nil {
		return nil, fmt.Errorf("awslc: %v additional data: %w", a.name, err)
	}
	if len(ciphertext) < a.tag {
		return nil, ErrVerification
	}
	n := len(ciphertext) - a.tag
	if a.ccm && n > ccmMaxPayload(a.nonce) {
		// No Seal under this nonce size makes a body that long, so it cannot authenticate: the oracle-tier
		// error, as for a ciphertext shorter than the tag.
		return nil, ErrVerification
	}
	ret, out := sliceForAppend(dst, n)
	if inexactOverlap(out, ciphertext) {
		return nil, fmt.Errorf("awslc: %v: dst overlaps ciphertext other than in place", a.name)
	}
	var res C.awslc_res
	if a.ccm {
		res = C.awslc_ccm_open(a.tmpl, C.size_t(a.tag), bytesPtr(nonce), C.size_t(len(nonce)), bytesPtr(ciphertext),
			C.size_t(n), (*C.uint8_t)(unsafe.Pointer(&ciphertext[n])), bytesPtr(aad), C.size_t(len(aad)), bytesPtr(out))
	} else {
		res = C.awslc_aead_open(a.ctx, bytesPtr(out), C.size_t(len(out)), bytesPtr(nonce), C.size_t(len(nonce)),
			bytesPtr(ciphertext), C.size_t(len(ciphertext)), bytesPtr(aad), C.size_t(len(aad)))
	}
	runtime.KeepAlive(nonce)
	runtime.KeepAlive(ciphertext)
	runtime.KeepAlive(aad)
	shim := "awslc_aead_open"
	if a.ccm {
		shim = "awslc_ccm_open"
	}
	if err := serviceResult(a.name.String()+" Open", shim, a.policy, &res, out); err != nil {
		clear(out) // a failed open was wiped in C (the shim), a RequireApproved refusal by gate; no second cgo call (R1)
		return nil, err
	}
	if int(res.outlen) != n {
		clear(out)
		return nil, fmt.Errorf("awslc: %v Open wrote %d bytes, not %d", a.name, res.outlen, n)
	}
	return ret, nil
}

// Close wipes the key schedule and frees it, after any Seal or Open in flight has returned. It is idempotent.
func (a *AEAD) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	a.cleanup.Stop()
	aeadState{a.buf, a.ctx, a.tmpl}.free()
	a.buf, a.ctx, a.tmpl = nil, nil, nil
	return nil
}
