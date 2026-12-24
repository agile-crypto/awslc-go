//go:build !cgo

package awslc

import "strconv"

// This file mirrors the cgo API for a build without cgo (CGO_ENABLED=0): the package compiles, every
// operation returns ErrUnavailable, and what needs no library (Zero, names, Context bookkeeping) works.
// make api-parity fails when this file and the cgo files export different APIs.

// fipsBuild is false: a build without cgo links no AWS-LC.
const fipsBuild = false

// Version returns "" in a build without cgo.
func Version() string { return "" }

// BuildVersion returns "" in a build without cgo.
func BuildVersion() string { return "" }

// FIPS returns false in a build without cgo.
func FIPS() bool { return false }

// CheckVersion returns ErrUnavailable in a build without cgo.
func CheckVersion() error { return ErrUnavailable }

// SelfTest returns ErrUnavailable in a build without cgo.
func SelfTest() error { return ErrUnavailable }

// SecureBuffer is unavailable in a build without cgo.
type SecureBuffer struct{}

// NewSecureBuffer returns ErrUnavailable in a build without cgo.
func NewSecureBuffer(n int) (*SecureBuffer, error) { return nil, ErrUnavailable }

// Bytes returns nil.
func (b *SecureBuffer) Bytes() []byte { return nil }

// Len returns 0.
func (b *SecureBuffer) Len() int { return 0 }

// Close returns nil.
func (b *SecureBuffer) Close() error { return nil }

// Zero overwrites b with zeros.
func Zero(b []byte) { clear(b) }

// Hash is unavailable in a build without cgo.
type Hash struct{}

// NewHash returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewHash(name DigestName) (*Hash, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// IsXOF returns false.
func (h *Hash) IsXOF() bool { return false }

// Name returns 0.
func (h *Hash) Name() DigestName { return 0 }

// Size returns 0.
func (h *Hash) Size() int { return 0 }

// BlockSize returns 0.
func (h *Hash) BlockSize() int { return 0 }

// Write returns ErrUnavailable.
func (h *Hash) Write(p []byte) (int, error) { return 0, ErrUnavailable }

// Sum returns b unchanged.
func (h *Hash) Sum(b []byte) []byte { return b }

// SumXOF returns ErrUnavailable.
func (h *Hash) SumXOF(n int) ([]byte, error) { return nil, ErrUnavailable }

// Reset does nothing.
func (h *Hash) Reset() {}

// Err returns ErrUnavailable.
func (h *Hash) Err() error { return ErrUnavailable }

// Close returns nil.
func (h *Hash) Close() error { return nil }

// Digest returns ErrUnavailable in a build without cgo.
func Digest(name DigestName, data []byte) ([]byte, error) { return nil, ErrUnavailable }

// DigestXOF returns ErrUnavailable in a build without cgo.
func DigestXOF(name DigestName, data []byte, n int) ([]byte, error) { return nil, ErrUnavailable }

// MACParams names what a MAC runs over: Digest for HMAC, Cipher for CMAC.
type MACParams struct {
	Digest DigestName
	Cipher CipherName
}

// MAC is unavailable in a build without cgo.
type MAC struct{}

// NewMAC returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewMAC(algorithm MACName, key []byte, p MACParams) (*MAC, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// Name returns 0.
func (m *MAC) Name() MACName { return 0 }

// Size returns 0.
func (m *MAC) Size() int { return 0 }

// BlockSize returns 0.
func (m *MAC) BlockSize() int { return 0 }

// Write returns ErrUnavailable.
func (m *MAC) Write(p []byte) (int, error) { return 0, ErrUnavailable }

// Sum returns b unchanged.
func (m *MAC) Sum(b []byte) []byte { return b }

// Reset does nothing.
func (m *MAC) Reset() {}

// Err returns ErrUnavailable.
func (m *MAC) Err() error { return ErrUnavailable }

// Close returns nil.
func (m *MAC) Close() error { return nil }

// kdfUnavailable is what every KDF returns in a build without cgo: ErrClosed on a closed or nil Context,
// ErrUnavailable otherwise.
func (c *Context) kdfUnavailable() ([]byte, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// HKDF returns ErrUnavailable in a build without cgo.
func (c *Context) HKDF(digest DigestName, secret, salt, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// HKDFExpand returns ErrUnavailable in a build without cgo.
func (c *Context) HKDFExpand(digest DigestName, prk, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// PBKDF2 returns ErrUnavailable in a build without cgo.
func (c *Context) PBKDF2(digest DigestName, password, salt []byte, iterations, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// Scrypt returns ErrUnavailable in a build without cgo.
func (c *Context) Scrypt(password, salt []byte, N, r, p, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// SSKDFDigest returns ErrUnavailable in a build without cgo.
func (c *Context) SSKDFDigest(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// SSKDFHMAC returns ErrUnavailable in a build without cgo.
func (c *Context) SSKDFHMAC(digest DigestName, secret, info, salt []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// KBKDF returns ErrUnavailable in a build without cgo.
func (c *Context) KBKDF(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// AEADOption overrides an AEAD's default nonce or tag size.
type AEADOption func(*aeadConfig)

type aeadConfig struct{ nonce, tag int }

// WithIVSize sets the nonce length in bytes.
func WithIVSize(n int) AEADOption { return func(c *aeadConfig) { c.nonce = n } }

// WithTagSize sets the tag length in bytes.
func WithTagSize(n int) AEADOption { return func(c *aeadConfig) { c.tag = n } }

// AEAD is unavailable in a build without cgo.
type AEAD struct{}

// NewAEAD returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewAEAD(name CipherName, key []byte, opts ...AEADOption) (*AEAD, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// NonceSize returns 0.
func (a *AEAD) NonceSize() int { return 0 }

// Overhead returns 0.
func (a *AEAD) Overhead() int { return 0 }

// Name returns 0.
func (a *AEAD) Name() CipherName { return 0 }

// Seal panics with ErrUnavailable.
func (a *AEAD) Seal(dst, nonce, plaintext, aad []byte) []byte { panic(ErrUnavailable) }

// SealErr returns ErrUnavailable.
func (a *AEAD) SealErr(dst, nonce, plaintext, aad []byte) ([]byte, error) { return nil, ErrUnavailable }

// Open returns ErrUnavailable.
func (a *AEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (a *AEAD) Close() error { return nil }

// PaddingScheme is the padding of a block cipher mode (CBC).
type PaddingScheme int

const (
	// PaddingPKCS7 is PKCS#7 padding, the default.
	PaddingPKCS7 PaddingScheme = iota
	// PaddingNone adds nothing.
	PaddingNone
)

func (p PaddingScheme) String() string {
	switch p {
	case PaddingPKCS7:
		return "PKCS#7"
	case PaddingNone:
		return "none"
	default:
		return "PaddingScheme(" + strconv.Itoa(int(p)) + ")"
	}
}

// CipherOption configures NewCipher.
type CipherOption func(*cipherConfig)

type cipherConfig struct{ padding PaddingScheme }

// WithPadding sets the padding of a CBC cipher.
func WithPadding(p PaddingScheme) CipherOption { return func(c *cipherConfig) { c.padding = p } }

// Cipher is unavailable in a build without cgo.
type Cipher struct{}

// NewCipher returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewCipher(name CipherName, key []byte, opts ...CipherOption) (*Cipher, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// IVSize returns 0.
func (x *Cipher) IVSize() int { return 0 }

// BlockSize returns 0.
func (x *Cipher) BlockSize() int { return 0 }

// Name returns 0.
func (x *Cipher) Name() CipherName { return 0 }

// Padding returns 0.
func (x *Cipher) Padding() PaddingScheme { return 0 }

// Encrypt returns ErrUnavailable.
func (x *Cipher) Encrypt(dst, iv, plaintext []byte) ([]byte, error) { return nil, ErrUnavailable }

// Decrypt returns ErrUnavailable.
func (x *Cipher) Decrypt(dst, iv, ciphertext []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (x *Cipher) Close() error { return nil }

// KeyWrap is unavailable in a build without cgo.
type KeyWrap struct{}

// NewKeyWrap returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewKeyWrap(kek []byte, padded bool) (*KeyWrap, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// Name returns 0.
func (w *KeyWrap) Name() CipherName { return 0 }

// Wrap returns ErrUnavailable.
func (w *KeyWrap) Wrap(key []byte) ([]byte, error) { return nil, ErrUnavailable }

// Unwrap returns ErrUnavailable.
func (w *KeyWrap) Unwrap(wrapped []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (w *KeyWrap) Close() error { return nil }
