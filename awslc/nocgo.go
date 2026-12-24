//go:build !cgo

package awslc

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

// KeyOption configures GenerateKey.
type KeyOption func(*keyOptions)

type keyOptions struct{}

// WithRSABits sets the RSA modulus size.
func WithRSABits(bits int) KeyOption { return func(*keyOptions) {} }

// WithGroup sets the curve of an EC key.
func WithGroup(c Curve) KeyOption { return func(*keyOptions) {} }

// Key is unavailable in a build without cgo.
type Key struct{}

// GenerateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) GenerateKey(alg KeyAlgorithm, opts ...KeyOption) (*Key, error) {
	return nil, c.open(unavailable)
}

// ParsePKCS8PrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParsePKCS8PrivateKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParsePKCS8PrivateKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParsePKCS8PrivateKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSEC1PrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSEC1PrivateKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSEC1PrivateKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSEC1PrivateKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSPKIPublicKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSPKIPublicKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSPKIPublicKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSPKIPublicKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseRawPrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseRawPrivateKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	return nil, c.open(unavailable)
}

// ParseRawPublicKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseRawPublicKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	return nil, c.open(unavailable)
}

// Type returns ErrUnavailable.
func (k *Key) Type() (KeyAlgorithm, error) { return 0, ErrUnavailable }

// Bits returns ErrUnavailable.
func (k *Key) Bits() (int, error) { return 0, ErrUnavailable }

// Size returns ErrUnavailable.
func (k *Key) Size() (int, error) { return 0, ErrUnavailable }

// Public returns ErrUnavailable.
func (k *Key) Public() (*Key, error) { return nil, ErrUnavailable }

// Close returns nil.
func (k *Key) Close() error { return nil }

// MarshalPKCS8 returns ErrUnavailable.
func (k *Key) MarshalPKCS8() ([]byte, error) { return nil, ErrUnavailable }

// MarshalPKCS8PEM returns ErrUnavailable.
func (k *Key) MarshalPKCS8PEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSEC1 returns ErrUnavailable.
func (k *Key) MarshalSEC1() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSEC1PEM returns ErrUnavailable.
func (k *Key) MarshalSEC1PEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSPKI returns ErrUnavailable.
func (k *Key) MarshalSPKI() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSPKIPEM returns ErrUnavailable.
func (k *Key) MarshalSPKIPEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalRawPrivateKey returns ErrUnavailable.
func (k *Key) MarshalRawPrivateKey() ([]byte, error) { return nil, ErrUnavailable }

// MarshalRawPublicKey returns ErrUnavailable.
func (k *Key) MarshalRawPublicKey() ([]byte, error) { return nil, ErrUnavailable }

func unavailable() error { return ErrUnavailable }
