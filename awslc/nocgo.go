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
