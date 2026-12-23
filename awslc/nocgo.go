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
