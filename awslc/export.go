//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// The secure export variants (DESIGN 6.4.5, R21, D-17 item 3). The plain functions return key bytes as a Go
// slice the caller owns; these keep them out of the Go heap: in a SecureBuffer (locked, excluded from core
// dumps, wiped on Close), or wrapped with AES-KWP (RFC 5649) under a KeyWrap. Each is one cgo call (R1),
// except NewAEADFromSecure, which costs what NewAEAD does (two calls for AES-GCM and ChaCha20-Poly1305).
//
// A function that writes into a SecureBuffer writes at its start, returns the length it wrote, and zeroes the
// rest, so that what a reused buffer held before does not stay next to the new key. A buffer too short for
// the output is an error, checked in Go before any cgo call where the length is known, and then nothing is
// written. A function that reads a key from a SecureBuffer reads all of it, or its first n bytes when it takes
// n. A nil or closed SecureBuffer or KeyWrap is ErrClosed.

// kwpOverhead is RFC 5649's integrity block.
const kwpOverhead = 8

// GenerateKeyInto fills all of sb with random bytes from AWS-LC's DRBG: a symmetric key of sb.Len() bytes.
func (c *Context) GenerateKeyInto(sb *SecureBuffer) error {
	return c.open(func() error {
		return sb.with(func(data *C.uint8_t, n int) error {
			res := C.awslc_rand_into(data, C.size_t(n))
			return serviceResult("GenerateKeyInto", "awslc_rand_into", c.policy, &res, unsafe.Slice((*byte)(unsafe.Pointer(data)), n))
		})
	})
}

// NewAEADFromSecure is NewAEAD keyed with all of sb. An sb.Len() that is not name's key length is an error.
// The AEAD keeps its own key schedule; sb may be closed once NewAEADFromSecure returns.
func (c *Context) NewAEADFromSecure(name CipherName, sb *SecureBuffer, opts ...AEADOption) (*AEAD, error) {
	var a *AEAD
	err := c.open(func() error {
		if err := aeadUnavailable(name); err != nil {
			return fmt.Errorf("awslc: NewAEADFromSecure: %w", err)
		}
		return sb.with(func(data *C.uint8_t, n int) error {
			keyLen, _, ok := aeadKeyLen(name)
			if !ok {
				return fmt.Errorf("awslc: NewAEADFromSecure: %v is not an AEAD (want AES-GCM, AES-CCM or ChaCha20-Poly1305)", name)
			}
			if n != keyLen {
				return fmt.Errorf("awslc: NewAEADFromSecure: %v takes a %d-byte key, the SecureBuffer has %d", name, keyLen, n)
			}
			var err error
			a, err = newAEAD(name, unsafe.Slice((*byte)(unsafe.Pointer(data)), n), c.policy, opts)
			return err
		})
	})
	return a, err
}

// MarshalPrivateKeyInto writes the bytes MarshalPKCS8 returns for k at the start of sb and returns their
// length. The DER is built in the shim and copied into sb, and no copy of it reaches the Go heap. An sb shorter
// than the DER is an error, and nothing is written.
func (k *Key) MarshalPrivateKeyInto(sb *SecureBuffer) (int, error) {
	var out int
	err := k.use(func(p *C.EVP_PKEY) error {
		if !k.priv {
			return fmt.Errorf("awslc: MarshalPrivateKeyInto: the key has no private half")
		}
		return sb.with(func(data *C.uint8_t, n int) error {
			if want, ok := pkcs8Len(k); ok && n < want {
				return fmt.Errorf("awslc: MarshalPrivateKeyInto: a %d-byte SecureBuffer is shorter than the %d-byte PKCS#8", n, want)
			}
			res := C.awslc_marshal_pkcs8_into(p, data, C.size_t(n))
			if err := resultError("MarshalPrivateKeyInto", &res); err != nil {
				return err
			}
			out = int(res.outlen)
			return nil
		})
	})
	return out, err
}

// pkcs8Len is the length of k's PKCS#8 when it depends on the key type alone, so that a short SecureBuffer
// is refused in Go. For RSA and EC keys the length varies by key, and the shim checks it, writing nothing.
func pkcs8Len(k *Key) (int, bool) {
	switch k.alg {
	case Ed25519, X25519:
		return 48, true
	default:
		return 0, false
	}
}

// ParsePrivateKeySecure parses the first n bytes of sb as DER PKCS#8, in place, as ParsePKCS8PrivateKey does:
// AWS-LC reads the SecureBuffer's memory, and no copy of it reaches the Go heap. n outside 1..sb.Len() is an
// error, and so are trailing bytes after the DER within those n.
func (c *Context) ParsePrivateKeySecure(sb *SecureBuffer, n int) (*Key, error) {
	var k *Key
	err := c.open(func() error {
		return sb.with(func(data *C.uint8_t, size int) error {
			if n < 1 || n > size {
				return fmt.Errorf("awslc: ParsePrivateKeySecure: n = %d outside 1..%d, the SecureBuffer's length", n, size)
			}
			var out *C.EVP_PKEY
			var info C.awslc_key_info
			res := C.awslc_parse_pkcs8(data, C.size_t(n), &out, &info)
			if err := resultError("ParsePrivateKeySecure", &res); err != nil {
				return err
			}
			k = newKey(out, &info, c.policy)
			return nil
		})
	})
	return k, err
}

// paddedKeyWrap runs f with kek's key schedules under its read lock when kek is an open, padded (AES-KWP,
// RFC 5649) KeyWrap. An unpadded KeyWrap is an error; a nil or closed one is ErrClosed.
func paddedKeyWrap(op string, kek *KeyWrap, f func(ks *C.uint8_t) error) error {
	if kek == nil {
		return ErrClosed
	}
	kek.mu.RLock()
	defer kek.mu.RUnlock()
	if kek.closed {
		return ErrClosed
	}
	if !kek.padded {
		return fmt.Errorf("awslc: %s takes a padded KeyWrap (AES-KWP, RFC 5649), not %v", op, kek.name)
	}
	return f((*C.uint8_t)(unsafe.Pointer(&kek.ks.Bytes()[0])))
}

// WrapKey wraps all of sb with kek (AES-KWP, RFC 5649): kek.Wrap of sb's bytes.
func WrapKey(kek *KeyWrap, sb *SecureBuffer) ([]byte, error) {
	var out []byte
	err := paddedKeyWrap("WrapKey", kek, func(ks *C.uint8_t) error {
		return sb.with(func(data *C.uint8_t, n int) error {
			if err := cLen(n, 16); err != nil {
				return fmt.Errorf("awslc: WrapKey: %w", err)
			}
			buf := make([]byte, (n+7)/8*8+kwpOverhead)
			res := C.awslc_keywrap_run(ks, 1, 1, data, C.size_t(n), cbytes(buf), C.size_t(len(buf)))
			if err := serviceResult("WrapKey", "awslc_keywrap_run", kek.policy, &res, buf); err != nil {
				return err
			}
			out = buf[:res.outlen]
			return nil
		})
	})
	return out, err
}

// MarshalPrivateKeyWrapped returns kek.Wrap of the bytes MarshalPKCS8 returns for k. The DER is built on the
// shim's stack (wiped before it returns) and wrapped in place in the output buffer in the same call, so no
// copy of it is left on the Go heap. kek must be padded (AES-KWP, RFC 5649).
func (k *Key) MarshalPrivateKeyWrapped(kek *KeyWrap) ([]byte, error) {
	var out []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if !k.priv {
			return fmt.Errorf("awslc: MarshalPrivateKeyWrapped: the key has no private half")
		}
		return paddedKeyWrap("MarshalPrivateKeyWrapped", kek, func(ks *C.uint8_t) error {
			// Room for the largest PKCS#8 the binding makes, padded, and the integrity block; the shim checks
			// the real length.
			buf := make([]byte, C.AWSLC_MARSHAL_CAP+kwpOverhead)
			res := C.awslc_marshal_pkcs8_wrapped(p, ks, cbytes(buf), C.size_t(len(buf)))
			if err := serviceResult("MarshalPrivateKeyWrapped", "awslc_marshal_pkcs8_wrapped", kek.policy, &res, buf); err != nil {
				return err
			}
			out = buf[:res.outlen]
			return nil
		})
	})
	return out, err
}

// UnwrapKeyInto unwraps blob with kek (AES-KWP, RFC 5649) into the start of sb and returns the key's length;
// the rest of sb is zeroed. sb.Len() must be at least len(blob)-8. A blob that does not unwrap, a blob of a
// length no AES-KWP wrap has included, is exactly ErrVerification, and all of sb is zeroed (R15).
func UnwrapKeyInto(kek *KeyWrap, blob []byte, sb *SecureBuffer) (int, error) {
	var out int
	err := paddedKeyWrap("UnwrapKeyInto", kek, func(ks *C.uint8_t) error {
		return sb.with(func(data *C.uint8_t, n int) error {
			if err := cLen(len(blob), 0); err != nil {
				return fmt.Errorf("awslc: UnwrapKeyInto: %w", err)
			}
			if len(blob) < 16 || len(blob)%8 != 0 {
				// Not a wrap at all (KeyWrap.Unwrap's rule): refused in Go, with the failed unwrap's result.
				clear(unsafe.Slice((*byte)(unsafe.Pointer(data)), n))
				return ErrVerification
			}
			want := len(blob) - kwpOverhead
			if n < want {
				return fmt.Errorf("awslc: UnwrapKeyInto: a %d-byte SecureBuffer is shorter than the %d bytes the blob unwraps to", n, want)
			}
			// The shim gets all of sb: it writes the candidate key before it checks the integrity value, and
			// wipes all of sb on failure; on success it zeroes sb past the key.
			res := C.awslc_keywrap_run(ks, 1, 0, cbytes(blob), C.size_t(len(blob)), data, C.size_t(n))
			if err := serviceResult("UnwrapKeyInto", "awslc_keywrap_run", kek.policy, &res, unsafe.Slice((*byte)(unsafe.Pointer(data)), n)); err != nil {
				return err
			}
			out = int(res.outlen)
			return nil
		})
	})
	return out, err
}
