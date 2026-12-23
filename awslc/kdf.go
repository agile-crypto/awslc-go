//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

// Cost and size bounds of the KDFs, checked in Go before the one cgo call. A KDF call cannot be cancelled
// and holds an OS thread for as long as it runs, so a cost parameter that arrives in a request must not
// become a hang or an out-of-memory kill.
const (
	// maxKDFOutput bounds every KDF's output length: 64 MiB, as ossl-go's output limit.
	maxKDFOutput = 64 << 20
	// maxPBKDF2Iterations bounds PBKDF2's iteration count: ten million, as ossl-go's, well above current
	// guidance and still seconds of work.
	maxPBKDF2Iterations = 10_000_000
	// maxScryptMemory bounds the memory one scrypt call allocates, 128·r·(N+p+1) bytes: 256 MiB.
	maxScryptMemory = 256 << 20
)

// kdfOp is one KDF call: its name, its digest (hasDigest false for scrypt, which takes none), its output
// length, the checks of its own parameters, and the one shim call.
type kdfOp struct {
	name      string
	digest    DigestName
	hasDigest bool
	n         int
	check     func() error
	call      func(out *C.uint8_t) C.awslc_res
}

// HKDF derives n bytes from secret with RFC 5869 extract-and-expand over digest. salt and info may be empty.
// Every input crosses into C as a pointer to the caller's memory, in one call; nothing is copied into C.
func (c *Context) HKDF(digest DigestName, secret, salt, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "HKDF", digest: digest, hasDigest: true, n: n,
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_hkdf(C.int(digest), bytesPtr(secret), C.size_t(len(secret)), bytesPtr(salt),
				C.size_t(len(salt)), bytesPtr(info), C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(secret)
	runtime.KeepAlive(salt)
	runtime.KeepAlive(info)
	return out, err
}

// HKDFExpand derives n bytes from prk, an already uniform key (an HKDF extract output), with RFC 5869's
// expand step only.
func (c *Context) HKDFExpand(digest DigestName, prk, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "HKDFExpand", digest: digest, hasDigest: true, n: n,
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_hkdf_expand(C.int(digest), bytesPtr(prk), C.size_t(len(prk)), bytesPtr(info),
				C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(prk)
	runtime.KeepAlive(info)
	return out, err
}

// PBKDF2 derives n bytes from password with PBKDF2-HMAC over digest (RFC 8018), 1 <= iterations <= ten
// million.
func (c *Context) PBKDF2(digest DigestName, password, salt []byte, iterations, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "PBKDF2", digest: digest, hasDigest: true, n: n,
		check: func() error {
			if iterations < 1 || iterations > maxPBKDF2Iterations {
				return fmt.Errorf("awslc: PBKDF2 iterations %d outside 1..%d", iterations, maxPBKDF2Iterations)
			}
			return nil
		},
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_pbkdf2(C.int(digest), bytesPtr(password), C.size_t(len(password)), bytesPtr(salt),
				C.size_t(len(salt)), C.uint32_t(iterations), out, C.size_t(n))
		}})
	runtime.KeepAlive(password)
	runtime.KeepAlive(salt)
	return out, err
}

// Scrypt derives n bytes from password with scrypt (RFC 7914). N is a power of two, N >= 2; r, p >= 1, with
// N < 2^(16·r) and r·p < 2^30 (RFC 7914 §2); the memory the call needs, 128·r·(N+p+1) bytes, is at most
// 256 MiB.
func (c *Context) Scrypt(password, salt []byte, N, r, p, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "Scrypt", n: n,
		check: func() error { return checkScrypt(N, r, p) },
		call: func(out *C.uint8_t) C.awslc_res {
			// max_mem is AWS-LC's own limit; checkScrypt has bounded the need to maxScryptMemory already, and
			// the slack covers AWS-LC's rounding.
			return C.awslc_scrypt(bytesPtr(password), C.size_t(len(password)), bytesPtr(salt),
				C.size_t(len(salt)), C.uint64_t(N), C.uint64_t(r), C.uint64_t(p),
				C.size_t(maxScryptMemory+1<<20), out, C.size_t(n))
		}})
	runtime.KeepAlive(password)
	runtime.KeepAlive(salt)
	return out, err
}

// checkScrypt checks scrypt's parameters, overflow-safe, in Go.
func checkScrypt(N, r, p int) error {
	if N < 2 || N&(N-1) != 0 {
		return fmt.Errorf("awslc: scrypt N %d is not a power of two >= 2", N)
	}
	if r < 1 || p < 1 || r > (1<<30-1)/p {
		return fmt.Errorf("awslc: scrypt r %d, p %d: want r, p >= 1 and r·p < 2^30", r, p)
	}
	if 16*r <= 63 && uint64(N) >= uint64(1)<<(16*r) {
		return fmt.Errorf("awslc: scrypt N %d must be below 2^(16·r) for r %d", N, r)
	}
	// 128·r·(N+p+1) <= maxScryptMemory, written so that nothing overflows.
	blocks := maxScryptMemory / (128 * r)
	if N > blocks || p+1 > blocks-N {
		return fmt.Errorf("awslc: scrypt N %d, r %d, p %d needs more than %d bytes", N, r, p, maxScryptMemory)
	}
	return nil
}

var errNoSecret = errors.New("awslc: the KDF needs a non-empty secret")

func needSecret(secret []byte) func() error {
	return func() error {
		if len(secret) == 0 {
			return errNoSecret
		}
		return nil
	}
}

// SSKDFDigest derives n bytes from secret with the one-step KDF of NIST SP 800-56C rev 2 §4, option 1 (a
// digest). secret must not be empty; info is FixedInfo and may be empty.
func (c *Context) SSKDFDigest(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "SSKDFDigest", digest: digest, hasDigest: true, n: n, check: needSecret(secret),
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_sskdf_digest(C.int(digest), bytesPtr(secret), C.size_t(len(secret)), bytesPtr(info),
				C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(secret)
	runtime.KeepAlive(info)
	return out, err
}

// SSKDFHMAC derives n bytes from secret with the one-step KDF of NIST SP 800-56C rev 2 §4, option 2 (HMAC
// over digest). An empty salt is the all-zero salt of the digest's block size.
func (c *Context) SSKDFHMAC(digest DigestName, secret, info, salt []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "SSKDFHMAC", digest: digest, hasDigest: true, n: n, check: needSecret(secret),
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_sskdf_hmac(C.int(digest), bytesPtr(secret), C.size_t(len(secret)), bytesPtr(info),
				C.size_t(len(info)), bytesPtr(salt), C.size_t(len(salt)), out, C.size_t(n))
		}})
	runtime.KeepAlive(secret)
	runtime.KeepAlive(info)
	runtime.KeepAlive(salt)
	return out, err
}

// KBKDF derives n bytes from secret with the counter-mode KDF of NIST SP 800-108 rev 1 §4.1, HMAC over
// digest as the PRF, a 32-bit big-endian counter before info. It is the one KBKDF mode AWS-LC has.
func (c *Context) KBKDF(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "KBKDF", digest: digest, hasDigest: true, n: n, check: needSecret(secret),
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_kbkdf_ctr_hmac(C.int(digest), bytesPtr(secret), C.size_t(len(secret)), bytesPtr(info),
				C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(secret)
	runtime.KeepAlive(info)
	return out, err
}

// kdf runs one KDF under the context: ErrClosed first on a closed or nil Context, then the digest, the
// output length and the KDF's own checks in Go, then exactly one cgo call into a fresh Go buffer of n bytes,
// which the shim wipes on failure.
func (c *Context) kdf(op kdfOp) ([]byte, error) {
	var out []byte
	err := c.open(func() error {
		if op.hasDigest {
			if err := checkDigestName(op.digest); err != nil {
				return err
			}
			if op.digest == SHAKE128 || op.digest == SHAKE256 {
				return fmt.Errorf("awslc: %s over the extendable-output function %v", op.name, op.digest)
			}
		}
		if op.n < 1 || op.n > maxKDFOutput {
			return fmt.Errorf("awslc: %s output length %d outside 1..%d", op.name, op.n, maxKDFOutput)
		}
		if op.check != nil {
			if err := op.check(); err != nil {
				return err
			}
		}
		buf := make([]byte, op.n)
		res := op.call((*C.uint8_t)(unsafe.Pointer(&buf[0])))
		if err := resultError(op.name, &res); err != nil {
			return err
		}
		out = buf
		return nil
	})
	return out, err
}
