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
// become a hang or an out-of-memory kill. A call's work is a product of its parameters, so each bound is on
// a whole call, never on one parameter alone: a call that passes every single bound can still multiply them.
const (
	// maxKDFOutput bounds every KDF's output length: 64 MiB, as ossl-go's output limit.
	maxKDFOutput = 64 << 20
	// maxPBKDF2Iterations bounds PBKDF2's iteration count: ten million, as ossl-go's, well above current
	// guidance and still seconds of work.
	maxPBKDF2Iterations = 10_000_000
	// maxPBKDF2Work bounds PBKDF2's whole work, iterations × output blocks (RFC 8018 §5.2 runs every
	// iteration once per digest-sized block of output): the work of a one-block call at the most iterations.
	maxPBKDF2Work = maxPBKDF2Iterations
	// maxScryptMemory bounds the memory one scrypt call allocates, 128·r·(N+p+1) bytes: 256 MiB.
	maxScryptMemory = 256 << 20
	// maxScryptWork bounds scrypt's whole work, N·r·p (RFC 7914 §5-6: each of the p lanes runs ROMix, 2·N
	// BlockMix calls of 2·r Salsa20/8 cores): 2^21, the work of a one-lane call at the most memory.
	maxScryptWork = maxScryptMemory / 128
	// maxKDFHashed bounds the bytes of caller input a KDF hashes again for every block of output it makes:
	// HKDF's info, SSKDF's secret and info, KBKDF's info, PBKDF2's salt, and scrypt's salt and lanes (its two
	// PBKDF2 passes). 1 GiB, about as many bytes as the most iterations of PBKDF2 hash. Input hashed once,
	// whatever its length, is not bounded here: its cost is linear in what the caller already holds.
	maxKDFHashed = 1 << 30
	// maxHKDFBlocks bounds HKDF's output in digest lengths: 255 (RFC 5869 §2.3), as AWS-LC's HKDF_expand.
	maxHKDFBlocks = 255
	// maxSSKDFSalt bounds SSKDFHMAC's salt: SHRT_MAX bytes, as AWS-LC's SSKDF_hmac.
	maxSSKDFSalt = 1<<15 - 1
	// scryptBlockSize is the digest length of scrypt's inner PBKDF2-HMAC-SHA256 (RFC 7914 §6).
	scryptBlockSize = 32
)

// digestSize is the output length in bytes of each fixed-length digest (FIPS 180-4, FIPS 202, RFC 1321). It
// is a Go table so that the bounds that depend on it are checked before any cgo call; TestDigestSizeMatchesC
// checks it against AWS-LC's EVP_MD_size. 0 for the XOFs and for a name that is not a digest.
func digestSize(d DigestName) int {
	switch d {
	case SHA1:
		return 20
	case SHA224, SHA512_224, SHA3_224:
		return 28
	case SHA256, SHA512_256, SHA3_256:
		return 32
	case SHA384, SHA3_384:
		return 48
	case SHA512, SHA3_512:
		return 64
	case MD5:
		return 16
	}
	return 0
}

// outBlocks is how many size-byte blocks n bytes of output take; n >= 1 and size >= 1.
func outBlocks(n, size int) int { return (n + size - 1) / size }

// checkHashed refuses a call that hashes perBlock bytes of input again for each of blocks output blocks when
// the product exceeds maxKDFHashed. Overflow-safe for any blocks >= 1 and perBlock >= 0.
func checkHashed(op string, blocks, perBlock int) error {
	if perBlock > maxKDFHashed/blocks {
		return fmt.Errorf("awslc: %s hashes %d bytes of input for each of %d output blocks, over %d bytes in all",
			op, perBlock, blocks, maxKDFHashed)
	}
	return nil
}

// kdfOp is one KDF call: its name, its digest (hasDigest false for scrypt, which takes none), its output
// length, the checks of its own parameters, and the one shim call.
type kdfOp struct {
	name      string
	shim      string // the shim call runs, for the strict gate (shimClass)
	digest    DigestName
	hasDigest bool
	n         int
	check     func() error
	call      func(out *C.uint8_t) C.awslc_res
}

// checkHKDF bounds HKDF's expand step: at most 255 digest lengths of output (RFC 5869 §2.3), and the info it
// hashes again for each of them.
func checkHKDF(op string, digest DigestName, info []byte, n int) func() error {
	return func() error {
		b := outBlocks(n, digestSize(digest))
		if b > maxHKDFBlocks {
			return fmt.Errorf("awslc: %s output length %d is over %d %v lengths (RFC 5869)", op, n, maxHKDFBlocks, digest)
		}
		return checkHashed(op, b, len(info))
	}
}

// HKDF derives n bytes from secret with RFC 5869 extract-and-expand over digest. salt and info may be empty.
// n is at most 255 digest lengths, and len(info) × the blocks of output at most 1 GiB. Every input crosses
// into C as a pointer to the caller's memory, in one call; nothing is copied into C.
func (c *Context) HKDF(digest DigestName, secret, salt, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "HKDF", shim: "awslc_hkdf", digest: digest, hasDigest: true, n: n,
		check: checkHKDF("HKDF", digest, info, n),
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
// expand step only. The bounds are HKDF's.
func (c *Context) HKDFExpand(digest DigestName, prk, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "HKDFExpand", shim: "awslc_hkdf_expand", digest: digest, hasDigest: true, n: n,
		check: checkHKDF("HKDFExpand", digest, info, n),
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_hkdf_expand(C.int(digest), bytesPtr(prk), C.size_t(len(prk)), bytesPtr(info),
				C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(prk)
	runtime.KeepAlive(info)
	return out, err
}

// checkPBKDF2 bounds PBKDF2's work: 1 <= iterations <= ten million, and iterations × output blocks at most
// ten million. digest and n are known good (kdf checks them first).
func checkPBKDF2(digest DigestName, iterations, n int) error {
	if iterations < 1 || iterations > maxPBKDF2Iterations {
		return fmt.Errorf("awslc: PBKDF2 iterations %d outside 1..%d", iterations, maxPBKDF2Iterations)
	}
	if b := outBlocks(n, digestSize(digest)); iterations > maxPBKDF2Work/b {
		return fmt.Errorf("awslc: PBKDF2 iterations %d × %d output blocks of %v is over %d", iterations, b, digest,
			maxPBKDF2Work)
	}
	return nil
}

// PBKDF2 derives n bytes from password with PBKDF2-HMAC over digest (RFC 8018). 1 <= iterations <= ten
// million, and since every iteration runs once per digest-sized block of output, iterations × blocks is at
// most ten million too: a ten-million-iteration call derives one block. len(salt) × blocks is at most 1 GiB.
func (c *Context) PBKDF2(digest DigestName, password, salt []byte, iterations, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "PBKDF2", shim: "awslc_pbkdf2", digest: digest, hasDigest: true, n: n,
		check: func() error {
			if err := checkPBKDF2(digest, iterations, n); err != nil {
				return err
			}
			return checkHashed("PBKDF2 salt", outBlocks(n, digestSize(digest)), len(salt))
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
// 256 MiB, and its work N·r·p at most 2^21 (N 2^14, r 8, p 16; or N 2^19, r 2, p 2). Its two inner PBKDF2
// passes hash the salt once per 32 bytes of lanes, and the 128·r·p bytes of lanes once per 32 bytes of
// output: each product is at most 1 GiB.
func (c *Context) Scrypt(password, salt []byte, N, r, p, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "Scrypt", shim: "awslc_scrypt", n: n,
		check: func() error {
			if err := checkScrypt(N, r, p); err != nil {
				return err
			}
			// checkScrypt has held 128·r·p below maxScryptMemory, so nothing here overflows.
			lanes := 128 * r * p
			if err := checkHashed("Scrypt salt", outBlocks(lanes, scryptBlockSize), len(salt)); err != nil {
				return err
			}
			return checkHashed("Scrypt lanes", outBlocks(n, scryptBlockSize), lanes)
		},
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

// checkScrypt checks scrypt's parameters in Go: RFC 7914 §2's, the memory bound and the work bound. Every
// product here is formed only once the bounds before it hold, so none overflows even for a 32-bit int: r is
// bounded by the memory before 16·r and 128·r are formed, and the work bound divides instead of
// multiplying.
func checkScrypt(N, r, p int) error {
	if N < 2 || N&(N-1) != 0 {
		return fmt.Errorf("awslc: scrypt N %d is not a power of two >= 2", N)
	}
	if r < 1 || p < 1 || r > (1<<30-1)/p {
		return fmt.Errorf("awslc: scrypt r %d, p %d: want r, p >= 1 and r·p < 2^30", r, p)
	}
	// 128·r·(N+p+1) <= maxScryptMemory needs 128·r < maxScryptMemory first; then 128·r and 16·r fit in an
	// int on every platform.
	if r > maxScryptMemory/128 {
		return fmt.Errorf("awslc: scrypt N %d, r %d, p %d needs more than %d bytes", N, r, p, maxScryptMemory)
	}
	if 16*r <= 63 && uint64(N) >= uint64(1)<<(16*r) {
		return fmt.Errorf("awslc: scrypt N %d must be below 2^(16·r) for r %d", N, r)
	}
	blocks := maxScryptMemory / (128 * r)
	if N > blocks || p+1 > blocks-N {
		return fmt.Errorf("awslc: scrypt N %d, r %d, p %d needs more than %d bytes", N, r, p, maxScryptMemory)
	}
	// N·r·p <= maxScryptWork, written as a division so that it holds for a 32-bit int too (N·r·p reaches
	// about 2^39 within the memory bound). N >= 2 here.
	if r*p > maxScryptWork/N {
		return fmt.Errorf("awslc: scrypt N %d × r %d × p %d is over %d", N, r, p, maxScryptWork)
	}
	return nil
}

var errNoSecret = errors.New("awslc: the KDF needs a non-empty secret")

// checkSSKDF checks the one-step KDF's inputs: a non-empty secret, and the secret and info, which it hashes
// again for each digest-sized block of output, at most 1 GiB in all.
func checkSSKDF(op string, digest DigestName, secret, info []byte, n int) error {
	if len(secret) == 0 {
		return errNoSecret
	}
	b := outBlocks(n, digestSize(digest))
	if err := checkHashed(op+" secret", b, len(secret)); err != nil {
		return err
	}
	return checkHashed(op+" info", b, len(info))
}

// SSKDFDigest derives n bytes from secret with the one-step KDF of NIST SP 800-56C rev 2 §4, option 1 (a
// digest). secret must not be empty; info is FixedInfo and may be empty. len(secret) × the output blocks,
// and len(info) × the output blocks, are each at most 1 GiB.
func (c *Context) SSKDFDigest(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "SSKDFDigest", shim: "awslc_sskdf_digest", digest: digest, hasDigest: true, n: n,
		check: func() error { return checkSSKDF("SSKDFDigest", digest, secret, info, n) },
		call: func(out *C.uint8_t) C.awslc_res {
			return C.awslc_sskdf_digest(C.int(digest), bytesPtr(secret), C.size_t(len(secret)), bytesPtr(info),
				C.size_t(len(info)), out, C.size_t(n))
		}})
	runtime.KeepAlive(secret)
	runtime.KeepAlive(info)
	return out, err
}

// SSKDFHMAC derives n bytes from secret with the one-step KDF of NIST SP 800-56C rev 2 §4, option 2 (HMAC
// over digest). An empty salt is the all-zero salt of the digest's block size; a salt is at most SHRT_MAX
// (32767) bytes, as AWS-LC's. The secret and info bounds are SSKDFDigest's.
func (c *Context) SSKDFHMAC(digest DigestName, secret, info, salt []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "SSKDFHMAC", shim: "awslc_sskdf_hmac", digest: digest, hasDigest: true, n: n,
		check: func() error {
			if err := checkSSKDF("SSKDFHMAC", digest, secret, info, n); err != nil {
				return err
			}
			if len(salt) > maxSSKDFSalt {
				return fmt.Errorf("awslc: SSKDFHMAC salt of %d bytes is over %d", len(salt), maxSSKDFSalt)
			}
			return nil
		},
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
// digest as the PRF, a 32-bit big-endian counter before info. It is the one KBKDF mode AWS-LC has. secret
// must not be empty; len(info) × the output blocks is at most 1 GiB (the key is installed once).
func (c *Context) KBKDF(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	out, err := c.kdf(kdfOp{name: "KBKDF", shim: "awslc_kbkdf_ctr_hmac", digest: digest, hasDigest: true, n: n,
		check: func() error {
			if len(secret) == 0 {
				return errNoSecret
			}
			return checkHashed("KBKDF info", outBlocks(n, digestSize(digest)), len(info))
		},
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
// which the shim wipes on failure. The KDF's own checks run only once the digest and n are known good, so
// they may divide by digestSize and outBlocks.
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
		if err := serviceResult(op.name, op.shim, c.policy, &res, buf); err != nil {
			return err
		}
		out = buf
		return nil
	})
	return out, err
}
