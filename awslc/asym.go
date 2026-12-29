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

// RSA-OAEP, key encapsulation (ML-KEM) and key agreement (ECDH, X25519). Each operation is one cgo call into
// a service shim (R1); every option, key type, peer and length is checked in Go first (R8, R13). The call
// shapes are ossl-go's (D-17), so code ported from ossl-go is a rename. The differences from ossl-go are in
// the package documentation: no RSA KEM (D-10), no X25519 KEM and no cofactor ECDH (D-17), no composed hybrid
// KEM (D-8).

// OAEPOptions configures RSA-OAEP. A nil *OAEPOptions means SHA2-256 with an empty label, which is what
// interoperable protocols use.
type OAEPOptions struct {
	// Hash is the OAEP digest and, unless MGF1Hash is set, the MGF1 digest. Zero means SHA2-256.
	Hash DigestName

	// MGF1Hash overrides the mask-generation digest, which otherwise follows Hash (R14). Almost always leave
	// it unset: the two digests match in every mainstream profile.
	MGF1Hash DigestName

	// Label is bound into the padding but not transmitted; both sides must supply the same bytes. At most
	// math.MaxInt32 bytes (R8).
	Label []byte
}

// errOAEPLabelTooLong is the error of an OAEP label a C int cannot carry.
var errOAEPLabelTooLong = errors.New("awslc: OAEP label is longer than 2^31-1 bytes")

// checkOAEPLabelLen refuses a label longer than a C int (R8). It is its own function so that the exact bound
// is tested without a 2 GiB label.
func checkOAEPLabelLen(n int) error {
	if cLen(n, 0) != nil {
		return errOAEPLabelTooLong
	}
	return nil
}

// resolve returns the OAEP digest, the MGF1 digest and the label of o, with the defaults filled in, and
// refuses in Go a digest OAEP does not take: an XOF, MD5, or a value that is not a DigestName.
func (o *OAEPOptions) resolve() (hash, mgf1 DigestName, label []byte, err error) {
	hash = SHA256
	if o != nil {
		if o.Hash != 0 {
			hash = o.Hash
		}
		mgf1, label = o.MGF1Hash, o.Label
	}
	if mgf1 == 0 {
		mgf1 = hash
	}
	for _, d := range []DigestName{hash, mgf1} {
		if _, ok := signDigests[d]; !ok {
			return 0, 0, nil, fmt.Errorf("awslc: RSA-OAEP does not take the digest %v", d)
		}
	}
	if err := checkOAEPLabelLen(len(label)); err != nil {
		return 0, 0, nil, err
	}
	return hash, mgf1, label, nil
}

// requireRSA refuses OAEP on a key that is not RSA, in Go (R13).
func (k *Key) requireRSA(op string) error {
	if k.alg != RSA {
		return fmt.Errorf("awslc: %s requires an RSA key, got %v", op, k.alg)
	}
	return nil
}

// maxOAEP is the largest plaintext k encrypts under hash: modulus bytes - 2*hLen - 2 (RFC 8017 7.1.1).
func (k *Key) maxOAEP(hash DigestName) (int, error) {
	n := k.size - 2*signDigests[hash] - 2
	if n < 0 {
		return 0, fmt.Errorf("awslc: a %d-bit RSA key is too small for OAEP with %v", k.bits, hash)
	}
	return n, nil
}

// MaxOAEPPlaintext reports how many bytes Encrypt accepts with these options: the modulus size in bytes minus
// twice the digest size minus 2 (190 bytes for RSA-2048 with SHA2-256).
func (k *Key) MaxOAEPPlaintext(opts *OAEPOptions) (int, error) {
	var n int
	err := k.use(func(*C.EVP_PKEY) error {
		if err := k.requireRSA("MaxOAEPPlaintext"); err != nil {
			return err
		}
		hash, _, _, err := opts.resolve()
		if err != nil {
			return err
		}
		n, err = k.maxOAEP(hash)
		return err
	})
	return n, err
}

// oaep runs the OAEP shim. A label is copied into the arena and handed to the ctx with
// EVP_PKEY_CTX_set0_rsa_oaep_label; once the ctx took it, the arena disowns it (R3).
func (k *Key) oaep(p *C.EVP_PKEY, decrypt bool, hash, mgf1 DigestName, label, in, out []byte) C.awslc_res {
	a := newArena()
	defer a.free()
	var lp *C.uint8_t
	if len(label) > 0 {
		lp = a.bytes(label)
	}
	var taken C.int
	dec := C.int(0)
	if decrypt {
		dec = 1
	}
	res := C.awslc_oaep(p, dec, C.int(hash), C.int(mgf1), lp, C.size_t(len(label)), &taken, bytesPtr(in),
		C.size_t(len(in)), cbytes(out), C.size_t(len(out)))
	if taken != 0 {
		a.disown(unsafe.Pointer(lp))
	}
	runtime.KeepAlive(in)
	return res
}

// Encrypt performs RSA-OAEP encryption under the public half of k. The plaintext may be at most
// MaxOAEPPlaintext bytes: RSA encrypts keys, not messages.
func (k *Key) Encrypt(plaintext []byte, opts *OAEPOptions) ([]byte, error) {
	var ct []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if err := k.requireRSA("Encrypt"); err != nil {
			return err
		}
		hash, mgf1, label, err := opts.resolve()
		if err != nil {
			return err
		}
		max, err := k.maxOAEP(hash)
		if err != nil {
			return err
		}
		if len(plaintext) > max {
			return fmt.Errorf("awslc: Encrypt: %d bytes is more than the %d a %d-bit key takes with %v", len(plaintext), max, k.bits, hash)
		}
		out := make([]byte, k.size)
		res := k.oaep(p, false, hash, mgf1, label, plaintext, out)
		if err := serviceResult("Encrypt", "awslc_oaep", k.policy, &res, out); err != nil {
			return err
		}
		ct = out[:res.outlen]
		return nil
	})
	return ct, err
}

// Decrypt performs RSA-OAEP decryption with the private half of k. Every decryption failure, a ciphertext of
// the wrong length included, returns exactly ErrVerification with no detail, so that a caller cannot tell a
// bad padding from a wrong label or a wrong key (Manger's attack; R15).
func (k *Key) Decrypt(ciphertext []byte, opts *OAEPOptions) ([]byte, error) {
	var pt []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if err := k.requireRSA("Decrypt"); err != nil {
			return err
		}
		if !k.priv {
			return fmt.Errorf("awslc: Decrypt: the key has no private half")
		}
		hash, mgf1, label, err := opts.resolve()
		if err != nil {
			return err
		}
		if len(ciphertext) != k.size {
			return ErrVerification // AWS-LC refuses it too (RSA_R_DATA_LEN_NOT_EQUAL_TO_MOD_LEN)
		}
		out := make([]byte, k.size)
		res := k.oaep(p, true, hash, mgf1, label, ciphertext, out)
		if err := serviceResult("Decrypt", "awslc_oaep", k.policy, &res, out); err != nil {
			return err
		}
		pt = out[:res.outlen]
		return nil
	})
	return pt, err
}

// ---- Key encapsulation ----

// mlkemSecretLen is the length of an ML-KEM shared secret (FIPS 203).
const mlkemSecretLen = 32

func isMLKEM(a KeyAlgorithm) bool { return a == MLKEM512 || a == MLKEM768 || a == MLKEM1024 }

// requireKEM refuses, in Go, a key that has no KEM in this binding: RSA (AWS-LC has no RSA KEM, D-10) and
// X25519 (AWS-LC has no X25519 KEM, D-17) with ErrUnavailable, any other non-ML-KEM key with an error.
func (k *Key) requireKEM(op string) error {
	switch {
	case isMLKEM(k.alg):
		return nil
	case k.alg == RSA:
		return fmt.Errorf("awslc: %s on an RSA key: %w: AWS-LC has no RSA KEM (RSASVE)", op, ErrUnavailable)
	case k.alg == X25519:
		return fmt.Errorf("awslc: %s on an X25519 key: %w: AWS-LC has no X25519 KEM; use Derive", op, ErrUnavailable)
	default:
		return fmt.Errorf("awslc: %s: %v keys have no KEM", op, k.alg)
	}
}

// checkDecapsulate checks a decapsulation in Go: an ML-KEM private key and a ciphertext of the parameter
// set's length (k.size).
func (k *Key) checkDecapsulate(op string, ciphertext []byte) error {
	if err := k.requireKEM(op); err != nil {
		return err
	}
	if !k.priv {
		return fmt.Errorf("awslc: %s: the key has no private half", op)
	}
	if len(ciphertext) != k.size {
		return fmt.Errorf("awslc: %s: a %v ciphertext is %d bytes, got %d", op, k.alg, k.size, len(ciphertext))
	}
	return nil
}

// Encapsulate makes a fresh shared secret and its encapsulation under the public half of an ML-KEM key. The
// secret is uniformly random, but bind it to its protocol with a KDF (DeriveSharedKey) before use.
//
// On an RSA or an X25519 key it returns ErrUnavailable, unlike ossl-go (see the package documentation).
func (k *Key) Encapsulate() (ciphertext, secret []byte, err error) {
	err = k.use(func(p *C.EVP_PKEY) error {
		if err := k.requireKEM("Encapsulate"); err != nil {
			return err
		}
		ct := make([]byte, k.size)
		ss := make([]byte, mlkemSecretLen)
		var sslen C.size_t
		res := C.awslc_kem_encapsulate(p, cbytes(ct), C.size_t(len(ct)), cbytes(ss), C.size_t(len(ss)), &sslen)
		if err := serviceResult("Encapsulate", "awslc_kem_encapsulate", k.policy, &res, ct, ss); err != nil {
			return err
		}
		ciphertext, secret = ct[:res.outlen], ss[:sslen]
		return nil
	})
	return ciphertext, secret, err
}

// Decapsulate recovers the shared secret of an encapsulation with the private half of an ML-KEM key.
//
// A nil error does not mean the ciphertext was genuine: ML-KEM's implicit rejection turns a corrupted
// ciphertext into a pseudorandom secret, without an error, so a mismatch shows only one layer up (an AEAD
// open, a MAC, a key confirmation). A ciphertext of the wrong length is an error.
func (k *Key) Decapsulate(ciphertext []byte) ([]byte, error) {
	var secret []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if err := k.checkDecapsulate("Decapsulate", ciphertext); err != nil {
			return err
		}
		ss := make([]byte, mlkemSecretLen)
		res := C.awslc_kem_decapsulate(p, cbytes(ciphertext), C.size_t(len(ciphertext)), cbytes(ss), C.size_t(len(ss)))
		if err := serviceResult("Decapsulate", "awslc_kem_decapsulate", k.policy, &res, ss); err != nil {
			return err
		}
		secret = ss[:res.outlen]
		return nil
	})
	return secret, err
}

// DecapsulateInto is Decapsulate writing the secret at the start of sb instead of the Go heap. It returns
// the secret's length (32), and the rest of sb is zeroed, also when sb held something before (D-17 item 1).
// An sb shorter than the secret is an error, and then nothing is written. A nil or closed sb is ErrClosed.
func (k *Key) DecapsulateInto(ciphertext []byte, sb *SecureBuffer) (int, error) {
	var n int
	err := k.use(func(p *C.EVP_PKEY) error {
		if err := k.checkDecapsulate("DecapsulateInto", ciphertext); err != nil {
			return err
		}
		return sb.with(func(data *C.uint8_t, size int) error {
			if size < mlkemSecretLen {
				return fmt.Errorf("awslc: DecapsulateInto: a %d-byte SecureBuffer is shorter than the %d-byte secret", size, mlkemSecretLen)
			}
			res := C.awslc_kem_decapsulate(p, cbytes(ciphertext), C.size_t(len(ciphertext)), data, C.size_t(size))
			if err := serviceResult("DecapsulateInto", "awslc_kem_decapsulate", k.policy, &res, unsafe.Slice((*byte)(unsafe.Pointer(data)), size)); err != nil {
				return err
			}
			n = int(res.outlen)
			return nil
		})
	})
	return n, err
}

// with runs f with sb's memory under sb's lock, so that Close cannot unmap it during f; a nil or closed sb
// is ErrClosed.
func (b *SecureBuffer) with(f func(data *C.uint8_t, n int) error) error {
	if b == nil {
		return ErrClosed
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		return ErrClosed
	}
	return f(b.data, b.n)
}

// ---- Key agreement ----

// DeriveOptions configures key agreement. A nil *DeriveOptions is plain ECDH on EC keys and X25519 on X25519
// keys.
type DeriveOptions struct {
	// CofactorMode selects cofactor ECDH (PKCS#11's CKM_ECDH1_COFACTOR_DERIVE). AWS-LC has no cofactor ECDH,
	// so it returns ErrUnavailable for every key type, unlike ossl-go (see the package documentation).
	CofactorMode bool
}

// sharedLen is the length of k's agreement output: the field size in bytes for EC (the x-coordinate), 32 for
// X25519.
func (k *Key) sharedLen() int {
	if k.alg == X25519 {
		return 32
	}
	return (k.bits + 7) / 8
}

// checkDerive refuses, in Go, every pairing AWS-LC must not see (R13): k must be an EC or X25519 private key,
// and peer a key of the same type and, for EC, the same curve.
func checkDerive(k, peer *Key, opts *DeriveOptions) error {
	if opts != nil && opts.CofactorMode {
		return fmt.Errorf("awslc: Derive with DeriveOptions.CofactorMode: %w: AWS-LC has no cofactor ECDH", ErrUnavailable)
	}
	if k.alg != EC && k.alg != X25519 {
		return fmt.Errorf("awslc: Derive: %v keys have no key agreement", k.alg)
	}
	if !k.priv {
		return fmt.Errorf("awslc: Derive: the key has no private half")
	}
	if peer.alg != k.alg {
		return fmt.Errorf("awslc: cannot derive between a %v key and a %v peer", k.alg, peer.alg)
	}
	if k.alg == EC && peer.curve != k.curve {
		return fmt.Errorf("awslc: cannot derive between a %v key and a %v peer", k.curve, peer.curve)
	}
	return nil
}

// Derive performs ECDH (EC keys) or X25519 against peer's public key and returns the raw shared secret: for
// EC the x-coordinate, which is not uniformly distributed. Run it through a KDF before use (DeriveSharedKey).
// A peer of another type or curve is an error before any cgo call; AWS-LC checks the peer's point when the
// peer key is made, and refuses an X25519 peer that gives the all-zero secret (a low-order point).
func (k *Key) Derive(peer *Key, opts *DeriveOptions) ([]byte, error) {
	var out []byte
	run := func(p, q *C.EVP_PKEY) error {
		if err := checkDerive(k, peer, opts); err != nil {
			return err
		}
		buf := make([]byte, k.sharedLen())
		res := C.awslc_derive(p, q, cbytes(buf), C.size_t(len(buf)))
		if err := serviceResult("Derive", "awslc_derive", k.policy, &res, buf); err != nil {
			return err
		}
		out = buf[:res.outlen]
		return nil
	}
	if peer == k {
		// One read lock: a second RLock of the same key could deadlock behind a waiting Close.
		err := k.use(func(p *C.EVP_PKEY) error { return run(p, p) })
		return out, err
	}
	// Both read locks, always in the same (address) order, so that a.Derive(b) and b.Derive(a) cannot
	// deadlock behind a Close of each waiting for the other's lock. A nil peer is ErrClosed.
	first, second := k, peer
	if peer != nil && uintptr(unsafe.Pointer(peer)) < uintptr(unsafe.Pointer(k)) {
		first, second = peer, k
	}
	err := first.use(func(fp *C.EVP_PKEY) error {
		return second.use(func(sp *C.EVP_PKEY) error {
			if first == k {
				return run(fp, sp)
			}
			return run(sp, fp)
		})
	})
	return out, err
}

// DeriveSharedKey turns a raw agreement or KEM secret into n bytes of key material bound to a context string,
// with HKDF-SHA2-256 and no salt. Vary the context to derive several keys from one secret. For another digest
// use Context.HKDF.
func DeriveSharedKey(secret []byte, context string, n int) ([]byte, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("awslc: DeriveSharedKey: empty shared secret")
	}
	return Default.HKDF(SHA256, secret, nil, []byte(context), n)
}
