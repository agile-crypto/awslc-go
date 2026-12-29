//go:build cgo

package awslc

/*
#include "shim.h"
#include <openssl/rsa.h>
*/
import "C"

import (
	"fmt"
	"math"
	"runtime"
	"unsafe"
)

// RSAPadding selects an RSA signature scheme.
type RSAPadding int

const (
	// RSAPSS is RSASSA-PSS, the default.
	RSAPSS RSAPadding = iota
	// RSAPKCS1v15 is the legacy PKCS#1 v1.5 scheme.
	RSAPKCS1v15
)

// PSSSaltLength selects the RSA-PSS salt length.
//
// The zero value, PSSSaltLengthHash, makes the salt as long as the digest. PSSSaltLengthMax is the largest
// salt the modulus allows with the digest (emLen - hLen - 2), on Sign and on Verify, as in ossl-go: a
// signature with any other salt length is refused. A positive value is an exact salt length in bytes,
// enforced on Verify too.
type PSSSaltLength int

const (
	PSSSaltLengthHash PSSSaltLength = 0
	PSSSaltLengthMax  PSSSaltLength = -1
)

// SignatureFormat selects how an ECDSA signature is encoded.
type SignatureFormat int

const (
	// SignatureDER is SEC 1's ASN.1 SEQUENCE of two INTEGERs, the default.
	SignatureDER SignatureFormat = iota
	// SignatureP1363 is r and s as fixed-width big-endian integers, each the byte length of the curve order.
	SignatureP1363
)

func (f SignatureFormat) String() string {
	if f == SignatureP1363 {
		return "IEEE P1363"
	}
	return "DER"
}

// SignOptions configures a signature. A nil *SignOptions takes the defaults for the key: RSA-PSS with the
// salt as long as the digest, and the digest by security level (SHA2-256 for RSA below 7680 bits, P-224 and
// P-256; SHA2-384 above). Ed25519 and ML-DSA hash internally and take no digest.
//
// Every field is checked against the key type: an option the key type cannot honour is an error, never
// ignored.
type SignOptions struct {
	// Digest names the hash for RSA and EC keys. Zero takes the default.
	Digest DigestName

	// Context is the signing context of ML-DSA (FIPS 204 section 5.2) and of Ed25519ph (RFC 8032), at most
	// 255 bytes. Ed25519ctx (a context without Prehash) is not available in AWS-LC's EVP interface:
	// ErrUnavailable.
	Context []byte

	// Prehash selects Ed25519ph, which signs SHA-512 of the message. Ed25519 keys only.
	Prehash bool

	// Padding applies to RSA keys only. The zero value is RSAPSS.
	Padding RSAPadding

	// PSSSaltLen applies to RSA-PSS only.
	PSSSaltLen PSSSaltLength

	// MGF1Hash overrides the PSS mask-generation digest, which otherwise follows Digest. RSA-PSS only.
	MGF1Hash DigestName

	// Format selects the ECDSA signature encoding. EC keys only.
	Format SignatureFormat

	// Deterministic asks for RFC 6979 ECDSA or deterministic ML-DSA. AWS-LC's EVP interface offers neither,
	// so on EC and ML-DSA keys it returns ErrUnavailable; on other keys it is an error.
	Deterministic bool
}

// maxContextLength is the signing-context limit of FIPS 204 section 3.2 and RFC 8032.
const maxContextLength = 255

// eddsaPrehashLen is the length of Ed25519ph's prehash, SHA-512 of the message.
const eddsaPrehashLen = 64

// signDigests are the digests RSA and EC signatures take, with their output lengths.
var signDigests = map[DigestName]int{
	SHA1: 20, SHA224: 28, SHA256: 32, SHA384: 48, SHA512: 64, SHA512_224: 28, SHA512_256: 32,
	SHA3_224: 28, SHA3_256: 32, SHA3_384: 48, SHA3_512: 64,
}

func isMLDSA(a KeyAlgorithm) bool { return a == MLDSA44 || a == MLDSA65 || a == MLDSA87 }

// defaultDigest is the digest a nil Digest takes for the key: by security level, as ossl-go does, so that
// the same key signs with the same hash in both bindings. RSA keys of 7680 bits and more, and P-384 and
// P-521 keys, are at 192 bits of security or more and take SHA2-384; other RSA and EC keys SHA2-256. Ed25519
// and ML-DSA hash internally: 0.
func (k *Key) defaultDigest() DigestName {
	switch k.alg {
	case RSA:
		if k.bits >= 7680 {
			return SHA384
		}
		return SHA256
	case EC:
		if k.curve == P384 || k.curve == P521 {
			return SHA384
		}
		return SHA256
	default:
		return 0
	}
}

// maxPSSSaltLen is the largest RSA-PSS salt the key allows with digest d: emLen - hLen - 2, where emLen is
// the byte length of a (bits-1)-bit encoded message (RFC 8017 section 9.1.1).
func (k *Key) maxPSSSaltLen(d DigestName) int {
	return (k.bits-1+7)/8 - signDigests[d] - 2
}

// ecCoord is the byte length of r and s in a P1363 signature for the key's curve.
func (k *Key) ecCoord() int { return (k.bits + 7) / 8 }

// checkSignOptions refuses, in Go, every option the key type cannot honour (R13). An option is "set" when
// it differs from its zero value.
func checkSignOptions(alg KeyAlgorithm, o *SignOptions) error {
	rsa, ec, ed, mldsa := alg == RSA, alg == EC, alg == Ed25519, isMLDSA(alg)
	if !(rsa || ec || ed || mldsa) {
		// X25519 and ML-KEM keys agree or encapsulate; they never reach a sign shim (R13).
		return fmt.Errorf("awslc: %v keys do not sign; use Derive or Encapsulate", alg)
	}
	if len(o.Context) > maxContextLength {
		return fmt.Errorf("awslc: signature context is %d bytes, the maximum is %d", len(o.Context), maxContextLength)
	}
	if o.Context != nil && !(ed || mldsa) {
		return fmt.Errorf("awslc: %v signatures have no context; SignOptions.Context is for ML-DSA and Ed25519ph", alg)
	}
	if o.Context != nil && ed && !o.Prehash {
		return fmt.Errorf("awslc: Ed25519ctx (a context without Prehash): %w: AWS-LC's EVP interface has no Ed25519ctx", ErrUnavailable)
	}
	// D-18 item 2: the FIPS module's ML-DSA sign and verify take no context (they pass none to the pure
	// ML-DSA functions), so a non-empty one is refused here, after the length checks. An empty context is
	// the default and works as in the default flavour.
	if fipsBuild && mldsa && len(o.Context) > 0 {
		return fmt.Errorf("awslc: ML-DSA with a signature context: %w in the FIPS flavour: the module signs with an empty context only", ErrUnavailable)
	}
	if o.Prehash && !ed {
		return fmt.Errorf("awslc: %v has no prehash variant; SignOptions.Prehash is for Ed25519", alg)
	}
	if o.Digest != 0 {
		if _, ok := signDigests[o.Digest]; !ok || !(rsa || ec) {
			return fmt.Errorf("awslc: SignOptions.Digest %v does not apply to %v signatures", o.Digest, alg)
		}
	}
	if o.Padding != RSAPSS && !rsa {
		return fmt.Errorf("awslc: SignOptions.Padding is for RSA keys only, got %v", alg)
	}
	if o.Padding != RSAPSS && o.Padding != RSAPKCS1v15 {
		return fmt.Errorf("awslc: unknown RSAPadding %d", o.Padding)
	}
	if o.PSSSaltLen != PSSSaltLengthHash && !(rsa && o.Padding == RSAPSS) {
		return fmt.Errorf("awslc: SignOptions.PSSSaltLen is for RSA-PSS only, got %v", alg)
	}
	if o.PSSSaltLen < 0 && o.PSSSaltLen != PSSSaltLengthMax {
		return fmt.Errorf("awslc: SignOptions.PSSSaltLen must be PSSSaltLengthHash, PSSSaltLengthMax or a positive byte count, got %d", o.PSSSaltLen)
	}
	// A salt length becomes a C int (R8): a larger value would wrap, to another salt length or to one of
	// AWS-LC's negative sentinels (RSA_PSS_SALTLEN_AUTO accepts any salt on Verify). signOpts then bounds it
	// by the key's own maximum.
	if o.PSSSaltLen > math.MaxInt32 {
		return fmt.Errorf("awslc: SignOptions.PSSSaltLen %d is larger than any RSA key allows", o.PSSSaltLen)
	}
	if o.MGF1Hash != 0 {
		if _, ok := signDigests[o.MGF1Hash]; !ok || !(rsa && o.Padding == RSAPSS) {
			return fmt.Errorf("awslc: SignOptions.MGF1Hash %v does not apply to %v", o.MGF1Hash, alg)
		}
	}
	if o.Format != SignatureDER && !ec {
		return fmt.Errorf("awslc: SignOptions.Format is for EC keys only, got %v", alg)
	}
	if o.Format != SignatureDER && o.Format != SignatureP1363 {
		return fmt.Errorf("awslc: unknown SignatureFormat %d", o.Format)
	}
	if o.Deterministic {
		if ec || mldsa {
			return fmt.Errorf("awslc: deterministic %v signatures: %w: AWS-LC's EVP interface has no deterministic mode", alg, ErrUnavailable)
		}
		return fmt.Errorf("awslc: SignOptions.Deterministic is for EC and ML-DSA keys, got %v", alg)
	}
	return nil
}

// signOpts returns the checked options for k with the defaults filled in, and their C form. The C form, which
// C reads through a pointer, holds a pointer to the context bytes: pin pins them (cgo rules), and the caller
// unpins after the call.
func (k *Key) signOpts(opts *SignOptions, pin *runtime.Pinner) (SignOptions, C.awslc_sign_opts, error) {
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if err := checkSignOptions(k.alg, &o); err != nil {
		return o, C.awslc_sign_opts{}, err
	}
	if o.Digest == 0 {
		o.Digest = k.defaultDigest()
	}
	var c C.awslc_sign_opts
	c.digest = C.int(o.Digest)
	if k.alg == RSA {
		if o.Padding == RSAPSS {
			c.pss = 1
		}
		switch {
		case o.PSSSaltLen > 0:
			if max := k.maxPSSSaltLen(o.Digest); int(o.PSSSaltLen) > max {
				return o, C.awslc_sign_opts{}, fmt.Errorf("awslc: SignOptions.PSSSaltLen %d is larger than the %d bytes a %d-bit key allows with %v",
					o.PSSSaltLen, max, k.bits, o.Digest)
			}
			c.saltlen = C.int(o.PSSSaltLen)
		case o.PSSSaltLen == PSSSaltLengthMax:
			// The exact maximum, not RSA_PSS_SALTLEN_AUTO: AUTO also signs with the maximum, but on Verify it
			// accepts any salt length, where ossl-go (RSA_PSS_SALTLEN_MAX) refuses all but the maximum.
			c.saltlen = C.int(k.maxPSSSaltLen(o.Digest))
		default:
			c.saltlen = C.RSA_PSS_SALTLEN_DIGEST
		}
		c.mgf1 = C.int(o.MGF1Hash)
	}
	if o.Format == SignatureP1363 {
		c.p1363 = 1
	}
	if k.alg == EC {
		c.coord = C.int(k.ecCoord())
	}
	if o.Prehash {
		c.prehash = 1
	}
	if len(o.Context) > 0 {
		pin.Pin(&o.Context[0])
		c.context = cbytes(o.Context)
		c.context_len = C.size_t(len(o.Context))
	} else if o.Context != nil {
		empty := new(byte) // a set, empty context: a non-NULL pointer with length 0
		pin.Pin(empty)
		c.context = (*C.uint8_t)(unsafe.Pointer(empty))
	}
	return o, c, nil
}

// ptrOrNil returns a C pointer to b's first byte, or nil for an empty slice.
func ptrOrNil(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return cbytes(b)
}

// Sign signs msg with EVP_DigestSign, which hashes the message itself (for RSA and EC under the digest the
// options name); Ed25519 and ML-DSA sign the message as is, and Ed25519ph its SHA-512. One cgo call.
func (k *Key) Sign(msg []byte, opts *SignOptions) ([]byte, error) {
	var sig []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if !k.priv {
			return fmt.Errorf("awslc: Sign: the key has no private half")
		}
		var pin runtime.Pinner
		defer pin.Unpin()
		_, c, err := k.signOpts(opts, &pin)
		if err != nil {
			return err
		}
		buf := make([]byte, k.size)
		res := C.awslc_sign(p, &c, ptrOrNil(msg), C.size_t(len(msg)), cbytes(buf), C.size_t(len(buf)))
		if err := serviceResult("Sign", "awslc_sign", k.policy, &res, buf); err != nil {
			return err
		}
		sig = buf[:res.outlen]
		return nil
	})
	return sig, err
}

// Verify checks sig over msg. It returns nil for a valid signature, ErrVerification for one that does not
// verify (a malformed signature included), and another error when the options or the key are wrong.
func (k *Key) Verify(msg, sig []byte, opts *SignOptions) error {
	return k.use(func(p *C.EVP_PKEY) error {
		var pin runtime.Pinner
		defer pin.Unpin()
		_, c, err := k.signOpts(opts, &pin)
		if err != nil {
			return err
		}
		if len(sig) == 0 {
			return ErrVerification
		}
		res := C.awslc_verify(p, &c, ptrOrNil(msg), C.size_t(len(msg)), cbytes(sig), C.size_t(len(sig)))
		return serviceResult("Verify", "awslc_verify", k.policy, &res)
	})
}

// checkDigestOptions adds the rules of signing a digest to checkSignOptions, all in Go before any cgo call
// (R13, R25, D-13): RSA and EC keys take a digest exactly as long as the one SignOptions.Digest names (the
// key's default when unset); Ed25519 keys only with Prehash, and a 64-byte prehash; ML-DSA keys and pure
// Ed25519 keys have no digest form: ErrUnavailable.
func (k *Key) checkDigestOptions(opts *SignOptions, n int) error {
	switch {
	case isMLDSA(k.alg):
		return fmt.Errorf("awslc: SignDigest on %v: %w: ML-DSA signs the message (use Sign); EVP_PKEY_sign on ML-DSA signs an external mu, not a digest", k.alg, ErrUnavailable)
	case k.alg == Ed25519 && (opts == nil || !opts.Prehash):
		return fmt.Errorf("awslc: SignDigest on pure Ed25519: %w: set SignOptions.Prehash for Ed25519ph", ErrUnavailable)
	}
	var o SignOptions
	if opts != nil {
		o = *opts
	}
	if err := checkSignOptions(k.alg, &o); err != nil {
		return err
	}
	switch k.alg {
	case RSA, EC:
		d := o.Digest
		if d == 0 {
			d = k.defaultDigest()
		}
		if want := signDigests[d]; n != want {
			return fmt.Errorf("awslc: %v produces a %d-byte digest, got %d bytes", d, want, n)
		}
	case Ed25519:
		if n != eddsaPrehashLen {
			return fmt.Errorf("awslc: Ed25519ph expects a %d-byte SHA-512 prehash, got %d bytes", eddsaPrehashLen, n)
		}
	default:
		return fmt.Errorf("awslc: %v keys have no digest signature", k.alg)
	}
	return nil
}

// SignDigest signs digest, the output of the hash SignOptions.Digest names (the key's default when unset),
// without hashing it again, with EVP_PKEY_sign: RSA and EC keys, and Ed25519 keys with Prehash (Ed25519ph
// over a 64-byte SHA-512 of the message). ML-DSA keys and pure Ed25519 keys return ErrUnavailable: use Sign.
// Under RequireApproved only Ed25519ph is approved: an RSA or EC digest signature returns ErrNotApproved (D-13).
func (k *Key) SignDigest(digest []byte, opts *SignOptions) ([]byte, error) {
	return k.signDigestInto(digest, opts, nil)
}

// signDigestInto is SignDigest into buf (a new buffer of the key's size when buf is nil): on success the
// signature is buf's prefix; on an error that came from the shim, buf holds zeros (R11).
func (k *Key) signDigestInto(digest []byte, opts *SignOptions, buf []byte) ([]byte, error) {
	var sig []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		if err := k.checkDigestOptions(opts, len(digest)); err != nil {
			return err
		}
		if !k.priv {
			return fmt.Errorf("awslc: SignDigest: the key has no private half")
		}
		var pin runtime.Pinner
		defer pin.Unpin()
		_, c, err := k.signOpts(opts, &pin)
		if err != nil {
			return err
		}
		if buf == nil {
			buf = make([]byte, k.size)
		}
		if len(buf) < k.size {
			return fmt.Errorf("awslc: SignDigest: a %d-byte buffer is shorter than the %d-byte signature", len(buf), k.size)
		}
		res := C.awslc_sign_digest(p, &c, cbytes(digest), C.size_t(len(digest)), cbytes(buf), C.size_t(len(buf)))
		if err := serviceResult("SignDigest", "awslc_sign_digest", k.policy, &res, buf); err != nil {
			return err
		}
		sig = buf[:res.outlen]
		return nil
	})
	return sig, err
}

// VerifyDigest checks sig against digest, as SignDigest made it. Same results as Verify.
func (k *Key) VerifyDigest(digest, sig []byte, opts *SignOptions) error {
	return k.use(func(p *C.EVP_PKEY) error {
		if err := k.checkDigestOptions(opts, len(digest)); err != nil {
			return err
		}
		var pin runtime.Pinner
		defer pin.Unpin()
		_, c, err := k.signOpts(opts, &pin)
		if err != nil {
			return err
		}
		if len(sig) == 0 {
			return ErrVerification
		}
		res := C.awslc_verify_digest(p, &c, cbytes(digest), C.size_t(len(digest)), cbytes(sig), C.size_t(len(sig)))
		return serviceResult("VerifyDigest", "awslc_verify_digest", k.policy, &res)
	})
}
