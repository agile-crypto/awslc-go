//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"runtime"
	"sync"
)

// RSA key sizes GenerateKey accepts and the parsers serve. AWS-LC does not bound a parsed modulus, and a
// huge one turns every operation on it into a denial of service, so both ends are checked.
const (
	minRSABits     = 2048
	maxRSABits     = 16384
	defaultRSABits = 2048
	// rsaBitsStep: GenerateKey takes RSA sizes in steps of 128 bits, the sizes AWS-LC generates exactly. It
	// rounds any other size down (rsa.h: "requesting 3071 bits will provide a key that is 2944 bits").
	rsaBitsStep = 128
)

// ed25519Bits is what Bits reports for an Ed25519 key, as ossl-go and OpenSSL 3.5 do (AWS-LC says 253).
const ed25519Bits = 256

// KeyOption configures GenerateKey.
type KeyOption func(*keyOptions)

type keyOptions struct {
	rsaBits    int
	rsaBitsSet bool
	curve      Curve
	curveSet   bool
}

// WithRSABits sets the RSA modulus size: 2048 to 16384 bits, a multiple of 128. The default is 2048. RSA keys
// only.
func WithRSABits(bits int) KeyOption {
	return func(o *keyOptions) { o.rsaBits, o.rsaBitsSet = bits, true }
}

// WithGroup sets the curve of an EC key. EC keys need it; no other key type takes it.
func WithGroup(c Curve) KeyOption {
	return func(o *keyOptions) { o.curve, o.curveSet = c, true }
}

// checkKeyOptions applies opts for alg and refuses, in Go, every option alg cannot honour (R13). It returns
// the RSA size and the curve to pass to C.
func checkKeyOptions(alg KeyAlgorithm, opts []KeyOption) (rsaBits int, curve Curve, err error) {
	var o keyOptions
	for _, f := range opts {
		if f == nil {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(%v): nil KeyOption", alg)
		}
		f(&o)
	}
	switch alg {
	case RSA:
		if o.curveSet {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(RSA): WithGroup is for EC keys only")
		}
		rsaBits = defaultRSABits
		if o.rsaBitsSet {
			rsaBits = o.rsaBits
		}
		if rsaBits < minRSABits || rsaBits > maxRSABits {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(RSA): %d bits outside %d..%d", rsaBits, minRSABits, maxRSABits)
		}
		if rsaBits%rsaBitsStep != 0 {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(RSA): %d bits is not a multiple of %d", rsaBits, rsaBitsStep)
		}
		return rsaBits, 0, nil
	case EC:
		if o.rsaBitsSet {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(EC): WithRSABits is for RSA keys only")
		}
		if !o.curveSet {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(EC): WithGroup is required")
		}
		if o.curve < P224 || o.curve > P521 {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(EC): unknown curve %v", o.curve)
		}
		return 0, o.curve, nil
	case Ed25519, MLDSA44, MLDSA65, MLDSA87, X25519, MLKEM512, MLKEM768, MLKEM1024:
		if o.rsaBitsSet || o.curveSet {
			return 0, 0, fmt.Errorf("awslc: GenerateKey(%v) takes no options", alg)
		}
		return 0, 0, nil
	default:
		return 0, 0, fmt.Errorf("awslc: GenerateKey: unknown key algorithm %v", alg)
	}
}

// Key is an asymmetric key: RSA, EC (P-224, P-256, P-384, P-521), Ed25519, X25519, ML-KEM-512/768/1024 or
// ML-DSA-44/65/87. It owns one
// reference to an EVP_PKEY and is safe for concurrent use: every method takes a read lock and checks that
// the key is open; Close takes the write lock (R9). After Close every method returns ErrClosed.
//
// A Key copies its Context's policy when it is made and never reads the Context again.
type Key struct {
	mu      sync.RWMutex
	pkey    *C.EVP_PKEY
	policy  Policy
	alg     KeyAlgorithm
	curve   Curve
	bits    int
	size    int
	priv    bool
	cleanup runtime.Cleanup
}

// newKey adopts pkey, which C made and described in info.
func newKey(pkey *C.EVP_PKEY, info *C.awslc_key_info, p Policy) *Key {
	k := &Key{
		pkey:   pkey,
		policy: p,
		alg:    KeyAlgorithm(info.alg),
		curve:  Curve(info.curve),
		bits:   int(info.bits),
		size:   int(info.size),
		priv:   info.priv != 0,
	}
	if k.alg == Ed25519 {
		k.bits = ed25519Bits
	}
	k.cleanup = runtime.AddCleanup(k, func(p *C.EVP_PKEY) { C.awslc_key_free(p) }, pkey)
	return k
}

// use runs f under the read lock when k is open, and returns ErrClosed otherwise.
func (k *Key) use(f func(p *C.EVP_PKEY) error) error {
	if k == nil {
		return ErrClosed
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.pkey == nil {
		return ErrClosed
	}
	return f(k.pkey)
}

// GenerateKey generates a key of the given algorithm in one cgo call:
//
//	Default.GenerateKey(awslc.RSA, awslc.WithRSABits(3072))
//	Default.GenerateKey(awslc.EC, awslc.WithGroup(awslc.P256))
//	Default.GenerateKey(awslc.Ed25519)
//	Default.GenerateKey(awslc.MLDSA65)
//	Default.GenerateKey(awslc.MLKEM768)
//	Default.GenerateKey(awslc.X25519)
//
// Options a key type cannot honour are errors.
func (c *Context) GenerateKey(alg KeyAlgorithm, opts ...KeyOption) (*Key, error) {
	var k *Key
	err := c.open(func() error {
		bits, curve, err := checkKeyOptions(alg, opts)
		if err != nil {
			return err
		}
		var pkey *C.EVP_PKEY
		var info C.awslc_key_info
		res := C.awslc_key_generate(C.int(alg), C.int(curve), C.int(bits), &pkey, &info)
		if err := resultError("GenerateKey("+alg.String()+")", &res); err != nil {
			return err
		}
		if err := gate("GenerateKey("+alg.String()+")", "awslc_key_generate", c.policy, res.approved != 0); err != nil {
			C.awslc_key_free(pkey) // an unapproved key is not handed out
			return err
		}
		k = newKey(pkey, &info, c.policy)
		return nil
	})
	return k, err
}

// Type is the key's algorithm.
func (k *Key) Type() (KeyAlgorithm, error) {
	var a KeyAlgorithm
	err := k.use(func(*C.EVP_PKEY) error { a = k.alg; return nil })
	return a, err
}

// Bits is the key size in bits: the modulus for RSA, the curve's order for EC, 256 for Ed25519 and eight
// times the public key's length for ML-DSA, as ossl-go and OpenSSL 3.5 report them (AWS-LC's EVP_PKEY_bits
// says 253 for Ed25519). It does not compare across key types.
func (k *Key) Bits() (int, error) {
	var b int
	err := k.use(func(*C.EVP_PKEY) error { b = k.bits; return nil })
	return b, err
}

// Size is the largest signature the key makes, in bytes.
func (k *Key) Size() (int, error) {
	var s int
	err := k.use(func(*C.EVP_PKEY) error { s = k.size; return nil })
	return s, err
}

// Public returns a new Key with only k's public half.
func (k *Key) Public() (*Key, error) {
	var pub *Key
	err := k.use(func(p *C.EVP_PKEY) error {
		var out *C.EVP_PKEY
		var info C.awslc_key_info
		res := C.awslc_key_public(p, &out, &info)
		if err := resultError("Public", &res); err != nil {
			return err
		}
		pub = newKey(out, &info, k.policy)
		return nil
	})
	return pub, err
}

// Close releases the key. It is idempotent, and safe to call while other goroutines use the key: it waits
// for the calls in flight, and every later call returns ErrClosed.
func (k *Key) Close() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pkey == nil {
		return nil
	}
	k.cleanup.Stop()
	C.awslc_key_free(k.pkey)
	k.pkey = nil
	return nil
}
