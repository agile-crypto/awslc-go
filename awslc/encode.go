//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"unsafe"
)

// Key encodings (D-11). Every shim here is class passthrough and reads no indicator (D-12).
//
//   - MarshalPKCS8 is EVP_marshal_private_key; MarshalSEC1 is EC_KEY_marshal_private_key with the key's own
//     EC_KEY_get_enc_flags and no flag added, so a key keeps the form it was generated or parsed in (a key
//     parsed without publicKey is re-emitted without it, as ossl-go does). ML-DSA follows Q-4: the form
//     OpenSSL 3.5 writes by default, seed and expanded key.
//   - ParsePKCS8PrivateKey is EVP_parse_private_key, ParseSEC1PrivateKey is EC_KEY_parse_private_key with a
//     NULL group, and neither falls back to the other structure. d2i_AutoPrivateKey is never used. Trailing
//     bytes are an error. SEC1 without parameters is an error.
//   - The input DER is read in place, as a CBS over the caller's slice: no C copy of it is made. Private-key
//     output (CBB_finish's buffer) is owned by the arena as SECRET, wiped before it is freed, after its one
//     copy into the Go slice returned to the caller.

// PEM labels.
const (
	pemPKCS8 = "PRIVATE KEY"
	pemSEC1  = "EC PRIVATE KEY"
	pemSPKI  = "PUBLIC KEY"
)

// Raw key lengths the binding serves, so that raw export writes into a buffer of the right size in one call.
var (
	rawPrivateLen = map[KeyAlgorithm]int{Ed25519: 32, MLDSA44: 2560, MLDSA65: 4032, MLDSA87: 4896}
	rawPublicLen  = map[KeyAlgorithm]int{Ed25519: 32, MLDSA44: 1312, MLDSA65: 1952, MLDSA87: 2592}
)

// cbytes returns a C pointer to b's first byte; b must not be empty.
func cbytes(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(&b[0])) }

// marshal runs one marshaller shim and returns a Go copy of its output. The C buffer is the arena's, of kind
// kind (SECRET for private keys), and is freed (wiped first for SECRET) before marshal returns.
func (k *Key) marshal(op string, kind int, f func(p *C.EVP_PKEY, out **C.uint8_t) C.awslc_res) ([]byte, error) {
	var der []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		var out *C.uint8_t
		res := f(p, &out)
		if err := resultError(op, &res); err != nil {
			return err
		}
		a := newArena()
		defer a.free()
		a.own(unsafe.Pointer(out), kind, int(res.outlen))
		if kind == arenaSecret {
			der = copySecretOut(unsafe.Pointer(out), int(res.outlen))
		} else {
			der = a.copyOut(unsafe.Pointer(out), int(res.outlen))
		}
		return nil
	})
	return der, err
}

// copySecretOut copies n bytes of C memory that hold a secret into a new Go slice a byte at a time. C.GoBytes
// would copy with memmove, which moves the last bytes through a vector register; the next signal the thread
// takes saves that register in its signal frame on the Go heap, a copy no wipe reaches (TestResidueMarshalPKCS8
// found one, as awslc-go#14 found for the arena's own copy).
func copySecretOut(p unsafe.Pointer, n int) []byte {
	out := make([]byte, copyOutLen(n))
	src := unsafe.Slice((*byte)(p), n)
	for i := range out {
		out[i] = src[i]
	}
	return out
}

// privateOnly refuses a private-key encoding of a public key, in Go.
func (k *Key) privateOnly(op string) error {
	return k.use(func(*C.EVP_PKEY) error {
		if !k.priv {
			return fmt.Errorf("awslc: %s: the key has no private half", op)
		}
		return nil
	})
}

// MarshalPKCS8 returns the key as DER PKCS#8 PrivateKeyInfo. RSA, EC, Ed25519 (v1, no public key) and ML-DSA
// (seed and expanded key, OpenSSL 3.5's default form; expanded key only for a key parsed without a seed).
func (k *Key) MarshalPKCS8() ([]byte, error) {
	if err := k.privateOnly("MarshalPKCS8"); err != nil {
		return nil, err
	}
	return k.marshal("MarshalPKCS8", arenaSecret, func(p *C.EVP_PKEY, out **C.uint8_t) C.awslc_res {
		return C.awslc_marshal_pkcs8(p, out)
	})
}

// MarshalSEC1 returns an EC key as DER SEC1 ECPrivateKey, with the named curve, and with publicKey unless
// the key was parsed from a form without one.
func (k *Key) MarshalSEC1() ([]byte, error) {
	err := k.use(func(*C.EVP_PKEY) error {
		if k.alg != EC {
			return fmt.Errorf("awslc: MarshalSEC1 needs an EC key, got %v", k.alg)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := k.privateOnly("MarshalSEC1"); err != nil {
		return nil, err
	}
	return k.marshal("MarshalSEC1", arenaSecret, func(p *C.EVP_PKEY, out **C.uint8_t) C.awslc_res {
		return C.awslc_marshal_sec1(p, out)
	})
}

// MarshalSPKI returns the public key as DER SubjectPublicKeyInfo.
func (k *Key) MarshalSPKI() ([]byte, error) {
	return k.marshal("MarshalSPKI", arenaBytes, func(p *C.EVP_PKEY, out **C.uint8_t) C.awslc_res {
		return C.awslc_marshal_spki(p, out)
	})
}

// pemOf armours der and wipes it. The PEM text holds the key too: Zero it when done.
func pemOf(der []byte, err error, label string) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
	Zero(der)
	return out, nil
}

// MarshalPKCS8PEM is MarshalPKCS8 armoured as PEM "PRIVATE KEY".
func (k *Key) MarshalPKCS8PEM() ([]byte, error) {
	der, err := k.MarshalPKCS8()
	return pemOf(der, err, pemPKCS8)
}

// MarshalSEC1PEM is MarshalSEC1 armoured as PEM "EC PRIVATE KEY".
func (k *Key) MarshalSEC1PEM() ([]byte, error) {
	der, err := k.MarshalSEC1()
	return pemOf(der, err, pemSEC1)
}

// MarshalSPKIPEM is MarshalSPKI armoured as PEM "PUBLIC KEY".
func (k *Key) MarshalSPKIPEM() ([]byte, error) {
	der, err := k.MarshalSPKI()
	return pemOf(der, err, pemSPKI)
}

// raw exports a raw key into a Go buffer of the size the key type has, in one cgo call.
func (k *Key) raw(op string, lens map[KeyAlgorithm]int, private bool) ([]byte, error) {
	var out []byte
	err := k.use(func(p *C.EVP_PKEY) error {
		n, ok := lens[k.alg]
		if !ok {
			return fmt.Errorf("awslc: %s: %v keys have no raw encoding", op, k.alg)
		}
		if private && !k.priv {
			return fmt.Errorf("awslc: %s: the key has no private half", op)
		}
		buf := make([]byte, n)
		var res C.awslc_res
		if private {
			res = C.awslc_raw_private(p, cbytes(buf), C.size_t(n))
		} else {
			res = C.awslc_raw_public(p, cbytes(buf), C.size_t(n))
		}
		if err := resultError(op, &res); err != nil {
			Zero(buf)
			return err
		}
		out = buf[:res.outlen]
		return nil
	})
	return out, err
}

// MarshalRawPrivateKey returns the raw private key: Ed25519's 32-byte seed, or ML-DSA's expanded private
// key. RSA and EC keys have none.
func (k *Key) MarshalRawPrivateKey() ([]byte, error) {
	return k.raw("MarshalRawPrivateKey", rawPrivateLen, true)
}

// MarshalRawPublicKey returns the raw public key of an Ed25519 or ML-DSA key.
func (k *Key) MarshalRawPublicKey() ([]byte, error) {
	return k.raw("MarshalRawPublicKey", rawPublicLen, false)
}

// parse runs one parser shim over der, in place, and adopts the key it made.
func (c *Context) parse(op string, der []byte, f func(p *C.uint8_t, n C.size_t, out **C.EVP_PKEY, info *C.awslc_key_info) C.awslc_res) (*Key, error) {
	var k *Key
	err := c.open(func() error {
		if len(der) == 0 {
			return fmt.Errorf("awslc: %s: empty input", op)
		}
		var out *C.EVP_PKEY
		var info C.awslc_key_info
		res := f(cbytes(der), C.size_t(len(der)), &out, &info)
		if err := resultError(op, &res); err != nil {
			return err
		}
		k = newKey(out, &info, c.policy)
		return nil
	})
	return k, err
}

// ParsePKCS8PrivateKey parses DER PKCS#8 (PrivateKeyInfo, or OneAsymmetricKey v2 with a public key that must
// match). It does not accept SEC1 bytes (ossl-go does; see the package documentation).
func (c *Context) ParsePKCS8PrivateKey(der []byte) (*Key, error) {
	return c.parse("ParsePKCS8PrivateKey", der, func(p *C.uint8_t, n C.size_t, out **C.EVP_PKEY, info *C.awslc_key_info) C.awslc_res {
		return C.awslc_parse_pkcs8(p, n, out, info)
	})
}

// ParseSEC1PrivateKey parses DER SEC1 ECPrivateKey with named or explicit parameters (an explicit P-256 is
// read as P-256), with or without publicKey, which must match. SEC1 without parameters and PKCS#8 bytes are
// errors.
func (c *Context) ParseSEC1PrivateKey(der []byte) (*Key, error) {
	return c.parse("ParseSEC1PrivateKey", der, func(p *C.uint8_t, n C.size_t, out **C.EVP_PKEY, info *C.awslc_key_info) C.awslc_res {
		return C.awslc_parse_sec1(p, n, out, info)
	})
}

// ParseSPKIPublicKey parses DER SubjectPublicKeyInfo.
func (c *Context) ParseSPKIPublicKey(der []byte) (*Key, error) {
	return c.parse("ParseSPKIPublicKey", der, func(p *C.uint8_t, n C.size_t, out **C.EVP_PKEY, info *C.awslc_key_info) C.awslc_res {
		return C.awslc_parse_spki(p, n, out, info)
	})
}

// fromPEM reads one PEM block with the given label, parses its DER and wipes it. A closed Context is
// ErrClosed before the PEM is read.
//
// The block is found and decoded here rather than by encoding/pem, so that every buffer that holds the key
// is ours to wipe on every path: encoding/pem's Decode drops its decoded buffer without wiping it when the
// base64 is bad, and returns a decoded block that the caller must wipe even when it is refused (another
// label, a second block). Here a block under another label, with headers, or followed by another block is
// refused before any base64 is decoded, and the decoded bytes, and the base64 gathered from the lines, are
// wiped whatever the outcome. Lines may end in CRLF; spaces and tabs inside the base64 are skipped, as
// encoding/pem skips them; text before the BEGIN line and after the END line is ignored.
func (c *Context) fromPEM(op, label string, text []byte, parse func([]byte) (*Key, error)) (*Key, error) {
	if err := c.open(func() error { return nil }); err != nil {
		return nil, err
	}
	b64, rest, err := pemBody(label, text)
	defer Zero(b64)
	if err != nil {
		return nil, fmt.Errorf("awslc: %s: %w", op, err)
	}
	if bytes.Contains(rest, pemBegin) {
		return nil, fmt.Errorf("awslc: %s: more than one PEM block", op)
	}
	der := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	defer Zero(der)
	n, err := base64.StdEncoding.Decode(der, b64)
	if err != nil {
		return nil, fmt.Errorf("awslc: %s: PEM %q block: bad base64", op, label)
	}
	return parse(der[:n])
}

var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = []byte("-----END ")
	pemDash  = []byte("-----")
)

// pemLine returns data's first line without its line end and trailing spaces and tabs, and the rest.
func pemLine(data []byte) (line, rest []byte) {
	line, rest, _ = bytes.Cut(data, []byte{'\n'})
	return bytes.TrimRight(line, " \t\r"), rest
}

// pemBody finds the first PEM BEGIN line in text and returns the base64 of its block, gathered from its
// lines with spaces and tabs removed into a new buffer the caller wipes, and the text after its END line.
// The block must have the given label, no headers and an END line with the same label. Nothing is decoded.
func pemBody(label string, text []byte) (b64, rest []byte, err error) {
	rest = text
	for {
		if len(rest) == 0 {
			return nil, nil, fmt.Errorf("no PEM %q block", label)
		}
		var line []byte
		line, rest = pemLine(rest)
		if !bytes.HasPrefix(line, pemBegin) {
			continue
		}
		if string(line) != string(pemBegin)+label+string(pemDash) {
			return nil, nil, fmt.Errorf("no PEM %q block", label)
		}
		break
	}
	end := string(pemEnd) + label + string(pemDash)
	size := 0
	for body := rest; len(body) > 0; {
		var line []byte
		line, body = pemLine(body)
		if string(line) == end {
			break
		}
		size += len(line)
	}
	b64 = make([]byte, 0, size)
	for {
		if len(rest) == 0 {
			return b64, nil, fmt.Errorf("PEM %q block has no END line", label)
		}
		var line []byte
		line, rest = pemLine(rest)
		if string(line) == end {
			return b64, rest, nil
		}
		if bytes.HasPrefix(line, pemEnd) || bytes.HasPrefix(line, pemBegin) {
			return b64, nil, fmt.Errorf("PEM %q block has no END line", label)
		}
		if bytes.IndexByte(line, ':') >= 0 {
			return b64, nil, fmt.Errorf("PEM headers (encrypted keys) are not supported")
		}
		for _, ch := range line {
			if ch != ' ' && ch != '\t' {
				b64 = append(b64, ch)
			}
		}
	}
}

// ParsePKCS8PrivateKeyPEM parses PEM "PRIVATE KEY".
func (c *Context) ParsePKCS8PrivateKeyPEM(text []byte) (*Key, error) {
	return c.fromPEM("ParsePKCS8PrivateKeyPEM", pemPKCS8, text, c.ParsePKCS8PrivateKey)
}

// ParseSEC1PrivateKeyPEM parses PEM "EC PRIVATE KEY".
func (c *Context) ParseSEC1PrivateKeyPEM(text []byte) (*Key, error) {
	return c.fromPEM("ParseSEC1PrivateKeyPEM", pemSEC1, text, c.ParseSEC1PrivateKey)
}

// ParseSPKIPublicKeyPEM parses PEM "PUBLIC KEY".
func (c *Context) ParseSPKIPublicKeyPEM(text []byte) (*Key, error) {
	return c.fromPEM("ParseSPKIPublicKeyPEM", pemSPKI, text, c.ParseSPKIPublicKey)
}

// checkRawAlg refuses, in Go, a raw parse of a key type that has no raw encoding, or of the wrong length
// (R13): the length lens gives, or 32 bytes (the seed) for an ML-DSA private key.
func checkRawAlg(op string, alg KeyAlgorithm, raw []byte, lens map[KeyAlgorithm]int, private bool) error {
	if _, ok := lens[alg]; !ok {
		return fmt.Errorf("awslc: %s: %v keys have no raw encoding", op, alg)
	}
	if len(raw) == 0 {
		return fmt.Errorf("awslc: %s: empty input", op)
	}
	if n := lens[alg]; len(raw) != n && !(private && isMLDSAAlg(alg) && len(raw) == mldsaSeedLen) {
		if private && isMLDSAAlg(alg) {
			return fmt.Errorf("awslc: %s: %v key is %d bytes, want %d (the seed) or %d", op, alg, len(raw), mldsaSeedLen, n)
		}
		return fmt.Errorf("awslc: %s: %v key is %d bytes, want %d", op, alg, len(raw), n)
	}
	return nil
}

// mldsaSeedLen is the length of an ML-DSA private key's seed (FIPS 204 xi).
const mldsaSeedLen = 32

func isMLDSAAlg(a KeyAlgorithm) bool { return a == MLDSA44 || a == MLDSA65 || a == MLDSA87 }

// ParseRawPrivateKey builds a key from a raw private key: Ed25519's 32-byte seed, or an ML-DSA 32-byte
// seed or expanded private key.
func (c *Context) ParseRawPrivateKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	var k *Key
	err := c.open(func() error {
		if err := checkRawAlg("ParseRawPrivateKey", alg, raw, rawPrivateLen, true); err != nil {
			return err
		}
		var out *C.EVP_PKEY
		var info C.awslc_key_info
		res := C.awslc_parse_raw_private(C.int(alg), cbytes(raw), C.size_t(len(raw)), &out, &info)
		if err := resultError("ParseRawPrivateKey("+alg.String()+")", &res); err != nil {
			return err
		}
		k = newKey(out, &info, c.policy)
		return nil
	})
	return k, err
}

// ParseRawPublicKey builds a public key from a raw Ed25519 or ML-DSA public key.
func (c *Context) ParseRawPublicKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	var k *Key
	err := c.open(func() error {
		if err := checkRawAlg("ParseRawPublicKey", alg, raw, rawPublicLen, false); err != nil {
			return err
		}
		var out *C.EVP_PKEY
		var info C.awslc_key_info
		res := C.awslc_parse_raw_public(C.int(alg), cbytes(raw), C.size_t(len(raw)), &out, &info)
		if err := resultError("ParseRawPublicKey("+alg.String()+")", &res); err != nil {
			return err
		}
		k = newKey(out, &info, c.policy)
		return nil
	})
	return k, err
}
