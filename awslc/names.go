package awslc

import (
	"fmt"
	"strconv"
)

// Algorithm names are closed enums (D-4). AWS-LC has no fetch by name and a fixed set of algorithms per
// release, so a name it does not have fails here, at the Go boundary, never inside C. The constant names
// and the String values are ossl-go's, so code that uses both reads the same. Each constant is resolved to
// AWS-LC's static object or NID by one C switch (awslc_name_info and the getters in shim.c), keyed by the
// constant's value; Parse*Name turns a configuration string back into a constant.
//
// The zero value of each type is not a name.

// DigestName is a hash function.
type DigestName int

const (
	SHA1 DigestName = iota + 1
	SHA224
	SHA256
	SHA384
	SHA512
	SHA512_224
	SHA512_256
	SHA3_224
	SHA3_256
	SHA3_384
	SHA3_512
	SHAKE128
	SHAKE256
	MD5
)

var digestNames = [...]string{"",
	"SHA1", "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256",
	"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256", "MD5",
}

// CipherName is a symmetric cipher: an AEAD, a block cipher mode or a key wrap.
type CipherName int

const (
	AES128GCM CipherName = iota + 1
	AES192GCM
	AES256GCM
	AES128CCM
	AES192CCM
	AES256CCM
	AES128CBC
	AES192CBC
	AES256CBC
	AES128CTR
	AES192CTR
	AES256CTR
	AES128Wrap
	AES192Wrap
	AES256Wrap
	AES128WrapPad
	AES192WrapPad
	AES256WrapPad
	ChaCha20Poly1305
)

var cipherNames = [...]string{"",
	"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-128-CCM", "AES-192-CCM", "AES-256-CCM",
	"AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "AES-128-CTR", "AES-192-CTR", "AES-256-CTR",
	"AES-128-WRAP", "AES-192-WRAP", "AES-256-WRAP", "AES-128-WRAP-PAD", "AES-192-WRAP-PAD", "AES-256-WRAP-PAD",
	"ChaCha20-Poly1305",
}

// MACName is a message authentication code.
type MACName int

const (
	HMAC MACName = iota + 1
	CMAC
)

var macNames = [...]string{"", "HMAC", "CMAC"}

// KeyAlgorithm is an asymmetric key type.
type KeyAlgorithm int

const (
	RSA KeyAlgorithm = iota + 1
	EC
	Ed25519
	X25519
	MLKEM512
	MLKEM768
	MLKEM1024
	MLDSA44
	MLDSA65
	MLDSA87
)

var keyNames = [...]string{"",
	"RSA", "EC", "ED25519", "X25519", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
}

// Curve is an elliptic curve.
type Curve int

const (
	P224 Curve = iota + 1
	P256
	P384
	P521
)

var curveNames = [...]string{"", "P-224", "P-256", "P-384", "P-521"}

func nameString(names []string, typ string, v int) string {
	if v > 0 && v < len(names) {
		return names[v]
	}
	return typ + "(" + strconv.Itoa(v) + ")"
}

func parseName(names []string, typ, s string) (int, error) {
	for i := 1; i < len(names); i++ {
		if names[i] == s {
			return i, nil
		}
	}
	return 0, fmt.Errorf("awslc: unknown %s %q", typ, s)
}

func (d DigestName) String() string   { return nameString(digestNames[:], "DigestName", int(d)) }
func (c CipherName) String() string   { return nameString(cipherNames[:], "CipherName", int(c)) }
func (m MACName) String() string      { return nameString(macNames[:], "MACName", int(m)) }
func (k KeyAlgorithm) String() string { return nameString(keyNames[:], "KeyAlgorithm", int(k)) }
func (c Curve) String() string        { return nameString(curveNames[:], "Curve", int(c)) }

// ParseDigestName returns the DigestName whose String is s.
func ParseDigestName(s string) (DigestName, error) {
	v, err := parseName(digestNames[:], "digest", s)
	return DigestName(v), err
}

// ParseCipherName returns the CipherName whose String is s.
func ParseCipherName(s string) (CipherName, error) {
	v, err := parseName(cipherNames[:], "cipher", s)
	return CipherName(v), err
}

// ParseMACName returns the MACName whose String is s.
func ParseMACName(s string) (MACName, error) {
	v, err := parseName(macNames[:], "MAC", s)
	return MACName(v), err
}

// ParseKeyAlgorithm returns the KeyAlgorithm whose String is s.
func ParseKeyAlgorithm(s string) (KeyAlgorithm, error) {
	v, err := parseName(keyNames[:], "key algorithm", s)
	return KeyAlgorithm(v), err
}

// ParseKeyAlgorithmName is ParseKeyAlgorithm under the Parse*Name name the other enums use. Names AWS-LC has
// no key type for, such as the hybrid KEM X25519MLKEM768, are errors.
func ParseKeyAlgorithmName(s string) (KeyAlgorithm, error) { return ParseKeyAlgorithm(s) }

// ParseCurve returns the Curve whose String is s.
func ParseCurve(s string) (Curve, error) {
	v, err := parseName(curveNames[:], "curve", s)
	return Curve(v), err
}
