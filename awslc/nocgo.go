//go:build !cgo

package awslc

import "strconv"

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

// KeyOption configures GenerateKey.
type KeyOption func(*keyOptions)

type keyOptions struct{}

// WithRSABits sets the RSA modulus size.
func WithRSABits(bits int) KeyOption { return func(*keyOptions) {} }

// WithGroup sets the curve of an EC key.
func WithGroup(c Curve) KeyOption { return func(*keyOptions) {} }

// Key is unavailable in a build without cgo.
type Key struct{}

// GenerateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) GenerateKey(alg KeyAlgorithm, opts ...KeyOption) (*Key, error) {
	return nil, c.open(unavailable)
}

// ParsePKCS8PrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParsePKCS8PrivateKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParsePKCS8PrivateKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParsePKCS8PrivateKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSEC1PrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSEC1PrivateKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSEC1PrivateKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSEC1PrivateKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSPKIPublicKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSPKIPublicKey(der []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseSPKIPublicKeyPEM returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseSPKIPublicKeyPEM(text []byte) (*Key, error) { return nil, c.open(unavailable) }

// ParseRawPrivateKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseRawPrivateKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	return nil, c.open(unavailable)
}

// ParseRawPublicKey returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) ParseRawPublicKey(alg KeyAlgorithm, raw []byte) (*Key, error) {
	return nil, c.open(unavailable)
}

// Type returns ErrUnavailable.
func (k *Key) Type() (KeyAlgorithm, error) { return 0, ErrUnavailable }

// Bits returns ErrUnavailable.
func (k *Key) Bits() (int, error) { return 0, ErrUnavailable }

// Size returns ErrUnavailable.
func (k *Key) Size() (int, error) { return 0, ErrUnavailable }

// Public returns ErrUnavailable.
func (k *Key) Public() (*Key, error) { return nil, ErrUnavailable }

// Close returns nil.
func (k *Key) Close() error { return nil }

// MarshalPKCS8 returns ErrUnavailable.
func (k *Key) MarshalPKCS8() ([]byte, error) { return nil, ErrUnavailable }

// MarshalPKCS8PEM returns ErrUnavailable.
func (k *Key) MarshalPKCS8PEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSEC1 returns ErrUnavailable.
func (k *Key) MarshalSEC1() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSEC1PEM returns ErrUnavailable.
func (k *Key) MarshalSEC1PEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSPKI returns ErrUnavailable.
func (k *Key) MarshalSPKI() ([]byte, error) { return nil, ErrUnavailable }

// MarshalSPKIPEM returns ErrUnavailable.
func (k *Key) MarshalSPKIPEM() ([]byte, error) { return nil, ErrUnavailable }

// MarshalRawPrivateKey returns ErrUnavailable.
func (k *Key) MarshalRawPrivateKey() ([]byte, error) { return nil, ErrUnavailable }

// MarshalRawPublicKey returns ErrUnavailable.
func (k *Key) MarshalRawPublicKey() ([]byte, error) { return nil, ErrUnavailable }

func unavailable() error { return ErrUnavailable }

// RSAPadding selects an RSA signature scheme.
type RSAPadding int

const (
	// RSAPSS is RSASSA-PSS, the default.
	RSAPSS RSAPadding = iota
	// RSAPKCS1v15 is the legacy PKCS#1 v1.5 scheme.
	RSAPKCS1v15
)

// PSSSaltLength selects the RSA-PSS salt length.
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
	// SignatureP1363 is r and s as fixed-width big-endian integers.
	SignatureP1363
)

func (f SignatureFormat) String() string {
	if f == SignatureP1363 {
		return "IEEE P1363"
	}
	return "DER"
}

// SignOptions configures a signature.
type SignOptions struct {
	Digest        DigestName
	Context       []byte
	Prehash       bool
	Padding       RSAPadding
	PSSSaltLen    PSSSaltLength
	MGF1Hash      DigestName
	Format        SignatureFormat
	Deterministic bool
}

// Sign returns ErrUnavailable.
func (k *Key) Sign(msg []byte, opts *SignOptions) ([]byte, error) { return nil, ErrUnavailable }

// Verify returns ErrUnavailable.
func (k *Key) Verify(msg, sig []byte, opts *SignOptions) error { return ErrUnavailable }

// SignDigest returns ErrUnavailable.
func (k *Key) SignDigest(digest []byte, opts *SignOptions) ([]byte, error) {
	return nil, ErrUnavailable
}

// VerifyDigest returns ErrUnavailable.
func (k *Key) VerifyDigest(digest, sig []byte, opts *SignOptions) error { return ErrUnavailable }

// OAEPOptions configures RSA-OAEP.
type OAEPOptions struct {
	Hash     DigestName
	MGF1Hash DigestName
	Label    []byte
}

// MaxOAEPPlaintext returns ErrUnavailable.
func (k *Key) MaxOAEPPlaintext(opts *OAEPOptions) (int, error) { return 0, ErrUnavailable }

// Encrypt returns ErrUnavailable.
func (k *Key) Encrypt(plaintext []byte, opts *OAEPOptions) ([]byte, error) {
	return nil, ErrUnavailable
}

// Decrypt returns ErrUnavailable.
func (k *Key) Decrypt(ciphertext []byte, opts *OAEPOptions) ([]byte, error) {
	return nil, ErrUnavailable
}

// Encapsulate returns ErrUnavailable.
func (k *Key) Encapsulate() (ciphertext, secret []byte, err error) { return nil, nil, ErrUnavailable }

// Decapsulate returns ErrUnavailable.
func (k *Key) Decapsulate(ciphertext []byte) ([]byte, error) { return nil, ErrUnavailable }

// DecapsulateInto returns ErrUnavailable.
func (k *Key) DecapsulateInto(ciphertext []byte, sb *SecureBuffer) (int, error) {
	return 0, ErrUnavailable
}

// DeriveOptions configures key agreement.
type DeriveOptions struct {
	CofactorMode bool
}

// Derive returns ErrUnavailable.
func (k *Key) Derive(peer *Key, opts *DeriveOptions) ([]byte, error) { return nil, ErrUnavailable }

// DeriveSharedKey returns ErrUnavailable.
func DeriveSharedKey(secret []byte, context string, n int) ([]byte, error) {
	return nil, ErrUnavailable
}

// GenerateKeyInto returns ErrUnavailable (ErrClosed on a closed Context).
func (c *Context) GenerateKeyInto(sb *SecureBuffer) error { return c.open(unavailable) }

// NewAEADFromSecure returns ErrUnavailable (ErrClosed on a closed Context).
func (c *Context) NewAEADFromSecure(name CipherName, sb *SecureBuffer, opts ...AEADOption) (*AEAD, error) {
	return nil, c.open(unavailable)
}

// MarshalPrivateKeyInto returns ErrUnavailable.
func (k *Key) MarshalPrivateKeyInto(sb *SecureBuffer) (int, error) { return 0, ErrUnavailable }

// ParsePrivateKeySecure returns ErrUnavailable (ErrClosed on a closed Context).
func (c *Context) ParsePrivateKeySecure(sb *SecureBuffer, n int) (*Key, error) {
	return nil, c.open(unavailable)
}

// WrapKey returns ErrUnavailable.
func WrapKey(kek *KeyWrap, sb *SecureBuffer) ([]byte, error) { return nil, ErrUnavailable }

// MarshalPrivateKeyWrapped returns ErrUnavailable.
func (k *Key) MarshalPrivateKeyWrapped(kek *KeyWrap) ([]byte, error) { return nil, ErrUnavailable }

// UnwrapKeyInto returns ErrUnavailable.
func UnwrapKeyInto(kek *KeyWrap, blob []byte, sb *SecureBuffer) (int, error) {
	return 0, ErrUnavailable
}

// Signer is unavailable in a build without cgo.
type Signer struct{}

// Verifier is unavailable in a build without cgo.
type Verifier struct{}

// NewSigner returns ErrUnavailable.
func NewSigner(k *Key, opts *SignOptions) (*Signer, error) { return nil, ErrUnavailable }

// NewVerifier returns ErrUnavailable.
func NewVerifier(k *Key, opts *SignOptions) (*Verifier, error) { return nil, ErrUnavailable }

// Name returns ErrUnavailable.
func (s *Signer) Name() (KeyAlgorithm, error) { return 0, ErrUnavailable }

// Write returns ErrUnavailable.
func (s *Signer) Write(p []byte) (int, error) { return 0, ErrUnavailable }

// Sign returns ErrUnavailable.
func (s *Signer) Sign() ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (s *Signer) Close() error { return nil }

// Name returns ErrUnavailable.
func (v *Verifier) Name() (KeyAlgorithm, error) { return 0, ErrUnavailable }

// Write returns ErrUnavailable.
func (v *Verifier) Write(p []byte) (int, error) { return 0, ErrUnavailable }

// Verify returns ErrUnavailable.
func (v *Verifier) Verify(sig []byte) error { return ErrUnavailable }

// Close returns nil.
func (v *Verifier) Close() error { return nil }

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

// MACParams names what a MAC runs over: Digest for HMAC, Cipher for CMAC.
type MACParams struct {
	Digest DigestName
	Cipher CipherName
}

// MAC is unavailable in a build without cgo.
type MAC struct{}

// NewMAC returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewMAC(algorithm MACName, key []byte, p MACParams) (*MAC, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// Name returns 0.
func (m *MAC) Name() MACName { return 0 }

// Size returns 0.
func (m *MAC) Size() int { return 0 }

// BlockSize returns 0.
func (m *MAC) BlockSize() int { return 0 }

// Write returns ErrUnavailable.
func (m *MAC) Write(p []byte) (int, error) { return 0, ErrUnavailable }

// Sum returns b unchanged.
func (m *MAC) Sum(b []byte) []byte { return b }

// Reset does nothing.
func (m *MAC) Reset() {}

// Err returns ErrUnavailable.
func (m *MAC) Err() error { return ErrUnavailable }

// Close returns nil.
func (m *MAC) Close() error { return nil }

// kdfUnavailable is what every KDF returns in a build without cgo: ErrClosed on a closed or nil Context,
// ErrUnavailable otherwise.
func (c *Context) kdfUnavailable() ([]byte, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// HKDF returns ErrUnavailable in a build without cgo.
func (c *Context) HKDF(digest DigestName, secret, salt, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// HKDFExpand returns ErrUnavailable in a build without cgo.
func (c *Context) HKDFExpand(digest DigestName, prk, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// PBKDF2 returns ErrUnavailable in a build without cgo.
func (c *Context) PBKDF2(digest DigestName, password, salt []byte, iterations, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// Scrypt returns ErrUnavailable in a build without cgo.
func (c *Context) Scrypt(password, salt []byte, N, r, p, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// SSKDFDigest returns ErrUnavailable in a build without cgo.
func (c *Context) SSKDFDigest(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// SSKDFHMAC returns ErrUnavailable in a build without cgo.
func (c *Context) SSKDFHMAC(digest DigestName, secret, info, salt []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// KBKDF returns ErrUnavailable in a build without cgo.
func (c *Context) KBKDF(digest DigestName, secret, info []byte, n int) ([]byte, error) {
	return c.kdfUnavailable()
}

// AEADOption overrides an AEAD's default nonce or tag size.
type AEADOption func(*aeadConfig)

type aeadConfig struct{ nonce, tag int }

// WithIVSize sets the nonce length in bytes.
func WithIVSize(n int) AEADOption { return func(c *aeadConfig) { c.nonce = n } }

// WithTagSize sets the tag length in bytes.
func WithTagSize(n int) AEADOption { return func(c *aeadConfig) { c.tag = n } }

// AEAD is unavailable in a build without cgo.
type AEAD struct{}

// NewAEAD returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewAEAD(name CipherName, key []byte, opts ...AEADOption) (*AEAD, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// NonceSize returns 0.
func (a *AEAD) NonceSize() int { return 0 }

// Overhead returns 0.
func (a *AEAD) Overhead() int { return 0 }

// Name returns 0.
func (a *AEAD) Name() CipherName { return 0 }

// Seal panics with ErrUnavailable.
func (a *AEAD) Seal(dst, nonce, plaintext, aad []byte) []byte { panic(ErrUnavailable) }

// SealErr returns ErrUnavailable.
func (a *AEAD) SealErr(dst, nonce, plaintext, aad []byte) ([]byte, error) { return nil, ErrUnavailable }

// Open returns ErrUnavailable.
func (a *AEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (a *AEAD) Close() error { return nil }

// NewAEADRandomNonce returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewAEADRandomNonce(name CipherName, key []byte) (*AEAD, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// SealRandom returns ErrUnavailable.
func (a *AEAD) SealRandom(dst, plaintext, aad []byte) ([]byte, error) { return nil, ErrUnavailable }

// PaddingScheme is the padding of a block cipher mode (CBC).
type PaddingScheme int

const (
	// PaddingPKCS7 is PKCS#7 padding, the default.
	PaddingPKCS7 PaddingScheme = iota
	// PaddingNone adds nothing.
	PaddingNone
)

func (p PaddingScheme) String() string {
	switch p {
	case PaddingPKCS7:
		return "PKCS#7"
	case PaddingNone:
		return "none"
	default:
		return "PaddingScheme(" + strconv.Itoa(int(p)) + ")"
	}
}

// CipherOption configures NewCipher.
type CipherOption func(*cipherConfig)

type cipherConfig struct{ padding PaddingScheme }

// WithPadding sets the padding of a CBC cipher.
func WithPadding(p PaddingScheme) CipherOption { return func(c *cipherConfig) { c.padding = p } }

// Cipher is unavailable in a build without cgo.
type Cipher struct{}

// NewCipher returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewCipher(name CipherName, key []byte, opts ...CipherOption) (*Cipher, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// IVSize returns 0.
func (x *Cipher) IVSize() int { return 0 }

// BlockSize returns 0.
func (x *Cipher) BlockSize() int { return 0 }

// Name returns 0.
func (x *Cipher) Name() CipherName { return 0 }

// Padding returns 0.
func (x *Cipher) Padding() PaddingScheme { return 0 }

// Encrypt returns ErrUnavailable.
func (x *Cipher) Encrypt(dst, iv, plaintext []byte) ([]byte, error) { return nil, ErrUnavailable }

// Decrypt returns ErrUnavailable.
func (x *Cipher) Decrypt(dst, iv, ciphertext []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (x *Cipher) Close() error { return nil }

// KeyWrap is unavailable in a build without cgo.
type KeyWrap struct{}

// NewKeyWrap returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) NewKeyWrap(kek []byte, padded bool) (*KeyWrap, error) {
	return nil, c.open(func() error { return ErrUnavailable })
}

// Name returns 0.
func (w *KeyWrap) Name() CipherName { return 0 }

// Wrap returns ErrUnavailable.
func (w *KeyWrap) Wrap(key []byte) ([]byte, error) { return nil, ErrUnavailable }

// Unwrap returns ErrUnavailable.
func (w *KeyWrap) Unwrap(wrapped []byte) ([]byte, error) { return nil, ErrUnavailable }

// Close returns nil.
func (w *KeyWrap) Close() error { return nil }

// Capability is a configuration to check; in a build without cgo every check returns ErrUnavailable.
type Capability interface {
	describe() string
}

// SignatureCapability is a signature configuration.
type SignatureCapability struct {
	Key           KeyAlgorithm
	Curve         Curve
	Digest        DigestName
	Format        SignatureFormat
	Padding       RSAPadding
	RSABits       int
	Prehash       bool
	Deterministic bool
	Context       bool
}

func (SignatureCapability) describe() string { return "signature" }

// AEADCapability is an authenticated cipher configuration.
type AEADCapability struct {
	Cipher      CipherName
	KeyBytes    int
	IVBytes     int
	TagBytes    int
	RandomNonce bool
}

func (AEADCapability) describe() string { return "AEAD" }

// CipherCapability is an AES-CBC or AES-CTR configuration.
type CipherCapability struct {
	Cipher   CipherName
	KeyBytes int
	Padding  PaddingScheme
}

func (CipherCapability) describe() string { return "cipher" }

// KEMCapability is key encapsulation with a key type.
type KEMCapability struct {
	Key KeyAlgorithm
}

func (KEMCapability) describe() string { return "KEM" }

// AgreementCapability is key agreement.
type AgreementCapability struct {
	Key          KeyAlgorithm
	Curve        Curve
	CofactorMode bool
}

func (AgreementCapability) describe() string { return "agreement" }

// Supports returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) Supports(cap Capability) error { return c.open(unavailable) }

// VerifyCapability returns ErrClosed on a closed or nil Context and ErrUnavailable otherwise, in a build without cgo.
func (c *Context) VerifyCapability(cap Capability) error { return c.open(unavailable) }
