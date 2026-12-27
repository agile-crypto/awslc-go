//go:build cgo

package awslc

import (
	"bytes"
	"fmt"
)

// Capability describes something a caller wants to do, so that it can be checked before anything depends on
// it (DESIGN 6.7). It follows ossl-go's Capability: support is a property of the combination, not of its
// parts. Ed25519 with an explicit digest, ECDSA with SHAKE-256 and ML-DSA with the P1363 format have every
// part available and none of them works, so a list of supported names would advertise them and fail later.
//
// The types are SignatureCapability, AEADCapability, CipherCapability, KEMCapability and AgreementCapability.
// Context.Supports applies the structural rules; Context.VerifyCapability also runs the operation.
type Capability interface {
	// check applies the structural rules, the never-list and this flavour's refusals; it runs no operation.
	check(c *Context) error
	// trial performs the real operation on ephemeral material, under c's policy.
	trial(c *Context) error
	// describe names the capability for error messages and logs.
	describe() string
}

// Supports reports whether this context can perform the described operation: nil if it can, an error that
// says why if not. Under General it is the structural check: the same rules the operation applies, the
// never-list (Ed448, X448, SLH-DSA, OCB, Argon2, X25519MLKEM768, RSA encapsulation, cofactor ECDH,
// deterministic signatures; F-11..F-13, D-8, D-10) and this flavour's refusals (D-18 in the FIPS flavour).
// Under RequireApproved it is that check plus membership of the FIPS table: true only for an entry the
// module approves (R23). It runs no cryptography.
func (c *Context) Supports(cap Capability) error {
	var policy Policy
	if err := c.open(func() error { policy = c.policy; return nil }); err != nil {
		return err
	}
	if cap == nil {
		return fmt.Errorf("awslc: nil capability")
	}
	if err := cap.check(c); err != nil {
		return err
	}
	if policy == RequireApproved && !inFIPSTable(cap) {
		return fmt.Errorf("awslc: %s: %w: not in the FIPS table of approved services", cap.describe(), ErrNotApproved)
	}
	return nil
}

// VerifyCapability proves the capability by performing it under this context's policy: it generates an
// ephemeral key where one is needed and runs the operation end to end. Under RequireApproved every service
// call of the trial must be approved by the indicator (R11), so the capability holds only if the module
// approves it. It costs a key generation; use it to confirm a configuration, not on a request path.
func (c *Context) VerifyCapability(cap Capability) error {
	if err := c.open(func() error { return nil }); err != nil {
		return err
	}
	if cap == nil {
		return fmt.Errorf("awslc: nil capability")
	}
	if err := cap.check(c); err != nil {
		return err
	}
	if err := cap.trial(c); err != nil {
		return fmt.Errorf("awslc: %s passed the structural check but failed in practice: %w", cap.describe(), err)
	}
	return nil
}

// trialOutputHook, when a test sets it, is given the output of the second half of each trial's round trip
// (the plaintext Open or Decrypt returned, the secret Decapsulate or the second Derive returned) before it
// is compared with what the first half produced, so the test can make a call that succeeded return other
// bytes (TestCapabilityTrialRejectsDifferentOutput). It is nil outside tests.
var trialOutputHook func(got []byte)

// sameOutput reports whether the second half of a round trip returned what the first half produced.
func sameOutput(got, want []byte) bool {
	if trialOutputHook != nil {
		trialOutputHook(got)
	}
	return bytes.Equal(got, want)
}

// inFIPSTable reports whether cap equals an entry of the FIPS table.
func inFIPSTable(cap Capability) bool {
	for _, e := range fipsTable {
		if e.cap == cap {
			return true
		}
	}
	return false
}

// SignatureCapability is a signature configuration. Leave Digest zero for the algorithms that hash
// internally (Ed25519, ML-DSA) and to take an RSA or EC key's default. Context reports that the caller will
// pass a signing context (ML-DSA, Ed25519ph). RSABits is the modulus size for an RSA trial (2048 when zero).
type SignatureCapability struct {
	Key           KeyAlgorithm
	Curve         Curve // EC keys only
	Digest        DigestName
	Format        SignatureFormat
	Padding       RSAPadding // RSA keys only
	RSABits       int        // RSA keys only
	Prehash       bool
	Deterministic bool
	Context       bool
}

func (s SignatureCapability) describe() string {
	d := s.Key.String()
	if s.Curve != 0 {
		d += "/" + s.Curve.String()
	}
	if s.Digest != 0 {
		d += "/" + s.Digest.String()
	}
	if s.Key == RSA && s.Padding == RSAPKCS1v15 {
		d += "/PKCS#1v1.5"
	}
	if s.Format != SignatureDER {
		d += "/" + s.Format.String()
	}
	if s.Prehash {
		d += "/prehash"
	}
	if s.Context {
		d += "/context"
	}
	if s.Deterministic {
		d += "/deterministic"
	}
	return d
}

// options is the capability as the SignOptions a signature would use, so one set of rules governs both.
func (s SignatureCapability) options() *SignOptions {
	o := &SignOptions{Digest: s.Digest, Format: s.Format, Padding: s.Padding, Prehash: s.Prehash, Deterministic: s.Deterministic}
	if s.Context {
		o.Context = []byte("capability-probe")
	}
	return o
}

func (s SignatureCapability) keyOptions() []KeyOption {
	switch s.Key {
	case EC:
		return []KeyOption{WithGroup(s.Curve)}
	case RSA:
		bits := s.RSABits
		if bits == 0 {
			bits = defaultRSABits
		}
		return []KeyOption{WithRSABits(bits)}
	}
	return nil
}

func (s SignatureCapability) check(*Context) error {
	if s.Key == 0 {
		return fmt.Errorf("awslc: SignatureCapability needs a key algorithm")
	}
	if s.Curve != 0 && s.Key != EC {
		return fmt.Errorf("awslc: a curve is for EC keys only, not %v", s.Key)
	}
	if s.RSABits != 0 && s.Key != RSA {
		return fmt.Errorf("awslc: RSABits is for RSA keys only, not %v", s.Key)
	}
	if _, _, err := checkKeyOptions(s.Key, s.keyOptions()); err != nil {
		return err
	}
	switch s.Key {
	case Ed25519, MLDSA44, MLDSA65, MLDSA87:
		if s.Digest != 0 {
			return fmt.Errorf("awslc: %v hashes the message itself and rejects an explicit digest; leave Digest zero", s.Key)
		}
	}
	if s.Digest == SHAKE128 || s.Digest == SHAKE256 {
		return fmt.Errorf("awslc: %v is an extendable-output function and cannot be a signature digest", s.Digest)
	}
	if s.Digest != 0 {
		if err := checkDigestName(s.Digest); err != nil {
			return err
		}
	}
	return checkSignOptions(s.Key, s.options())
}

func (s SignatureCapability) trial(c *Context) error {
	k, err := c.GenerateKey(s.Key, s.keyOptions()...)
	if err != nil {
		return err
	}
	defer k.Close()
	msg := []byte("awslc capability probe")
	if s.Prehash {
		// Ed25519ph is served as D-13 serves it: SignDigest over the SHA-512 pre-hash, the path the FIPS
		// module approves (F-57). Sign over the message with Prehash builds the same signature but is not
		// approved by the module (its EVP_DigestSign bracket does not move).
		dg, err := Digest(SHA512, msg)
		if err != nil {
			return err
		}
		sig, err := k.SignDigest(dg, s.options())
		if err != nil {
			return err
		}
		return k.VerifyDigest(dg, sig, s.options())
	}
	sig, err := k.Sign(msg, s.options())
	if err != nil {
		return err
	}
	return k.Verify(msg, sig, s.options())
}

// AEADCapability is an authenticated cipher configuration. KeyBytes, IVBytes and TagBytes are zero for the
// algorithm's own. RandomNonce selects the module-generated nonce (NewAEADRandomNonce, AES-128-GCM and
// AES-256-GCM only), the AES-GCM encryption a FIPS deployment uses (F-10, Q-3).
type AEADCapability struct {
	Cipher      CipherName
	KeyBytes    int
	IVBytes     int
	TagBytes    int
	RandomNonce bool
}

func (a AEADCapability) describe() string {
	d := a.Cipher.String()
	if a.IVBytes > 0 || a.TagBytes > 0 {
		d += fmt.Sprintf(" (iv=%d tag=%d)", a.IVBytes, a.TagBytes)
	}
	if a.RandomNonce {
		d += " (random nonce)"
	}
	return d
}

func (a AEADCapability) keyLen() int {
	if a.KeyBytes > 0 {
		return a.KeyBytes
	}
	if n, _, ok := aeadKeyLen(a.Cipher); ok {
		return n
	}
	return 32
}

func (a AEADCapability) opts() []AEADOption {
	var o []AEADOption
	if a.IVBytes > 0 {
		o = append(o, WithIVSize(a.IVBytes))
	}
	if a.TagBytes > 0 {
		o = append(o, WithTagSize(a.TagBytes))
	}
	return o
}

func (a AEADCapability) check(*Context) error {
	if a.Cipher == 0 {
		return fmt.Errorf("awslc: AEADCapability needs a cipher")
	}
	keyLen, ccm, ok := aeadKeyLen(a.Cipher)
	if !ok {
		return fmt.Errorf("awslc: %v is not an AEAD", a.Cipher)
	}
	if err := aeadUnavailable(a.Cipher); err != nil {
		return err
	}
	if a.keyLen() != keyLen {
		return fmt.Errorf("awslc: %v takes a %d-byte key, not %d", a.Cipher, keyLen, a.keyLen())
	}
	if a.RandomNonce {
		if a.Cipher != AES128GCM && a.Cipher != AES256GCM {
			return fmt.Errorf("awslc: %v: %w: the module-generated nonce exists for AES-128-GCM and AES-256-GCM only", a.Cipher, ErrUnavailable)
		}
		if a.IVBytes != 0 && a.IVBytes != randomNonceLen || a.TagBytes != 0 && a.TagBytes != 16 {
			return fmt.Errorf("awslc: %v with a random nonce has a 12-byte nonce and a 16-byte tag", a.Cipher)
		}
		return nil
	}
	cfg := aeadConfig{nonce: 12, tag: 16}
	for _, o := range a.opts() {
		o(&cfg)
	}
	return validateAEADSizes(a.Cipher, ccm, cfg)
}

func (a AEADCapability) trial(c *Context) error {
	key := make([]byte, a.keyLen())
	pt := []byte("awslc capability probe")
	aad := []byte("probe-aad")
	if a.RandomNonce {
		r, err := c.NewAEADRandomNonce(a.Cipher, key)
		if err != nil {
			return err
		}
		defer r.Close()
		ct, err := r.SealRandom(nil, pt, aad)
		if err != nil {
			return err
		}
		got, err := r.Open(nil, nil, ct, aad)
		if err != nil {
			return err
		}
		if !sameOutput(got, pt) {
			return fmt.Errorf("round trip returned different plaintext")
		}
		return nil
	}
	x, err := c.NewAEAD(a.Cipher, key, a.opts()...)
	if err != nil {
		return err
	}
	defer x.Close()
	nonce := make([]byte, x.NonceSize())
	ct, err := x.SealErr(nil, nonce, pt, aad)
	if err != nil {
		return err
	}
	got, err := x.Open(nil, nonce, ct, aad)
	if err != nil {
		return err
	}
	if !sameOutput(got, pt) {
		return fmt.Errorf("round trip returned different plaintext")
	}
	return nil
}

// CipherCapability is an AES-CBC or AES-CTR configuration (NewCipher). KeyBytes is zero for the cipher's own.
type CipherCapability struct {
	Cipher   CipherName
	KeyBytes int
	Padding  PaddingScheme
}

func (x CipherCapability) describe() string {
	d := x.Cipher.String()
	if x.Padding != PaddingPKCS7 {
		d += " (padding " + x.Padding.String() + ")"
	}
	return d
}

func (x CipherCapability) keyLen() int {
	if x.KeyBytes > 0 {
		return x.KeyBytes
	}
	if n, _, ok := cipherKeyLen(x.Cipher); ok {
		return n
	}
	return 32
}

func (x CipherCapability) check(*Context) error {
	if x.Cipher == 0 {
		return fmt.Errorf("awslc: CipherCapability needs a cipher")
	}
	keyLen, cbc, ok := cipherKeyLen(x.Cipher)
	if !ok {
		return fmt.Errorf("awslc: %v is not a CBC or CTR cipher", x.Cipher)
	}
	if x.keyLen() != keyLen {
		return fmt.Errorf("awslc: %v takes a %d-byte key, not %d", x.Cipher, keyLen, x.keyLen())
	}
	if x.Padding != PaddingPKCS7 && x.Padding != PaddingNone {
		return fmt.Errorf("awslc: unknown padding %v", x.Padding)
	}
	if !cbc && x.Padding != PaddingPKCS7 {
		return fmt.Errorf("awslc: %v is a stream mode and takes no padding option", x.Cipher)
	}
	return nil
}

func (x CipherCapability) trial(c *Context) error {
	cph, err := c.NewCipher(x.Cipher, make([]byte, x.keyLen()), WithPadding(x.Padding))
	if err != nil {
		return err
	}
	defer cph.Close()
	iv := make([]byte, cph.IVSize())
	pt := bytes.Repeat([]byte{0x2a}, cph.BlockSize())
	ct, err := cph.Encrypt(nil, iv, pt)
	if err != nil {
		return err
	}
	got, err := cph.Decrypt(nil, iv, ct)
	if err != nil {
		return err
	}
	if !sameOutput(got, pt) {
		return fmt.Errorf("round trip returned different plaintext")
	}
	return nil
}

// KEMCapability is key encapsulation with a key type: ML-KEM-512, ML-KEM-768 or ML-KEM-1024. RSA (D-10, F-43)
// and X25519 (D-17) have no KEM in AWS-LC and are false; the hybrid X25519MLKEM768 has no KeyAlgorithm at all
// (D-8, F-12).
type KEMCapability struct {
	Key KeyAlgorithm
}

func (k KEMCapability) describe() string { return k.Key.String() + " KEM" }

func (k KEMCapability) check(*Context) error {
	if k.Key == 0 {
		return fmt.Errorf("awslc: KEMCapability needs a key algorithm")
	}
	return (&Key{alg: k.Key}).requireKEM("KEMCapability")
}

func (k KEMCapability) trial(c *Context) error {
	if err := k.check(c); err != nil {
		return err
	}
	key, err := c.GenerateKey(k.Key)
	if err != nil {
		return err
	}
	defer key.Close()
	ct, ss, err := key.Encapsulate()
	if err != nil {
		return err
	}
	got, err := key.Decapsulate(ct)
	if err != nil {
		return err
	}
	if !sameOutput(got, ss) {
		return fmt.Errorf("decapsulation returned a different secret")
	}
	return nil
}

// AgreementCapability is key agreement: ECDH on an EC curve, or X25519. CofactorMode is false in AWS-LC.
type AgreementCapability struct {
	Key          KeyAlgorithm
	Curve        Curve // EC only
	CofactorMode bool
}

func (a AgreementCapability) describe() string {
	d := a.Key.String()
	if a.Curve != 0 {
		d += "/" + a.Curve.String()
	}
	if a.CofactorMode {
		d += "/cofactor"
	}
	return d + " agreement"
}

func (a AgreementCapability) keyOptions() []KeyOption {
	if a.Key == EC {
		return []KeyOption{WithGroup(a.Curve)}
	}
	return nil
}

func (a AgreementCapability) check(*Context) error {
	if a.Key != EC && a.Key != X25519 {
		return fmt.Errorf("awslc: %v keys have no key agreement", a.Key)
	}
	if a.Curve != 0 && a.Key != EC {
		return fmt.Errorf("awslc: a curve is for EC keys only, not %v", a.Key)
	}
	if _, _, err := checkKeyOptions(a.Key, a.keyOptions()); err != nil {
		return err
	}
	if a.CofactorMode {
		return fmt.Errorf("awslc: cofactor ECDH: %w: AWS-LC has no cofactor ECDH", ErrUnavailable)
	}
	return nil
}

func (a AgreementCapability) trial(c *Context) error {
	if err := a.check(c); err != nil {
		return err
	}
	k1, err := c.GenerateKey(a.Key, a.keyOptions()...)
	if err != nil {
		return err
	}
	defer k1.Close()
	k2, err := c.GenerateKey(a.Key, a.keyOptions()...)
	if err != nil {
		return err
	}
	defer k2.Close()
	s1, err := k1.Derive(k2, nil)
	if err != nil {
		return err
	}
	s2, err := k2.Derive(k1, nil)
	if err != nil {
		return err
	}
	if !sameOutput(s2, s1) {
		return fmt.Errorf("the two sides derived different secrets")
	}
	return nil
}
