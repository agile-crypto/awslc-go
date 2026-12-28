//go:build cgo

package awslc

import (
	"errors"
	"fmt"
	"testing"
)

// The abuse suite, ported from ossl-go's abuse_test.go (ossl/abuse_test.go@279f497). A library that a server
// links must not take the process down however badly it is called: every entry point is called with inputs
// a caller should never pass (nil receivers, nil and empty slices, closed handles, absurd sizes, wrong key
// types) and nothing may panic. Where ossl-go only checks for a panic, the port also checks what awslc
// promises: a nil or closed handle returns ErrClosed (R7), and a bounded size or cost is refused.
//
// ossl-go's provider, store, URI loader, Argon2id, KMAC and secure-heap entry points have no awslc
// counterpart and are not ported; TestFailedProviderLoadDoesNotKillTheContext has none either (awslc has no
// provider loading).

// mustNotPanic runs fn and reports a panic as a test failure rather than letting it unwind.
func mustNotPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panicked: %v", name, r)
		}
	}()
	fn()
}

// closeIf closes what a constructor returned: an abuse input a constructor accepts (an HMAC with an empty
// key is valid) must not leak, or leakcheck finds the AddCleanup net that frees it. Every Close is nil-safe
// (TestAbuseNilReceivers), so a nil result needs no check.
func closeIf[T interface{ Close() error }](v T, _ error) { v.Close() }

// wantClosed is mustNotPanic for a call on a nil or closed handle: it must return ErrClosed.
func wantClosed(t *testing.T, name string, fn func() error) {
	t.Helper()
	mustNotPanic(t, name, func() {
		if err := fn(); !errors.Is(err, ErrClosed) {
			t.Errorf("%s = %v, want ErrClosed", name, err)
		}
	})
}

func TestAbuseNilReceivers(t *testing.T) {
	var (
		nilKey    *Key
		nilCtx    *Context
		nilHash   *Hash
		nilMAC    *MAC
		nilAEAD   *AEAD
		nilCipher *Cipher
		nilWrap   *KeyWrap
		nilSigner *Signer
		nilVerif  *Verifier
		nilBuf    *SecureBuffer
	)
	m := []byte("m")

	closed := map[string]func() error{
		"nilKey.Type":           func() error { _, err := nilKey.Type(); return err },
		"nilKey.Bits":           func() error { _, err := nilKey.Bits(); return err },
		"nilKey.Size":           func() error { _, err := nilKey.Size(); return err },
		"nilKey.Public":         func() error { _, err := nilKey.Public(); return err },
		"nilKey.Sign":           func() error { _, err := nilKey.Sign(m, nil); return err },
		"nilKey.Verify":         func() error { return nilKey.Verify(m, []byte("s"), nil) },
		"nilKey.SignDigest":     func() error { _, err := nilKey.SignDigest(make([]byte, 32), nil); return err },
		"nilKey.VerifyDigest":   func() error { return nilKey.VerifyDigest(make([]byte, 32), []byte("s"), nil) },
		"nilKey.Encrypt":        func() error { _, err := nilKey.Encrypt(m, nil); return err },
		"nilKey.Decrypt":        func() error { _, err := nilKey.Decrypt([]byte("c"), nil); return err },
		"nilKey.MaxOAEP":        func() error { _, err := nilKey.MaxOAEPPlaintext(nil); return err },
		"nilKey.Encapsulate":    func() error { _, _, err := nilKey.Encapsulate(); return err },
		"nilKey.Decapsulate":    func() error { _, err := nilKey.Decapsulate([]byte("c")); return err },
		"nilKey.Derive":         func() error { _, err := nilKey.Derive(nilKey, nil); return err },
		"nilKey.MarshalPKCS8":   func() error { _, err := nilKey.MarshalPKCS8(); return err },
		"nilKey.MarshalSPKI":    func() error { _, err := nilKey.MarshalSPKI(); return err },
		"nilKey.MarshalSEC1":    func() error { _, err := nilKey.MarshalSEC1(); return err },
		"nilKey.MarshalRawPriv": func() error { _, err := nilKey.MarshalRawPrivateKey(); return err },
		"nilKey.MarshalRawPub":  func() error { _, err := nilKey.MarshalRawPublicKey(); return err },

		"nilCtx.Policy":      func() error { _, err := nilCtx.Policy(); return err },
		"nilCtx.FIPS":        func() error { _, err := nilCtx.FIPS(); return err },
		"nilCtx.NewHash":     func() error { _, err := nilCtx.NewHash(SHA256); return err },
		"nilCtx.NewMAC":      func() error { _, err := nilCtx.NewMAC(HMAC, m, MACParams{Digest: SHA256}); return err },
		"nilCtx.NewAEAD":     func() error { _, err := nilCtx.NewAEAD(AES256GCM, make([]byte, 32)); return err },
		"nilCtx.NewCipher":   func() error { _, err := nilCtx.NewCipher(AES128CBC, make([]byte, 16)); return err },
		"nilCtx.NewKeyWrap":  func() error { _, err := nilCtx.NewKeyWrap(make([]byte, 16), false); return err },
		"nilCtx.GenerateKey": func() error { _, err := nilCtx.GenerateKey(Ed25519); return err },
		"nilCtx.HKDF":        func() error { _, err := nilCtx.HKDF(SHA256, []byte("s"), nil, nil, 32); return err },
		"nilCtx.PBKDF2":      func() error { _, err := nilCtx.PBKDF2(SHA256, []byte("p"), nil, 1000, 32); return err },
		"nilCtx.ParsePKCS8":  func() error { _, err := nilCtx.ParsePKCS8PrivateKey([]byte{0x30}); return err },
		"nilCtx.SelfTest":    func() error { return nilCtx.SelfTest() },

		"nilHash.Write":  func() error { _, err := nilHash.Write([]byte("x")); return err },
		"nilHash.SumXOF": func() error { _, err := nilHash.SumXOF(32); return err },

		"nilMAC.Write": func() error { _, err := nilMAC.Write([]byte("x")); return err },

		"nilAEAD.SealErr":    func() error { _, err := nilAEAD.SealErr(nil, nil, nil, nil); return err },
		"nilAEAD.SealRandom": func() error { _, err := nilAEAD.SealRandom(nil, nil, nil); return err },
		"nilAEAD.Open":       func() error { _, err := nilAEAD.Open(nil, nil, nil, nil); return err },

		"nilCipher.Encrypt": func() error { _, err := nilCipher.Encrypt(nil, nil, nil); return err },
		"nilCipher.Decrypt": func() error { _, err := nilCipher.Decrypt(nil, nil, nil); return err },

		"nilWrap.Wrap":   func() error { _, err := nilWrap.Wrap(make([]byte, 16)); return err },
		"nilWrap.Unwrap": func() error { _, err := nilWrap.Unwrap(make([]byte, 24)); return err },

		"nilSigner.Write": func() error { _, err := nilSigner.Write([]byte("x")); return err },
		"nilSigner.Sign":  func() error { _, err := nilSigner.Sign(); return err },
		"nilSigner.Name":  func() error { _, err := nilSigner.Name(); return err },
		"nilVerif.Write":  func() error { _, err := nilVerif.Write([]byte("x")); return err },
		"nilVerif.Verify": func() error { return nilVerif.Verify([]byte("s")) },
		"nilVerif.Name":   func() error { _, err := nilVerif.Name(); return err },

		"NewSigner(nil)":   func() error { _, err := NewSigner(nil, nil); return err },
		"NewVerifier(nil)": func() error { _, err := NewVerifier(nil, nil); return err },
		"WrapKey(nil)":     func() error { _, err := WrapKey(nilWrap, nilBuf); return err },
		"UnwrapKeyInto":    func() error { _, err := UnwrapKeyInto(nilWrap, []byte("b"), nilBuf); return err },
	}
	for name, fn := range closed {
		wantClosed(t, name, fn)
	}

	// The rest return no error, or nil is a no-op (Close is idempotent, also on nil).
	cases := map[string]func(){
		"nilKey.Close":       func() { _ = nilKey.Close() },
		"nilCtx.Close":       func() { _ = nilCtx.Close() },
		"nilHash.Sum":        func() { _ = nilHash.Sum(nil) },
		"nilHash.Reset":      func() { nilHash.Reset() },
		"nilHash.Size":       func() { _ = nilHash.Size() },
		"nilHash.BlockSize":  func() { _ = nilHash.BlockSize() },
		"nilHash.Name":       func() { _ = nilHash.Name() },
		"nilHash.IsXOF":      func() { _ = nilHash.IsXOF() },
		"nilHash.Err":        func() { _ = nilHash.Err() },
		"nilHash.Close":      func() { _ = nilHash.Close() },
		"nilMAC.Sum":         func() { _ = nilMAC.Sum(nil) },
		"nilMAC.Reset":       func() { nilMAC.Reset() },
		"nilMAC.Size":        func() { _ = nilMAC.Size() },
		"nilMAC.BlockSize":   func() { _ = nilMAC.BlockSize() },
		"nilMAC.Name":        func() { _ = nilMAC.Name() },
		"nilMAC.Err":         func() { _ = nilMAC.Err() },
		"nilMAC.Close":       func() { _ = nilMAC.Close() },
		"nilAEAD.NonceSize":  func() { _ = nilAEAD.NonceSize() },
		"nilAEAD.Overhead":   func() { _ = nilAEAD.Overhead() },
		"nilAEAD.Name":       func() { _ = nilAEAD.Name() },
		"nilAEAD.Close":      func() { _ = nilAEAD.Close() },
		"nilCipher.Name":     func() { _ = nilCipher.Name() },
		"nilCipher.IVSize":   func() { _ = nilCipher.IVSize() },
		"nilCipher.Block":    func() { _ = nilCipher.BlockSize() },
		"nilCipher.Padding":  func() { _ = nilCipher.Padding() },
		"nilCipher.Close":    func() { _ = nilCipher.Close() },
		"nilWrap.Name":       func() { _ = nilWrap.Name() },
		"nilWrap.Close":      func() { _ = nilWrap.Close() },
		"nilSigner.Close":    func() { _ = nilSigner.Close() },
		"nilVerif.Close":     func() { _ = nilVerif.Close() },
		"nilBuf.Bytes":       func() { _ = nilBuf.Bytes() },
		"nilBuf.Len":         func() { _ = nilBuf.Len() },
		"nilBuf.Close":       func() { _ = nilBuf.Close() },
		"GenerateKeyInto":    func() { _ = Default.GenerateKeyInto(nilBuf) },
		"NewAEADFromSecure":  func() { closeIf(Default.NewAEADFromSecure(AES256GCM, nilBuf)) },
		"ParsePrivateSecure": func() { closeIf(Default.ParsePrivateKeySecure(nilBuf, 0)) },
	}
	for name, fn := range cases {
		mustNotPanic(t, name, fn)
	}
}

func TestAbuseEmptyAndNilArguments(t *testing.T) {
	cases := map[string]func(){
		"Zero(nil)":         func() { Zero(nil) },
		"Zero(empty)":       func() { Zero([]byte{}) },
		"Digest(empty)":     func() { _, _ = Digest(SHA256, nil) },
		"Digest(noname)":    func() { _, _ = Digest(0, nil) },
		"Digest(badname)":   func() { _, _ = Digest(DigestName(999), nil) },
		"DigestXOF(0)":      func() { _, _ = DigestXOF(SHAKE256, nil, 0) },
		"DigestXOF(-1)":     func() { _, _ = DigestXOF(SHAKE256, nil, -1) },
		"DigestXOF(huge)":   func() { _, _ = DigestXOF(SHAKE256, nil, 1<<20) },
		"NewMAC(nilkey)":    func() { closeIf(Default.NewMAC(HMAC, nil, MACParams{Digest: SHA256})) },
		"NewMAC(noname)":    func() { closeIf(Default.NewMAC(0, nil, MACParams{})) },
		"NewMAC(CMAC bad)":  func() { closeIf(Default.NewMAC(CMAC, nil, MACParams{Cipher: AES256GCM})) },
		"HKDF(0)":           func() { _, _ = Default.HKDF(SHA256, nil, nil, nil, 0) },
		"HKDF(-1)":          func() { _, _ = Default.HKDF(SHA256, nil, nil, nil, -1) },
		"HKDF(nilsecret)":   func() { _, _ = Default.HKDF(SHA256, nil, nil, nil, 32) },
		"HKDF(noname)":      func() { _, _ = Default.HKDF(0, []byte("s"), nil, nil, 32) },
		"HKDFExpand(nil)":   func() { _, _ = Default.HKDFExpand(SHA256, nil, nil, 32) },
		"PBKDF2(0 iter)":    func() { _, _ = Default.PBKDF2(SHA256, nil, nil, 0, 32) },
		"PBKDF2(neg)":       func() { _, _ = Default.PBKDF2(SHA256, nil, nil, -1, 32) },
		"Scrypt(zero)":      func() { _, _ = Default.Scrypt(nil, nil, 0, 0, 0, 32) },
		"Scrypt(neg)":       func() { _, _ = Default.Scrypt(nil, nil, -1, -1, -1, -1) },
		"SSKDF(nil)":        func() { _, _ = Default.SSKDFDigest(SHA256, nil, nil, 32) },
		"SSKDFHMAC(nil)":    func() { _, _ = Default.SSKDFHMAC(SHA256, nil, nil, nil, 32) },
		"KBKDF(nil)":        func() { _, _ = Default.KBKDF(SHA256, nil, nil, 32) },
		"DeriveShared(0)":   func() { _, _ = DeriveSharedKey([]byte("s"), "c", 0) },
		"DeriveShared(-1)":  func() { _, _ = DeriveSharedKey([]byte("s"), "c", -1) },
		"DeriveShared(nil)": func() { _, _ = DeriveSharedKey(nil, "c", 32) },
		"NewAEAD(nilkey)":   func() { closeIf(Default.NewAEAD(AES256GCM, nil)) },
		"NewAEAD(noname)":   func() { closeIf(Default.NewAEAD(0, nil)) },
		"NewAEAD(cbc)":      func() { closeIf(Default.NewAEAD(AES256CBC, make([]byte, 32))) },
		"NewAEADRand(nil)":  func() { closeIf(Default.NewAEADRandomNonce(AES256GCM, nil)) },
		"NewCipher(nil)":    func() { closeIf(Default.NewCipher(AES256CBC, nil)) },
		"NewCipher(gcm)":    func() { closeIf(Default.NewCipher(AES256GCM, make([]byte, 32))) },
		"NewKeyWrap(nil)":   func() { closeIf(Default.NewKeyWrap(nil, true)) },
		"NewHash(noname)":   func() { closeIf(Default.NewHash(0)) },
		"GenKey(noname)":    func() { closeIf(Default.GenerateKey(0)) },
		"GenKey(negbits)":   func() { closeIf(Default.GenerateKey(RSA, WithRSABits(-1))) },
		"GenKey(nogroup)":   func() { closeIf(Default.GenerateKey(EC, WithGroup(0))) },
		"GenKey(rsa grp)":   func() { closeIf(Default.GenerateKey(RSA, WithGroup(P256))) },
		"ParsePKCS8(nil)":   func() { closeIf(Default.ParsePKCS8PrivateKey(nil)) },
		"ParsePKCS8PEM":     func() { closeIf(Default.ParsePKCS8PrivateKeyPEM(nil)) },
		"ParseSPKI(nil)":    func() { closeIf(Default.ParseSPKIPublicKey(nil)) },
		"ParseSPKIPEM(nil)": func() { closeIf(Default.ParseSPKIPublicKeyPEM(nil)) },
		"ParseSEC1(nil)":    func() { closeIf(Default.ParseSEC1PrivateKey(nil)) },
		"ParseSEC1PEM(nil)": func() { closeIf(Default.ParseSEC1PrivateKeyPEM(nil)) },
		"ParseRawPriv(nil)": func() { closeIf(Default.ParseRawPrivateKey(Ed25519, nil)) },
		"ParseRawPub(nil)":  func() { closeIf(Default.ParseRawPublicKey(Ed25519, nil)) },
		"ParseRawPriv(bad)": func() { closeIf(Default.ParseRawPrivateKey(0, []byte{1})) },
		"NewSecureBuf(0)":   func() { closeIf(NewSecureBuffer(0)) },
		"NewSecureBuf(neg)": func() { closeIf(NewSecureBuffer(-1)) },
		"NewContext(bad)":   func() { closeIf(NewContext(Policy(99))) },
		"ParseNames(empty)": func() {
			_, _ = ParseDigestName("")
			_, _ = ParseCipherName("")
			_, _ = ParseMACName("")
			_, _ = ParseKeyAlgorithm("")
			_, _ = ParseKeyAlgorithmName("")
			_, _ = ParseCurve("")
		},
	}
	for name, fn := range cases {
		mustNotPanic(t, name, fn)
	}
}

// Every handle, used after Close: each call returns ErrClosed.
func TestAbuseUseAfterClose(t *testing.T) {
	h, err := Default.NewHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	m, err := Default.NewMAC(HMAC, []byte("k"), MACParams{Digest: SHA256})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	x, err := Default.NewCipher(AES256CBC, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	x.Close()
	w, err := Default.NewKeyWrap(make([]byte, 32), true)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	k, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	v.Close()
	k.Close()
	defer peer.Close()
	sb, err := NewSecureBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	sb.Close()
	c, err := NewContext(General)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	closed := map[string]func() error{
		"hash.Write":  func() error { _, err := h.Write([]byte("x")); return err },
		"hash.SumXOF": func() error { _, err := h.SumXOF(32); return err },
		"hash.Sum":    func() error { h.Sum(nil); return h.Err() },

		"mac.Write": func() error { _, err := m.Write([]byte("x")); return err },
		"mac.Sum":   func() error { m.Sum(nil); return m.Err() },

		"aead.SealErr": func() error { _, err := a.SealErr(nil, make([]byte, 12), []byte("p"), nil); return err },
		"aead.Open":    func() error { _, err := a.Open(nil, make([]byte, 12), make([]byte, 32), nil); return err },

		"cipher.Encrypt": func() error { _, err := x.Encrypt(nil, make([]byte, 16), []byte("p")); return err },
		"cipher.Decrypt": func() error { _, err := x.Decrypt(nil, make([]byte, 16), make([]byte, 16)); return err },

		"wrap.Wrap":   func() error { _, err := w.Wrap(make([]byte, 16)); return err },
		"wrap.Unwrap": func() error { _, err := w.Unwrap(make([]byte, 24)); return err },

		"key.Sign":        func() error { _, err := k.Sign([]byte("m"), nil); return err },
		"key.Verify":      func() error { return k.Verify([]byte("m"), []byte("s"), nil) },
		"key.SignDigest":  func() error { _, err := k.SignDigest(make([]byte, 32), nil); return err },
		"key.Type":        func() error { _, err := k.Type(); return err },
		"key.Public":      func() error { _, err := k.Public(); return err },
		"key.Marshal":     func() error { _, err := k.MarshalPKCS8(); return err },
		"key.MarshalInto": func() error { _, err := k.MarshalPrivateKeyInto(sb); return err },
		"key.Derive":      func() error { _, err := k.Derive(peer, nil); return err },
		"peer.Derive":     func() error { _, err := peer.Derive(k, nil); return err },
		"key.Encaps":      func() error { _, _, err := k.Encapsulate(); return err },
		"key.Decaps":      func() error { _, err := k.Decapsulate([]byte("c")); return err },
		"key.Encrypt":     func() error { _, err := k.Encrypt([]byte("m"), nil); return err },
		"key.MaxOAEP":     func() error { _, err := k.MaxOAEPPlaintext(nil); return err },
		"NewSigner":       func() error { _, err := NewSigner(k, nil); return err },

		"signer.Write":  func() error { _, err := s.Write([]byte("x")); return err },
		"signer.Sign":   func() error { _, err := s.Sign(); return err },
		"verif.Write":   func() error { _, err := v.Write([]byte("x")); return err },
		"verif.Verify":  func() error { return v.Verify([]byte("s")) },
		"buf.KeyInto":   func() error { return Default.GenerateKeyInto(sb) },
		"buf.AEAD":      func() error { _, err := Default.NewAEADFromSecure(AES256GCM, sb); return err },
		"ctx.NewHash":   func() error { _, err := c.NewHash(SHA256); return err },
		"ctx.GenKey":    func() error { _, err := c.GenerateKey(Ed25519); return err },
		"ctx.HKDF":      func() error { _, err := c.HKDF(SHA256, []byte("s"), nil, nil, 32); return err },
		"ctx.NewAEAD":   func() error { _, err := c.NewAEAD(AES256GCM, make([]byte, 32)); return err },
		"ctx.Policy":    func() error { _, err := c.Policy(); return err },
		"ctx.Supports":  func() error { return c.Supports(AEADCapability{Cipher: AES256GCM}) },
		"ctx.ParseSPKI": func() error { _, err := c.ParseSPKIPublicKey([]byte{0x30}); return err },
	}
	for name, fn := range closed {
		wantClosed(t, name, fn)
	}
	again := map[string]func(){
		"hash.Reset":    func() { h.Reset() },
		"mac.Reset":     func() { m.Reset() },
		"aead.Nonce":    func() { _ = a.NonceSize() },
		"hash.Close2":   func() { _ = h.Close() },
		"mac.Close2":    func() { _ = m.Close() },
		"aead.Close2":   func() { _ = a.Close() },
		"cipher.Close2": func() { _ = x.Close() },
		"wrap.Close2":   func() { _ = w.Close() },
		"key.Close2":    func() { _ = k.Close() },
		"signer.Close2": func() { _ = s.Close() },
		"verif.Close2":  func() { _ = v.Close() },
		"buf.Close2":    func() { _ = sb.Close() },
		"buf.Bytes":     func() { _ = sb.Bytes() },
		"ctx.Close2":    func() { _ = c.Close() },
	}
	for name, fn := range again {
		mustNotPanic(t, name, fn)
	}
}

// Wrong sizes and shapes at every operation that takes them.
func TestAbuseWrongSizes(t *testing.T) {
	a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	k := genKey(t, EC, WithGroup(P256))
	rsa := genKey(t, RSA)
	mlkem := genKey(t, MLKEM768)
	mldsa := genKey(t, MLDSA65)
	ed := genKey(t, Ed25519)

	huge := make([]byte, 1<<16)

	cases := map[string]func(){
		"seal short nonce": func() { _, _ = a.SealErr(nil, make([]byte, 1), []byte("p"), nil) },
		"seal long nonce":  func() { _, _ = a.SealErr(nil, huge, []byte("p"), nil) },
		"seal nil nonce":   func() { _, _ = a.SealErr(nil, nil, []byte("p"), nil) },
		"open short ct":    func() { _, _ = a.Open(nil, make([]byte, 12), []byte{1}, nil) },
		"open nil ct":      func() { _, _ = a.Open(nil, make([]byte, 12), nil, nil) },
		"open huge ct":     func() { _, _ = a.Open(nil, make([]byte, 12), huge, nil) },

		"verify empty sig":     func() { _ = k.Verify([]byte("m"), nil, nil) },
		"verify huge sig":      func() { _ = k.Verify([]byte("m"), huge, nil) },
		"verify nil msg":       func() { _ = k.Verify(nil, huge, nil) },
		"sign nil msg":         func() { _, _ = k.Sign(nil, nil) },
		"sign huge context":    func() { _, _ = mldsa.Sign(nil, &SignOptions{Context: huge}) },
		"sign bad digest":      func() { _, _ = k.Sign(nil, &SignOptions{Digest: DigestName(999)}) },
		"sign xof digest":      func() { _, _ = k.Sign(nil, &SignOptions{Digest: SHAKE256}) },
		"sign bad saltlen":     func() { _, _ = rsa.Sign(nil, &SignOptions{PSSSaltLen: -99}) },
		"sign huge saltlen":    func() { _, _ = rsa.Sign(nil, &SignOptions{PSSSaltLen: 1 << 20}) },
		"sign bad format":      func() { _, _ = k.Sign(nil, &SignOptions{Format: SignatureFormat(99)}) },
		"signdigest short":     func() { _, _ = k.SignDigest([]byte{1}, nil) },
		"signdigest huge":      func() { _, _ = rsa.SignDigest(huge, nil) },
		"verifydigest huge":    func() { _ = k.VerifyDigest(huge, huge, nil) },
		"ed25519 verify short": func() { _ = ed.Verify([]byte("m"), []byte{1}, nil) },

		"oaep huge pt":      func() { _, _ = rsa.Encrypt(huge, nil) },
		"oaep huge label":   func() { _, _ = rsa.Encrypt([]byte("m"), &OAEPOptions{Label: huge}) },
		"oaep bad hash":     func() { _, _ = rsa.Encrypt([]byte("m"), &OAEPOptions{Hash: DigestName(999)}) },
		"oaep decrypt junk": func() { _, _ = rsa.Decrypt(huge, nil) },
		"oaep max bad hash": func() { _, _ = rsa.MaxOAEPPlaintext(&OAEPOptions{Hash: DigestName(999)}) },

		"decaps short": func() { _, _ = mlkem.Decapsulate([]byte{1}) },
		"decaps huge":  func() { _, _ = mlkem.Decapsulate(huge) },
		"derive self":  func() { _, _ = k.Derive(k, nil) },
		"derive rsa":   func() { _, _ = k.Derive(rsa, nil) },
		"derive nil":   func() { _, _ = k.Derive(nil, nil) },
		"derive cofac": func() { _, _ = mlkem.Derive(mlkem, &DeriveOptions{CofactorMode: true}) },

		"parse junk pkcs8": func() { closeIf(Default.ParsePKCS8PrivateKey(huge)) },
		"parse junk spki":  func() { closeIf(Default.ParseSPKIPublicKey(huge)) },
		"parse junk sec1":  func() { closeIf(Default.ParseSEC1PrivateKey(huge)) },
		"parse raw wrong":  func() { closeIf(Default.ParseRawPrivateKey(Ed25519, huge)) },
		"parse raw mlkem":  func() { closeIf(Default.ParseRawPrivateKey(MLKEM768, huge)) },
		"parse pem junk":   func() { closeIf(Default.ParsePKCS8PrivateKeyPEM(huge)) },
	}
	for name, fn := range cases {
		mustNotPanic(t, name, fn)
	}
}

// Options applied to every algorithm, including where they make no sense.
func TestAbuseCrossAlgorithmOptions(t *testing.T) {
	algs := []struct {
		name KeyAlgorithm
		opts []KeyOption
	}{
		{RSA, nil},
		{EC, []KeyOption{WithGroup(P256)}},
		{Ed25519, nil},
		{MLDSA65, nil},
		{MLKEM768, nil},
	}
	if !fipsBuild {
		algs = append(algs, struct {
			name KeyAlgorithm
			opts []KeyOption
		}{X25519, nil}) // not in the FIPS module's approved set: GenerateKey refuses it there
	}
	signOpts := []*SignOptions{
		nil,
		{},
		{Digest: SHA512},
		{Context: []byte("ctx")},
		{Prehash: true},
		{Padding: RSAPKCS1v15},
		{PSSSaltLen: PSSSaltLengthMax},
		{MGF1Hash: SHA384},
		{Format: SignatureFormat(1)},
		{Deterministic: true},
		{Context: []byte("ctx"), Prehash: true, Deterministic: true, Padding: RSAPKCS1v15},
	}

	for _, a := range algs {
		k, err := Default.GenerateKey(a.name, a.opts...)
		if err != nil {
			t.Fatalf("%v: %v", a.name, err)
		}
		for i, o := range signOpts {
			mustNotPanic(t, fmt.Sprintf("%v sign opts[%d]", a.name, i), func() {
				sig, err := k.Sign([]byte("m"), o)
				if err == nil {
					_ = k.Verify([]byte("m"), sig, o)
				}
			})
			mustNotPanic(t, fmt.Sprintf("%v signdigest opts[%d]", a.name, i), func() {
				_, _ = k.SignDigest(make([]byte, 32), o)
			})
			mustNotPanic(t, fmt.Sprintf("%v newsigner opts[%d]", a.name, i), func() {
				if s, err := NewSigner(k, o); err == nil {
					s.Write([]byte("m"))
					s.Sign()
					s.Close()
				}
			})
		}
		// Operations the algorithm has no business supporting.
		name := a.name.String()
		mustNotPanic(t, name+" encrypt", func() { _, _ = k.Encrypt([]byte("m"), nil) })
		mustNotPanic(t, name+" decrypt", func() { _, _ = k.Decrypt([]byte("cccccccc"), nil) })
		mustNotPanic(t, name+" encapsulate", func() { _, _, _ = k.Encapsulate() })
		mustNotPanic(t, name+" decapsulate", func() { _, _ = k.Decapsulate([]byte("cccccccc")) })
		mustNotPanic(t, name+" derive-self", func() { _, _ = k.Derive(k, nil) })
		mustNotPanic(t, name+" marshalSEC1", func() { _, _ = k.MarshalSEC1() })
		mustNotPanic(t, name+" marshalRaw", func() { _, _ = k.MarshalRawPrivateKey() })
		mustNotPanic(t, name+" public", func() {
			if p, err := k.Public(); err == nil {
				p.Close()
			}
		})
		k.Close()
	}
}

// AEAD option combinations, including ones that must be rejected.
func TestAbuseAEADConstruction(t *testing.T) {
	names := []CipherName{AES256GCM, AES256CCM, ChaCha20Poly1305, AES256CBC, AES256WrapPad, 0, CipherName(999)}
	sizes := []int{-1, 0, 1, 7, 12, 16, 17, 1 << 20}

	for _, n := range names {
		for _, iv := range sizes {
			for _, tag := range sizes {
				mustNotPanic(t, fmt.Sprintf("NewAEAD(%v,iv=%d,tag=%d)", n, iv, tag), func() {
					a, err := Default.NewAEAD(n, make([]byte, 32), WithIVSize(iv), WithTagSize(tag))
					if err != nil {
						return
					}
					defer a.Close()
					nonce := make([]byte, a.NonceSize())
					ct, err := a.SealErr(nil, nonce, []byte("p"), []byte("a"))
					if err != nil {
						return
					}
					_, _ = a.Open(nil, nonce, ct, []byte("a"))
				})
			}
		}
	}
}

// Cost and size parameters that arrive as integers are the ones an attacker controls most cheaply: each must
// be refused before any work. ossl-go's Argon2id and DeriveKDF cases have no awslc counterpart; scrypt's
// bounds take their place.
func TestAbuseCostAndSizeParametersAreBounded(t *testing.T) {
	const huge = 1 << 34 // 16 GiB

	t.Run("pbkdf2 negative iterations", func(t *testing.T) {
		if _, err := Default.PBKDF2(SHA256, []byte("p"), make([]byte, 16), -1, 32); err == nil {
			t.Fatal("accepted a negative iteration count")
		}
	})
	t.Run("pbkdf2 zero iterations", func(t *testing.T) {
		if _, err := Default.PBKDF2(SHA256, []byte("p"), make([]byte, 16), 0, 32); err == nil {
			t.Fatal("accepted a zero iteration count")
		}
	})
	t.Run("pbkdf2 excessive iterations", func(t *testing.T) {
		if _, err := Default.PBKDF2(SHA256, []byte("p"), make([]byte, 16), maxPBKDF2Iterations+1, 32); err == nil {
			t.Fatal("accepted an iteration count above the maximum")
		}
	})
	t.Run("pbkdf2 accepts a sane count", func(t *testing.T) {
		if _, err := Default.PBKDF2(SHA256, []byte("p"), make([]byte, 16), 1000, 32); err != nil {
			t.Fatalf("rejected a legitimate iteration count: %v", err)
		}
	})
	t.Run("scrypt excessive cost", func(t *testing.T) {
		for _, c := range [][3]int{{1 << 30, 8, 1}, {1 << 14, 1 << 20, 1}, {1 << 14, 8, 1 << 20}, {3, 8, 1}} {
			if _, err := Default.Scrypt([]byte("p"), make([]byte, 16), c[0], c[1], c[2], 32); err == nil {
				t.Errorf("accepted N=%d r=%d p=%d", c[0], c[1], c[2])
			}
		}
	})
	t.Run("output lengths bounded", func(t *testing.T) {
		checks := map[string]func() error{
			"DigestXOF":  func() error { _, e := DigestXOF(SHAKE256, []byte("x"), huge); return e },
			"HKDF":       func() error { _, e := Default.HKDF(SHA256, []byte("s"), nil, nil, huge); return e },
			"HKDFExpand": func() error { _, e := Default.HKDFExpand(SHA256, []byte("s"), nil, huge); return e },
			"PBKDF2":     func() error { _, e := Default.PBKDF2(SHA256, []byte("p"), make([]byte, 16), 1000, huge); return e },
			"Scrypt":     func() error { _, e := Default.Scrypt([]byte("p"), make([]byte, 16), 16, 1, 1, huge); return e },
			"SSKDF":      func() error { _, e := Default.SSKDFDigest(SHA256, []byte("s"), nil, huge); return e },
			"SSKDFHMAC":  func() error { _, e := Default.SSKDFHMAC(SHA256, []byte("s"), nil, nil, huge); return e },
			"KBKDF":      func() error { _, e := Default.KBKDF(SHA256, []byte("s"), nil, huge); return e },
			"DeriveSharedKey": func() error {
				_, e := DeriveSharedKey([]byte("s"), "c", huge)
				return e
			},
			"NewSecureBuffer": func() error { _, e := NewSecureBuffer(huge); return e },
			"NewMAC key": func() error {
				_, e := Default.NewMAC(HMAC, make([]byte, maxMACKeyLen+1), MACParams{Digest: SHA256})
				return e
			},
			"RSA bits": func() error { _, e := Default.GenerateKey(RSA, WithRSABits(huge)); return e },
		}
		for name, fn := range checks {
			if err := fn(); err == nil {
				t.Errorf("%s accepted a %d-byte (or -bit) size", name, huge)
			}
		}
	})
}
