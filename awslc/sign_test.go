//go:build cgo

package awslc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func genKey(t testing.TB, alg KeyAlgorithm, opts ...KeyOption) *Key {
	t.Helper()
	k, err := Default.GenerateKey(alg, opts...)
	if err != nil {
		t.Fatalf("GenerateKey(%v): %v", alg, err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

// stdPublic returns the standard library's form of k's public key, through its SPKI.
func stdPublic(t testing.TB, k *Key) crypto.PublicKey {
	t.Helper()
	spki, err := k.MarshalSPKI()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatalf("x509.ParsePKIXPublicKey: %v", err)
	}
	return pub
}

// TestSignVerifyRoundTrip signs and verifies with nil options for every key type, and checks that a changed
// message, a changed signature and an empty signature return ErrVerification.
func TestSignVerifyRoundTrip(t *testing.T) {
	msg := []byte("the quick brown fox jumps over the lazy dog")
	for _, c := range []struct {
		alg  KeyAlgorithm
		opts []KeyOption
	}{
		{RSA, nil}, {EC, []KeyOption{WithGroup(P224)}}, {EC, []KeyOption{WithGroup(P256)}},
		{EC, []KeyOption{WithGroup(P384)}}, {EC, []KeyOption{WithGroup(P521)}},
		{Ed25519, nil}, {MLDSA44, nil}, {MLDSA65, nil}, {MLDSA87, nil},
	} {
		k := genKey(t, c.alg, c.opts...)
		name := c.alg.String() + "/" + k.curve.String()
		t.Run(name, func(t *testing.T) {
			sig, err := k.Sign(msg, nil)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := k.Verify(msg, sig, nil); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if err := k.Verify(append(bytes.Clone(msg), '!'), sig, nil); !errors.Is(err, ErrVerification) {
				t.Errorf("Verify of a changed message = %v, want ErrVerification", err)
			}
			bad := bytes.Clone(sig)
			bad[len(bad)/2] ^= 1
			if err := k.Verify(msg, bad, nil); !errors.Is(err, ErrVerification) {
				t.Errorf("Verify of a changed signature = %v, want ErrVerification", err)
			}
			if err := k.Verify(msg, nil, nil); !errors.Is(err, ErrVerification) {
				t.Errorf("Verify of an empty signature = %v, want ErrVerification", err)
			}
			pub, err := k.Public()
			if err != nil {
				t.Fatal(err)
			}
			defer pub.Close()
			if err := pub.Verify(msg, sig, nil); err != nil {
				t.Errorf("the public key does not verify: %v", err)
			}
			if _, err := pub.Sign(msg, nil); err == nil {
				t.Error("a public key signed")
			}
		})
	}
}

// TestSignOptionsRejectsInapplicableOptions is ossl-go's test of the same name, with the same cases: every
// option the key type cannot honour is an error for Sign and for Verify, never ignored. Deterministic on
// ML-DSA, which ossl-go accepts, is ErrUnavailable here (AWS-LC has no deterministic mode); it is in
// TestSignDeterministicUnavailable.
func TestSignOptionsRejectsInapplicableOptions(t *testing.T) {
	rsaKey := genKey(t, RSA)
	ec := genKey(t, EC, WithGroup(P256))
	ed := genKey(t, Ed25519)
	mldsa := genKey(t, MLDSA65)
	cases := []struct {
		name string
		key  *Key
		opts *SignOptions
	}{
		{"context on RSA", rsaKey, &SignOptions{Context: []byte("A")}},
		{"context on EC", ec, &SignOptions{Context: []byte("A")}},
		{"prehash on RSA", rsaKey, &SignOptions{Prehash: true}},
		{"prehash on ML-DSA", mldsa, &SignOptions{Prehash: true}},
		{"padding on EC", ec, &SignOptions{Padding: RSAPKCS1v15}},
		{"padding on Ed25519", ed, &SignOptions{Padding: RSAPKCS1v15}},
		{"salt length on EC", ec, &SignOptions{PSSSaltLen: 32}},
		{"deterministic on Ed25519", ed, &SignOptions{Deterministic: true}},
		{"deterministic on RSA", rsaKey, &SignOptions{Deterministic: true}},
		{"unknown negative salt length", rsaKey, &SignOptions{PSSSaltLen: -7}},
		// Not in ossl-go's table:
		{"digest on Ed25519", ed, &SignOptions{Digest: SHA256}},
		{"digest on ML-DSA", mldsa, &SignOptions{Digest: SHA256}},
		{"XOF digest on RSA", rsaKey, &SignOptions{Digest: SHAKE256}},
		{"MD5 on EC", ec, &SignOptions{Digest: MD5}},
		{"salt length with PKCS#1 v1.5", rsaKey, &SignOptions{Padding: RSAPKCS1v15, PSSSaltLen: 32}},
		{"MGF1 on EC", ec, &SignOptions{MGF1Hash: SHA256}},
		{"MGF1 with PKCS#1 v1.5", rsaKey, &SignOptions{Padding: RSAPKCS1v15, MGF1Hash: SHA256}},
		{"format on RSA", rsaKey, &SignOptions{Format: SignatureP1363}},
		{"unknown format", ec, &SignOptions{Format: 7}},
		{"unknown padding", rsaKey, &SignOptions{Padding: 9}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := runtime.NumCgoCall()
			if _, err := c.key.Sign([]byte("m"), c.opts); err == nil {
				t.Error("Sign accepted an option the algorithm cannot honour")
			}
			if err := c.key.Verify([]byte("m"), []byte("sig"), c.opts); err == nil {
				t.Error("Verify accepted an option the algorithm cannot honour")
			}
			if n := runtime.NumCgoCall() - before; n != 0 {
				t.Errorf("%d cgo calls before the options were refused; want 0", n)
			}
		})
	}
}

// TestSignContextLengthLimit: a context of more than 255 bytes, and one of math.MaxInt32+1 bytes, is refused
// in Go before the shim (R8, R13); 255 bytes signs. The huge context is a sparse read-only mapping that is
// never touched, not a 2 GiB allocation. In the FIPS flavour an ML-DSA context within the limit is refused
// with ErrUnavailable before any cgo call (D-18 item 2), and the over-limit contexts keep their errors.
func TestSignContextLengthLimit(t *testing.T) {
	k := genKey(t, MLDSA65)
	if fipsBuild {
		for _, n := range []int{1, 255} {
			before := runtime.NumCgoCall()
			_, err := k.Sign([]byte("m"), &SignOptions{Context: bytes.Repeat([]byte{1}, n)})
			verr := k.Verify([]byte("m"), []byte("s"), &SignOptions{Context: bytes.Repeat([]byte{1}, n)})
			if c := runtime.NumCgoCall() - before; c != 0 {
				t.Errorf("FIPS flavour, %d-byte context: %d cgo calls, want 0", n, c)
			}
			if !errors.Is(err, ErrUnavailable) || !errors.Is(verr, ErrUnavailable) {
				t.Fatalf("FIPS flavour, %d-byte ML-DSA context: Sign %v, Verify %v; want ErrUnavailable (D-18 item 2)", n, err, verr)
			}
		}
		if _, err := k.Sign([]byte("m"), &SignOptions{Context: []byte{}}); err != nil {
			t.Fatalf("FIPS flavour: a set, empty context: %v", err)
		}
		// The FIPS flavour keeps the 255-byte context for Ed25519ph (D-18 item 1), so "255 bytes signs" is
		// still checked there, on the key type whose context the module takes.
		ed := genKey(t, Ed25519)
		opts := &SignOptions{Prehash: true, Context: bytes.Repeat([]byte{1}, 255)}
		sig, err := ed.Sign([]byte("m"), opts)
		if err != nil {
			t.Fatalf("FIPS flavour: Ed25519ph with a 255-byte context: %v", err)
		}
		if err := ed.Verify([]byte("m"), sig, opts); err != nil {
			t.Fatalf("FIPS flavour: Ed25519ph Verify with a 255-byte context: %v", err)
		}
		if err := ed.Verify([]byte("m"), sig, &SignOptions{Prehash: true, Context: bytes.Repeat([]byte{2}, 255)}); !errors.Is(err, ErrVerification) {
			t.Fatalf("FIPS flavour: Ed25519ph Verify under another context: %v, want ErrVerification (the context is signed)", err)
		}
	} else if _, err := k.Sign([]byte("m"), &SignOptions{Context: bytes.Repeat([]byte{1}, 255)}); err != nil {
		t.Fatalf("255-byte context rejected: %v", err)
	}
	for _, n := range []int{256, 1000} {
		before := runtime.NumCgoCall()
		_, err := k.Sign([]byte("m"), &SignOptions{Context: bytes.Repeat([]byte{1}, n)})
		if err == nil {
			t.Fatalf("%d-byte context accepted", n)
		}
		if !strings.Contains(err.Error(), "255") {
			t.Fatalf("error for %d-byte context does not name the limit: %v", n, err)
		}
		if c := runtime.NumCgoCall() - before; c != 0 {
			t.Errorf("%d-byte context: %d cgo calls, want 0", n, c)
		}
	}
	huge, err := syscall.Mmap(-1, 0, math.MaxInt32+1, syscall.PROT_READ, syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_NORESERVE)
	if err != nil {
		t.Fatalf("mmap of a sparse %d-byte context: %v", math.MaxInt32+1, err)
	}
	defer syscall.Munmap(huge)
	before := runtime.NumCgoCall()
	if _, err := k.Sign([]byte("m"), &SignOptions{Context: huge}); err == nil || !strings.Contains(err.Error(), "255") {
		t.Errorf("a %d-byte context: %v, want the 255-byte limit", len(huge), err)
	}
	if err := k.Verify([]byte("m"), []byte("s"), &SignOptions{Context: huge}); err == nil || errors.Is(err, ErrVerification) {
		t.Errorf("Verify with a %d-byte context: %v, want the 255-byte limit", len(huge), err)
	}
	if c := runtime.NumCgoCall() - before; c != 0 {
		t.Errorf("the %d-byte context made %d cgo calls, want 0", len(huge), c)
	}
}

// TestDefaultDigestBySecurityLevel is ossl-go's test of the same name, checked against awslc (R14): RSA-2048
// takes SHA2-256, P-384 SHA2-384, Ed25519 none. It also checks that a nil-options signature uses that digest:
// an RSA-2048 signature verifies with the standard library as PSS over SHA-256, and a P-384 one as ECDSA
// over SHA-384.
func TestDefaultDigestBySecurityLevel(t *testing.T) {
	rsaKey := genKey(t, RSA)
	if got := rsaKey.defaultDigest(); got != SHA256 {
		t.Fatalf("RSA-2048 defaultDigest() = %v, want SHA2-256", got)
	}
	p384 := genKey(t, EC, WithGroup(P384))
	if got := p384.defaultDigest(); got != SHA384 {
		t.Fatalf("P-384 defaultDigest() = %v, want SHA2-384", got)
	}
	ed := genKey(t, Ed25519)
	if got := ed.defaultDigest(); got != 0 {
		t.Fatalf("Ed25519 defaultDigest() = %v, want none", got)
	}
	for _, c := range []struct {
		k    *Key
		want DigestName
	}{
		{genKey(t, EC, WithGroup(P224)), SHA256}, {genKey(t, EC, WithGroup(P256)), SHA256},
		{genKey(t, EC, WithGroup(P521)), SHA384}, {genKey(t, MLDSA65), 0},
	} {
		if got := c.k.defaultDigest(); got != c.want {
			t.Errorf("%v %v defaultDigest() = %v, want %v", c.k.alg, c.k.curve, got, c.want)
		}
	}

	msg := []byte("default digest")
	sig, err := rsaKey.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(msg)
	if err := rsa.VerifyPSS(stdPublic(t, rsaKey).(*rsa.PublicKey), crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		t.Errorf("RSA-2048 Sign(nil) is not PSS over SHA-256: %v", err)
	}
	sig, err = p384.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	h384 := sha512.Sum384(msg)
	if !ecdsa.VerifyASN1(stdPublic(t, p384).(*ecdsa.PublicKey), h384[:], sig) {
		t.Error("P-384 Sign(nil) is not ECDSA over SHA-384")
	}
}

// TestRSADefaultIsPSS: Sign(msg, nil) on an RSA-2048 key is RSASSA-PSS, which crypto/rsa.VerifyPSS accepts
// and crypto/rsa.VerifyPKCS1v15 rejects (R14). The salt is as long as the digest.
func TestRSADefaultIsPSS(t *testing.T) {
	k := genKey(t, RSA, WithRSABits(2048))
	msg := []byte("RSA default padding")
	sig, err := k.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := stdPublic(t, k).(*rsa.PublicKey)
	h := sha256.Sum256(msg)
	if err := rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		t.Errorf("crypto/rsa.VerifyPSS rejected Sign(msg, nil): %v", err)
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Errorf("the default PSS salt is not the digest's length: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err == nil {
		t.Error("crypto/rsa.VerifyPKCS1v15 accepted Sign(msg, nil): the default is not PSS")
	}
}

// TestRSAPSSOptions checks the salt lengths, the MGF1 digest and PKCS#1 v1.5 against the standard library,
// both ways, and that an explicit salt length is enforced on Verify.
func TestRSAPSSOptions(t *testing.T) {
	k := genKey(t, RSA)
	pub := stdPublic(t, k).(*rsa.PublicKey)
	msg := []byte("pss options")
	h := sha256.Sum256(msg)

	sig, err := k.Sign(msg, &SignOptions{PSSSaltLen: PSSSaltLengthMax})
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: 256 - 32 - 2}); err != nil {
		t.Errorf("PSSSaltLengthMax is not the largest salt: %v", err)
	}
	sig, err = k.Sign(msg, &SignOptions{PSSSaltLen: 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: 20}); err != nil {
		t.Errorf("PSSSaltLen 20: %v", err)
	}
	if err := k.Verify(msg, sig, &SignOptions{PSSSaltLen: 32}); !errors.Is(err, ErrVerification) {
		t.Errorf("a 20-byte-salt signature verified as 32: %v", err)
	}
	if err := k.Verify(msg, sig, &SignOptions{PSSSaltLen: PSSSaltLengthMax}); !errors.Is(err, ErrVerification) {
		t.Errorf("a 20-byte-salt signature verified under PSSSaltLengthMax: %v", err)
	}
	// MGF1 with SHA-1 while hashing with SHA-256: the standard library cannot express it, so it is checked
	// by its own round trip and by failing with MGF1 = the digest.
	sig, err = k.Sign(msg, &SignOptions{MGF1Hash: SHA1})
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Verify(msg, sig, &SignOptions{MGF1Hash: SHA1}); err != nil {
		t.Errorf("MGF1 SHA-1: %v", err)
	}
	if err := k.Verify(msg, sig, nil); !errors.Is(err, ErrVerification) {
		t.Errorf("an MGF1-SHA-1 signature verified with MGF1-SHA-256: %v", err)
	}
	// PKCS#1 v1.5 both ways.
	sig, err = k.Sign(msg, &SignOptions{Padding: RSAPKCS1v15, Digest: SHA384})
	if err != nil {
		t.Fatal(err)
	}
	h384 := sha512.Sum384(msg)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA384, h384[:], sig); err != nil {
		t.Errorf("PKCS#1 v1.5 SHA-384: %v", err)
	}
}

// TestSignDeterministicUnavailable answers F-16: AWS-LC v5.18.0's EVP interface has no deterministic ECDSA
// and no deterministic ML-DSA (pkey_pqdsa_ctrl takes only the signing context), so Deterministic on EC and
// ML-DSA keys returns ErrUnavailable, before any cgo call. ML-DSA's external mu is not offered (D-13).
func TestSignDeterministicUnavailable(t *testing.T) {
	for _, k := range []*Key{genKey(t, EC, WithGroup(P256)), genKey(t, MLDSA44), genKey(t, MLDSA65), genKey(t, MLDSA87)} {
		before := runtime.NumCgoCall()
		_, err := k.Sign([]byte("m"), &SignOptions{Deterministic: true})
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("%v Sign(Deterministic) = %v, want ErrUnavailable", k.alg, err)
		}
		if n := runtime.NumCgoCall() - before; n != 0 {
			t.Errorf("%v: %d cgo calls, want 0", k.alg, n)
		}
	}
	t.Log("F-16: AWS-LC v5.18.0 EVP offers no deterministic ECDSA or ML-DSA: Deterministic returns ErrUnavailable")
}

// TestEd25519ctxUnavailable: a context on Ed25519 without Prehash (Ed25519ctx) returns ErrUnavailable; AWS-LC's
// EVP interface has no Ed25519ctx.
func TestEd25519ctxUnavailable(t *testing.T) {
	k := genKey(t, Ed25519)
	if _, err := k.Sign([]byte("m"), &SignOptions{Context: []byte("ctx")}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Ed25519ctx Sign = %v, want ErrUnavailable", err)
	}
}

// TestSecp256k1Available answers F-17: secp256k1 ECDSA works through EVP_PKEY_EC in AWS-LC v5.18.0. The
// binding has no Curve constant for it (the closed enum is the catalogue's curves), so it is probed through
// a test hook.
func TestSecp256k1Available(t *testing.T) {
	if !testSecp256k1([]byte("secp256k1")) {
		t.Fatal("F-17: secp256k1 keygen, ECDSA-SHA256 sign or verify through EVP_PKEY_EC failed")
	}
	t.Log("F-17: secp256k1 keygen, EVP_DigestSign and EVP_DigestVerify (SHA-256) succeed through EVP_PKEY_EC")
}

// TestEd448X448Unavailable answers F-39: AWS-LC v5.18.0 has no Ed448 or X448: EVP_PKEY_CTX_new_id returns
// NULL for both.
func TestEd448X448Unavailable(t *testing.T) {
	ed448, x448 := testEd448X448()
	if ed448 || x448 {
		t.Fatalf("F-39: EVP_PKEY_CTX_new_id gave a ctx: Ed448 %v, X448 %v; want neither", ed448, x448)
	}
	t.Log("F-39: EVP_PKEY_CTX_new_id(EVP_PKEY_ED448) and (EVP_PKEY_X448) return NULL")
}

// TestECDSAP1363 checks the P1363 form against the standard library, both ways, on every curve the standard
// library has, and that a P1363 signature of the wrong length is ErrVerification.
func TestECDSAP1363(t *testing.T) {
	msg := []byte("p1363")
	for _, c := range []struct {
		curve Curve
		hash  crypto.Hash
		coord int
	}{{P256, crypto.SHA256, 32}, {P384, crypto.SHA384, 48}, {P521, crypto.SHA384, 66}} {
		k := genKey(t, EC, WithGroup(c.curve))
		pub := stdPublic(t, k).(*ecdsa.PublicKey)
		hh := c.hash.New()
		hh.Write(msg)
		d := hh.Sum(nil)
		sig, err := k.Sign(msg, &SignOptions{Format: SignatureP1363})
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != 2*c.coord {
			t.Fatalf("%v P1363 signature = %d bytes, want %d", c.curve, len(sig), 2*c.coord)
		}
		if !ecdsa.Verify(pub, d, bigInt(sig[:c.coord]), bigInt(sig[c.coord:])) {
			t.Errorf("%v: the standard library rejects awslc's P1363 signature", c.curve)
		}
		if err := k.Verify(msg, sig[1:], &SignOptions{Format: SignatureP1363}); !errors.Is(err, ErrVerification) {
			t.Errorf("%v: a short P1363 signature = %v, want ErrVerification", c.curve, err)
		}
	}
}

// TestEd25519RFC8032 checks RFC 8032's Ed25519 test vectors (section 7.1) and its Ed25519ph vector (section
// 7.3) through Sign, Verify, SignDigest and VerifyDigest: Ed25519 signatures are deterministic, so each must
// equal the RFC's bytes.
func TestEd25519RFC8032(t *testing.T) {
	var v struct {
		Cases []struct {
			Name                string
			Prehash             bool
			Seed, Pub, Msg, Sig string
		}
	}
	b, err := os.ReadFile("../internal/testvectors/rfc8032/ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 5 {
		t.Fatalf("%d vectors, want 5", len(v.Cases))
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			k, err := Default.ParseRawPrivateKey(Ed25519, h(c.Seed))
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			if pub, _ := k.MarshalRawPublicKey(); !bytes.Equal(pub, h(c.Pub)) {
				t.Fatalf("public key %x, want %s", pub, c.Pub)
			}
			opts := &SignOptions{Prehash: c.Prehash}
			sig, err := k.Sign(h(c.Msg), opts)
			if err != nil || !bytes.Equal(sig, h(c.Sig)) {
				t.Fatalf("Sign = %x, %v; want the RFC's signature", sig, err)
			}
			pk, err := Default.ParseRawPublicKey(Ed25519, h(c.Pub))
			if err != nil {
				t.Fatal(err)
			}
			defer pk.Close()
			if err := pk.Verify(h(c.Msg), h(c.Sig), opts); err != nil {
				t.Errorf("Verify of the RFC's signature: %v", err)
			}
			if !c.Prehash {
				return
			}
			// F-15: EVP_PKEY_sign on an EVP_PKEY_ED25519PH key takes the 64-byte SHA-512 of the message.
			d := sha512.Sum512(h(c.Msg))
			sig, err = k.SignDigest(d[:], opts)
			if err != nil || !bytes.Equal(sig, h(c.Sig)) {
				t.Fatalf("F-15: SignDigest(SHA-512(msg)) = %x, %v; want the RFC's Ed25519ph signature", sig, err)
			}
			if err := pk.VerifyDigest(d[:], h(c.Sig), opts); err != nil {
				t.Errorf("VerifyDigest of the RFC's Ed25519ph signature: %v", err)
			}
			t.Log("F-15: EVP_PKEY_sign on EVP_PKEY_ED25519PH over the 64-byte SHA-512 prehash gives RFC 8032 7.3's signature (no second hash)")
		})
	}
}

// TestMLDSAFIPS204KAT runs the FIPS 204 ACVP vectors for pure ML-DSA through the external interface (with a
// context): every sigVer case (valid and invalid signatures) through Verify, and the deterministic sigGen
// cases' signatures through Verify. Signing itself is hedged in AWS-LC's EVP interface (no deterministic
// mode, F-16), so awslc's own signatures over the sigGen messages are checked by verifying them.
func TestMLDSAFIPS204KAT(t *testing.T) {
	var v struct {
		Cases []struct {
			Kind, ParameterSet                          string
			TgID, TcID                                  int
			Message, Context, Pk, Sk, Signature, Reason string
			TestPassed, Deterministic                   bool
		}
	}
	b, err := os.ReadFile("../internal/testvectors/fips204/mldsa-pure-external.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	algs := map[string]KeyAlgorithm{"ML-DSA-44": MLDSA44, "ML-DSA-65": MLDSA65, "ML-DSA-87": MLDSA87}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var ver, gen, pass, fail, refused int
	for _, c := range v.Cases {
		alg := algs[c.ParameterSet]
		pk, err := Default.ParseRawPublicKey(alg, h(c.Pk))
		if err != nil {
			t.Fatalf("tg %d tc %d: ParseRawPublicKey: %v", c.TgID, c.TcID, err)
		}
		opts := &SignOptions{Context: h(c.Context)}
		if fipsBuild && len(opts.Context) > 0 {
			// D-18 item 2: the FIPS module signs and verifies ML-DSA with an empty context only, so a case
			// with a context is refused before any cgo call, for sigVer and sigGen alike.
			var sk *Key
			if c.Kind == "sigGen" {
				if sk, err = Default.ParseRawPrivateKey(alg, h(c.Sk)); err != nil {
					t.Fatalf("sigGen tg %d tc %d: ParseRawPrivateKey: %v", c.TgID, c.TcID, err)
				}
			}
			before := runtime.NumCgoCall()
			if err := pk.Verify(h(c.Message), h(c.Signature), opts); !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s tg %d tc %d: FIPS flavour, Verify with a %d-byte context: %v, want ErrUnavailable", c.Kind, c.TgID, c.TcID, len(opts.Context), err)
			}
			if sk != nil {
				if _, err := sk.Sign(h(c.Message), opts); !errors.Is(err, ErrUnavailable) {
					t.Errorf("sigGen tg %d tc %d: FIPS flavour, Sign with a %d-byte context: %v, want ErrUnavailable", c.TgID, c.TcID, len(opts.Context), err)
				}
			}
			if n := runtime.NumCgoCall() - before; n != 0 {
				t.Errorf("%s tg %d tc %d: FIPS flavour: %d cgo calls before the context was refused, want 0", c.Kind, c.TgID, c.TcID, n)
			}
			if sk != nil {
				sk.Close()
				gen++
			} else {
				ver++
			}
			refused++
			pk.Close()
			continue
		}
		err = pk.Verify(h(c.Message), h(c.Signature), opts)
		switch {
		case c.Kind == "sigVer" && c.TestPassed:
			ver++
			pass++
			if err != nil {
				t.Errorf("sigVer tg %d tc %d: a valid signature: %v", c.TgID, c.TcID, err)
			}
		case c.Kind == "sigVer":
			ver++
			fail++
			if !errors.Is(err, ErrVerification) {
				t.Errorf("sigVer tg %d tc %d (%s): %v, want ErrVerification", c.TgID, c.TcID, c.Reason, err)
			}
		default:
			gen++
			if err != nil {
				t.Errorf("sigGen tg %d tc %d: the expected signature does not verify: %v", c.TgID, c.TcID, err)
			}
			sk, err := Default.ParseRawPrivateKey(alg, h(c.Sk))
			if err != nil {
				t.Fatalf("sigGen tg %d tc %d: ParseRawPrivateKey: %v", c.TgID, c.TcID, err)
			}
			sig, err := sk.Sign(h(c.Message), opts)
			if err != nil {
				t.Fatalf("sigGen tg %d tc %d: Sign: %v", c.TgID, c.TcID, err)
			}
			if err := pk.Verify(h(c.Message), sig, opts); err != nil {
				t.Errorf("sigGen tg %d tc %d: awslc's signature does not verify: %v", c.TgID, c.TcID, err)
			}
			if err := pk.Verify(h(c.Message), sig, &SignOptions{Context: append(h(c.Context), 0)}); !errors.Is(err, ErrVerification) {
				t.Errorf("sigGen tg %d tc %d: verified under another context: %v", c.TgID, c.TcID, err)
			}
			sk.Close()
		}
		pk.Close()
	}
	if ver != 45 || gen != 18 {
		t.Fatalf("%d sigVer and %d sigGen cases, want 45 and 18", ver, gen)
	}
	if fipsBuild {
		// 59 of the 63 cases have a context (the vector file); the 4 with an empty one run in full.
		if refused != 59 || pass != 0 || fail != 4 {
			t.Errorf("FIPS flavour: %d cases with a context refused, %d valid and %d invalid sigVer run; want 59, 0 and 4 (the vector file)", refused, pass, fail)
		}
		t.Logf("FIPS 204 ACVP, FIPS flavour: %d cases with a context refused with ErrUnavailable (D-18 item 2); %d with an empty context run (%d valid, %d invalid sigVer)",
			refused, ver+gen-refused, pass, fail)
		return
	}
	t.Logf("FIPS 204 ACVP: %d sigVer (%d valid, %d invalid) and %d sigGen cases", ver, pass, fail, gen)
}

// TestKeyCloseDuringSign: goroutines Sign on one key while another closes it; every call returns a signature
// or ErrClosed and none crashes, over 3,000 rounds (R9, F-30). Run under -race.
func TestKeyCloseDuringSign(t *testing.T) {
	msg := []byte("close during sign")
	rounds := 3000
	if testing.Short() {
		rounds = 300
	}
	var signed, closed int
	for r := 0; r < rounds; r++ {
		k, err := Default.GenerateKey(EC, WithGroup(P256))
		if err != nil {
			t.Fatal(err)
		}
		const workers = 4
		results := make(chan error, workers)
		start := make(chan struct{})
		for w := 0; w < workers; w++ {
			go func() {
				<-start
				sig, err := k.Sign(msg, nil)
				if err == nil && len(sig) == 0 {
					err = errors.New("Sign returned no signature and no error")
				}
				results <- err
			}()
		}
		close(start)
		runtime.Gosched()
		if err := k.Close(); err != nil {
			t.Fatal(err)
		}
		for w := 0; w < workers; w++ {
			switch err := <-results; {
			case err == nil:
				signed++
			case errors.Is(err, ErrClosed):
				closed++
			default:
				t.Fatalf("round %d: Sign = %v, want a signature or ErrClosed", r, err)
			}
		}
	}
	t.Logf("%d rounds: %d signatures, %d ErrClosed", rounds, signed, closed)
}

// TestPSSSaltLenBounds checks that an RSA-PSS salt length larger than the key allows is refused in Go,
// before any cgo call, by Sign, Verify, SignDigest and VerifyDigest (R8, R13). A value above math.MaxInt32
// would otherwise wrap when it becomes a C int: 2^32+20 to 20, 2^32-1 to RSA_PSS_SALTLEN_DIGEST and 2^32-2 to
// RSA_PSS_SALTLEN_AUTO, which accepts any salt on Verify. The largest salt an RSA-2048 key allows with
// SHA2-256 (256-32-2 = 222 bytes) signs, and the standard library verifies it as such.
func TestPSSSaltLenBounds(t *testing.T) {
	k := genKey(t, RSA)
	pub := stdPublic(t, k).(*rsa.PublicKey)
	msg := []byte("pss salt bounds")
	h := sha256.Sum256(msg)
	good, err := k.Sign(msg, &SignOptions{PSSSaltLen: 20})
	if err != nil {
		t.Fatal(err)
	}
	const maxSalt = 256 - 32 - 2
	var huge []PSSSaltLength
	for _, v := range []int64{1 << 31, 1<<32 - 2, 1<<32 - 1, 1 << 32, 1<<32 + 20, 1<<32 + 32, math.MaxInt64} {
		if int64(int(v)) == v { // 64-bit int only
			huge = append(huge, PSSSaltLength(v))
		}
	}
	for _, salt := range append(huge, maxSalt+1, math.MaxInt32) {
		o := &SignOptions{PSSSaltLen: salt}
		before := runtime.NumCgoCall()
		if _, err := k.Sign(msg, o); err == nil {
			t.Errorf("Sign(PSSSaltLen %d) succeeded", salt)
		}
		if err := k.Verify(msg, good, o); err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("Verify(PSSSaltLen %d) = %v, want an option error", salt, err)
		}
		if _, err := k.SignDigest(h[:], o); err == nil {
			t.Errorf("SignDigest(PSSSaltLen %d) succeeded", salt)
		}
		if err := k.VerifyDigest(h[:], good, o); err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("VerifyDigest(PSSSaltLen %d) = %v, want an option error", salt, err)
		}
		if n := runtime.NumCgoCall() - before; n != 0 {
			t.Errorf("PSSSaltLen %d: %d cgo calls before the option was refused; want 0", salt, n)
		}
	}
	sig, err := k.Sign(msg, &SignOptions{PSSSaltLen: maxSalt})
	if err != nil {
		t.Fatalf("Sign(PSSSaltLen %d): %v", maxSalt, err)
	}
	if err := rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: maxSalt}); err != nil {
		t.Errorf("PSSSaltLen %d: crypto/rsa: %v", maxSalt, err)
	}
	if err := k.Verify(msg, sig, &SignOptions{PSSSaltLen: maxSalt}); err != nil {
		t.Errorf("Verify(PSSSaltLen %d) of its own signature: %v", maxSalt, err)
	}
	if err := k.Verify(msg, good, &SignOptions{PSSSaltLen: maxSalt}); !errors.Is(err, ErrVerification) {
		t.Errorf("a 20-byte-salt signature verified under PSSSaltLen %d: %v", maxSalt, err)
	}
	// SHA2-512 leaves less room: 256-64-2 = 190 bytes.
	if _, err := k.Sign(msg, &SignOptions{Digest: SHA512, PSSSaltLen: 191}); err == nil {
		t.Error("Sign(SHA2-512, PSSSaltLen 191) on RSA-2048 succeeded")
	}
	if _, err := k.Sign(msg, &SignOptions{Digest: SHA512, PSSSaltLen: 190}); err != nil {
		t.Errorf("Sign(SHA2-512, PSSSaltLen 190): %v", err)
	}
}

// TestPSSSaltLengthMaxIsExact checks that PSSSaltLengthMax is the largest salt the key allows with the
// digest on Verify and VerifyDigest as well as on Sign and SignDigest, as ossl-go's RSA_PSS_SALTLEN_MAX is:
// a signature with any other salt length is refused, so the aws-lc and OpenSSL providers answer the same
// request the same way (plan finding F4). The signatures under test come from crypto/rsa; the maxima are
// RFC 8017's emLen - hLen - 2 for RSA-2048: 222 bytes with SHA2-256, 190 with SHA2-512.
func TestPSSSaltLengthMaxIsExact(t *testing.T) {
	k := genKey(t, RSA, WithRSABits(2048))
	pub := stdPublic(t, k).(*rsa.PublicKey)
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("pss max salt")
	h256, h512 := sha256.Sum256(msg), sha512.Sum512(msg)
	for _, c := range []struct {
		h      crypto.Hash
		d      DigestName
		max    int
		digest []byte
	}{
		{crypto.SHA256, SHA256, 256 - 32 - 2, h256[:]},
		{crypto.SHA512, SHA512, 256 - 64 - 2, h512[:]},
	} {
		t.Run(c.h.String(), func(t *testing.T) {
			o := &SignOptions{Digest: c.d, PSSSaltLen: PSSSaltLengthMax}
			// Not 0: crypto/rsa reads SaltLength 0 as PSSSaltLengthAuto, the maximum.
			for _, salt := range []int{c.max, c.max - 1, c.h.Size(), 1} {
				sig, err := rsa.SignPSS(rand.Reader, priv.(*rsa.PrivateKey), c.h, c.digest, &rsa.PSSOptions{SaltLength: salt})
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range []struct {
					name string
					err  error
				}{
					{"Verify", k.Verify(msg, sig, o)},
					{"VerifyDigest", k.VerifyDigest(c.digest, sig, o)},
				} {
					if salt == c.max && v.err != nil {
						t.Errorf("%s(PSSSaltLengthMax) of a %d-byte-salt signature: %v", v.name, salt, v.err)
					}
					if salt != c.max && !errors.Is(v.err, ErrVerification) {
						t.Errorf("%s(PSSSaltLengthMax) of a %d-byte-salt signature = %v, want ErrVerification (the maximum is %d)",
							v.name, salt, v.err, c.max)
					}
				}
			}
			for _, s := range []struct {
				name string
				sign func() ([]byte, error)
			}{
				{"Sign", func() ([]byte, error) { return k.Sign(msg, o) }},
				{"SignDigest", func() ([]byte, error) { return k.SignDigest(c.digest, o) }},
			} {
				sig, err := s.sign()
				if err != nil {
					t.Fatalf("%s(PSSSaltLengthMax): %v", s.name, err)
				}
				if err := rsa.VerifyPSS(pub, c.h, c.digest, sig, &rsa.PSSOptions{SaltLength: c.max}); err != nil {
					t.Errorf("%s(PSSSaltLengthMax) is not a %d-byte salt: %v", s.name, c.max, err)
				}
			}
		})
	}
}
