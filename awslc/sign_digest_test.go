//go:build cgo

package awslc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"runtime"
	"strings"
	"testing"
)

func bigInt(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

// fixedWidth writes v as a big-endian integer of n bytes.
func fixedWidth(v *big.Int, n int) []byte { return v.FillBytes(make([]byte, n)) }

// TestSignDigestNoDoubleHashEd25519 is ossl-go's test of the same name: an Ed25519ph SignDigest over
// SHA-512(msg) verifies as Ed25519ph over msg, both in awslc and with the standard library's crypto/ed25519
// (Options{Hash: crypto.SHA512}), and the other way round; a digest hashed twice does not (F-15).
func TestSignDigestNoDoubleHashEd25519(t *testing.T) {
	k := genKey(t, Ed25519)
	msg := []byte("a message hashed once, by the caller")
	digest := sha512.Sum512(msg)
	ph := &SignOptions{Prehash: true}

	viaDigest, err := k.SignDigest(digest[:], ph)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	if err := k.Verify(msg, viaDigest, ph); err != nil {
		t.Errorf("a SignDigest signature did not verify via the message-based Prehash Verify: %v", err)
	}
	pub := stdPublic(t, k).(ed25519.PublicKey)
	if err := ed25519.VerifyWithOptions(pub, digest[:], viaDigest, &ed25519.Options{Hash: crypto.SHA512}); err != nil {
		t.Errorf("crypto/ed25519 (Ed25519ph) rejects SignDigest's signature: %v", err)
	}

	viaMessage, err := k.Sign(msg, ph)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := k.VerifyDigest(digest[:], viaMessage, ph); err != nil {
		t.Errorf("a Sign(Prehash) signature did not verify via VerifyDigest: %v", err)
	}

	// Negative control: the digest fed to the message-based Prehash path is hashed a second time and must
	// not verify against the real message. If it does, Sign and SignDigest are no longer different and the
	// rest of this test proves nothing.
	doubleHashed, err := k.Sign(digest[:], ph)
	if err != nil {
		t.Fatalf("Sign(digest as message, Prehash): %v", err)
	}
	if err := k.Verify(msg, doubleHashed, ph); err == nil {
		t.Fatal("a signature over SHA-512(digest) verified against the original message; " +
			"Sign and SignDigest are no longer distinguishable and this test is vacuous")
	}
	if err := ed25519.VerifyWithOptions(pub, digest[:], doubleHashed, &ed25519.Options{Hash: crypto.SHA512}); err == nil {
		t.Fatal("crypto/ed25519 accepted a double-hashed signature")
	}
}

// TestSignDigestInteroperatesWithSign is ossl-go's test of the same name, with the same four subtests: a
// SignDigest signature over SHA-256(msg) verifies with Verify(msg), and a Sign(msg) signature verifies with
// VerifyDigest (R25).
func TestSignDigestInteroperatesWithSign(t *testing.T) {
	msg := []byte("interoperability probe")
	digest := sha256.Sum256(msg)
	both := func(t *testing.T, k *Key, opts *SignOptions) {
		viaDigest, err := k.SignDigest(digest[:], opts)
		if err != nil {
			t.Fatalf("SignDigest: %v", err)
		}
		if err := k.Verify(msg, viaDigest, opts); err != nil {
			t.Errorf("SignDigest signature did not verify via message-based Verify: %v", err)
		}
		if err := k.VerifyDigest(digest[:], viaDigest, opts); err != nil {
			t.Errorf("SignDigest signature did not verify via VerifyDigest: %v", err)
		}
		viaMessage, err := k.Sign(msg, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.VerifyDigest(digest[:], viaMessage, opts); err != nil {
			t.Errorf("Sign signature did not verify via VerifyDigest: %v", err)
		}
	}
	t.Run("RSA-PSS", func(t *testing.T) { both(t, genKey(t, RSA, WithRSABits(2048)), nil) })
	t.Run("RSA-PKCS1v15", func(t *testing.T) {
		both(t, genKey(t, RSA, WithRSABits(2048)), &SignOptions{Padding: RSAPKCS1v15})
	})
	t.Run("EC", func(t *testing.T) { both(t, genKey(t, EC, WithGroup(P256)), nil) })
	t.Run("EC P1363", func(t *testing.T) {
		both(t, genKey(t, EC, WithGroup(P256)), &SignOptions{Format: SignatureP1363})
	})
}

// TestSignDigestVerifiesWithStdlib checks digest signatures against the standard library (R25, D-13), for
// RSA-PSS and RSA PKCS#1 v1.5 2048 with SHA-256, SHA-384 and SHA-512, and ECDSA P-256/SHA-256,
// P-384/SHA-384 and P-521/SHA-512 in DER and P1363 form. For each row d is the digest of a fixed message:
//   - awslc's SignDigest(d) verifies with the standard library over d under the row's hash;
//   - a standard-library signature over d verifies with awslc's VerifyDigest(d), and with d changed in one
//     byte returns ErrVerification;
//   - for RSA, awslc's signature does not verify over the row's hash of d (what a SignDigest that hashes
//     again would sign). The SHA-384 and SHA-512 rows also fail if SignDigest ignores the digest name.
func TestSignDigestVerifiesWithStdlib(t *testing.T) {
	msg := []byte("signed by digest")
	sum := func(h crypto.Hash, b []byte) []byte {
		x := h.New()
		x.Write(b)
		return x.Sum(nil)
	}
	names := map[crypto.Hash]DigestName{crypto.SHA256: SHA256, crypto.SHA384: SHA384, crypto.SHA512: SHA512}

	rsaKey := genKey(t, RSA, WithRSABits(2048))
	rsaPub := stdPublic(t, rsaKey).(*rsa.PublicKey)
	rsaPriv := func() *rsa.PrivateKey {
		der, err := rsaKey.MarshalPKCS8()
		if err != nil {
			t.Fatal(err)
		}
		k, err := x509ParsePKCS8(der)
		if err != nil {
			t.Fatal(err)
		}
		return k.(*rsa.PrivateKey)
	}()
	pssOpts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}

	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		d := sum(h, msg)
		for _, pss := range []bool{true, false} {
			name := "RSA-PKCS1v15/" + h.String()
			opts := &SignOptions{Digest: names[h], Padding: RSAPKCS1v15}
			verify := func(digest, sig []byte) error { return rsa.VerifyPKCS1v15(rsaPub, h, digest, sig) }
			stdSign := func(digest []byte) ([]byte, error) { return rsa.SignPKCS1v15(rand.Reader, rsaPriv, h, digest) }
			if pss {
				name = "RSA-PSS/" + h.String()
				opts = &SignOptions{Digest: names[h]}
				verify = func(digest, sig []byte) error { return rsa.VerifyPSS(rsaPub, h, digest, sig, pssOpts) }
				// The salt as long as the hash: what {Digest: h} verifies (crypto/rsa with nil options uses the largest).
				stdSign = func(digest []byte) ([]byte, error) {
					return rsa.SignPSS(rand.Reader, rsaPriv, h, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
				}
			}
			t.Run(name, func(t *testing.T) {
				sig, err := rsaKey.SignDigest(d, opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := verify(d, sig); err != nil {
					t.Errorf("the standard library rejects awslc's SignDigest over the %s digest: %v", h, err)
				}
				if err := verify(sum(h, d), sig); err == nil {
					t.Errorf("awslc's signature verifies over %s(d): SignDigest hashed the digest again", h)
				}
				ssig, err := stdSign(d)
				if err != nil {
					t.Fatal(err)
				}
				if err := rsaKey.VerifyDigest(d, ssig, opts); err != nil {
					t.Errorf("awslc rejects the standard library's signature: %v", err)
				}
				bad := bytes.Clone(d)
				bad[0] ^= 1
				if err := rsaKey.VerifyDigest(bad, ssig, opts); !errors.Is(err, ErrVerification) {
					t.Errorf("VerifyDigest over a changed digest = %v, want ErrVerification", err)
				}
			})
		}
	}

	for _, c := range []struct {
		curve Curve
		h     crypto.Hash
		coord int
	}{{P256, crypto.SHA256, 32}, {P384, crypto.SHA384, 48}, {P521, crypto.SHA512, 66}} {
		k := genKey(t, EC, WithGroup(c.curve))
		pub := stdPublic(t, k).(*ecdsa.PublicKey)
		der, err := k.MarshalPKCS8()
		if err != nil {
			t.Fatal(err)
		}
		sk, err := x509ParsePKCS8(der)
		if err != nil {
			t.Fatal(err)
		}
		priv := sk.(*ecdsa.PrivateKey)
		d := sum(c.h, msg)
		for _, p1363 := range []bool{false, true} {
			name := c.curve.String() + "/" + c.h.String() + "/DER"
			opts := &SignOptions{Digest: names[c.h]}
			if p1363 {
				name = c.curve.String() + "/" + c.h.String() + "/P1363"
				opts.Format = SignatureP1363
			}
			t.Run(name, func(t *testing.T) {
				sig, err := k.SignDigest(d, opts)
				if err != nil {
					t.Fatal(err)
				}
				var ok bool
				if p1363 {
					ok = len(sig) == 2*c.coord && ecdsa.Verify(pub, d, bigInt(sig[:c.coord]), bigInt(sig[c.coord:]))
				} else {
					ok = ecdsa.VerifyASN1(pub, d, sig)
				}
				if !ok {
					t.Error("the standard library rejects awslc's SignDigest")
				}
				var ssig []byte
				if p1363 {
					r, s, err := ecdsa.Sign(rand.Reader, priv, d)
					if err != nil {
						t.Fatal(err)
					}
					ssig = append(fixedWidth(r, c.coord), fixedWidth(s, c.coord)...)
				} else if ssig, err = ecdsa.SignASN1(rand.Reader, priv, d); err != nil {
					t.Fatal(err)
				}
				if err := k.VerifyDigest(d, ssig, opts); err != nil {
					t.Errorf("awslc rejects the standard library's signature: %v", err)
				}
				bad := bytes.Clone(d)
				bad[0] ^= 1
				if err := k.VerifyDigest(bad, ssig, opts); !errors.Is(err, ErrVerification) {
					t.Errorf("VerifyDigest over a changed digest = %v, want ErrVerification", err)
				}
			})
		}
	}
}

// TestSignDigestRejectsWrongLength is ossl-go's test of the same name: a 31-byte digest on an EC P-256 key
// (default SHA-256) and a 63-byte prehash for Ed25519ph are errors, refused in Go: runtime.NumCgoCall does
// not change (R13). It adds a SHA-384-length digest named as SHA-256 on RSA.
func TestSignDigestRejectsWrongLength(t *testing.T) {
	ec := genKey(t, EC, WithGroup(P256))
	ed := genKey(t, Ed25519)
	rsaKey := genKey(t, RSA)
	for _, c := range []struct {
		name string
		k    *Key
		d    []byte
		opts *SignOptions
	}{
		{"31-byte digest against SHA2-256 on P-256", ec, make([]byte, 31), nil},
		{"63-byte prehash for Ed25519ph", ed, make([]byte, 63), &SignOptions{Prehash: true}},
		{"48-byte digest named SHA2-256 on RSA", rsaKey, make([]byte, 48), &SignOptions{Digest: SHA256}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := runtime.NumCgoCall()
			if _, err := c.k.SignDigest(c.d, c.opts); err == nil {
				t.Error("SignDigest accepted the wrong length")
			}
			if err := c.k.VerifyDigest(c.d, []byte("sig"), c.opts); err == nil || errors.Is(err, ErrVerification) {
				t.Errorf("VerifyDigest = %v, want a length error", err)
			}
			if n := runtime.NumCgoCall() - before; n != 0 {
				t.Errorf("%d cgo calls, want 0", n)
			}
		})
	}
}

// TestVerifyDigestRejectsWrongDigest is ossl-go's test of the same name: an EC P-256 SignDigest signature
// over SHA-256("real message") checked against SHA-256("different message") returns ErrVerification (R15).
func TestVerifyDigestRejectsWrongDigest(t *testing.T) {
	k := genKey(t, EC, WithGroup(P256))
	digest := sha256.Sum256([]byte("real message"))
	sig, err := k.SignDigest(digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("different message"))
	if err := k.VerifyDigest(other[:], sig, nil); !errors.Is(err, ErrVerification) {
		t.Errorf("VerifyDigest accepted a signature against a different digest: %v", err)
	}
}

// TestSignDigestRejectsMLDSA: SignDigest and VerifyDigest on ML-DSA-44/65/87 keys, and on an Ed25519 key
// without Prehash, return ErrUnavailable and no signature, before any cgo call (R25, D-13).
func TestSignDigestRejectsMLDSA(t *testing.T) {
	d := make([]byte, 64)
	for _, c := range []struct {
		name string
		k    *Key
	}{
		{"ML-DSA-44", genKey(t, MLDSA44)}, {"ML-DSA-65", genKey(t, MLDSA65)}, {"ML-DSA-87", genKey(t, MLDSA87)},
		{"pure Ed25519", genKey(t, Ed25519)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, opts := range []*SignOptions{nil, {}, {Context: []byte("c")}} {
				before := runtime.NumCgoCall()
				sig, err := c.k.SignDigest(d, opts)
				verr := c.k.VerifyDigest(d, make([]byte, 64), opts)
				if n := runtime.NumCgoCall() - before; n != 0 {
					t.Errorf("%d cgo calls, want 0", n)
				}
				if sig != nil || !errors.Is(err, ErrUnavailable) {
					t.Errorf("SignDigest(%+v) = %x, %v; want no signature and ErrUnavailable", opts, sig, err)
				}
				if !errors.Is(verr, ErrUnavailable) {
					t.Errorf("VerifyDigest(%+v) = %v, want ErrUnavailable", opts, verr)
				}
			}
		})
	}
}

// TestDigestShimRejectsMLDSAKeyInC calls the digest-sign and digest-verify shims directly through a test
// hook, past Go's R25 check, with ML-DSA-44/65/87 and pure Ed25519 keys and a 64-byte input: each returns an
// error, outlen 0 and an output buffer still all zero (R27). It also reads shim.c and fails if EVP_PKEY_sign
// or EVP_PKEY_verify is called in any function but those two shims.
func TestDigestShimRejectsMLDSAKeyInC(t *testing.T) {
	d := bytes.Repeat([]byte{0x5a}, 64)
	for _, c := range []struct {
		name string
		k    *Key
	}{
		{"ML-DSA-44", genKey(t, MLDSA44)}, {"ML-DSA-65", genKey(t, MLDSA65)}, {"ML-DSA-87", genKey(t, MLDSA87)},
		{"pure Ed25519", genKey(t, Ed25519)},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, verify := range []bool{false, true} {
				rc, outlen, out := testDigestShim(c.k, verify, d)
				if rc == testRcOK || rc == testRcVerifyFail {
					t.Errorf("verify=%v: the shim returned rc %d, want AWSLC_FAIL", verify, rc)
				}
				if outlen != 0 {
					t.Errorf("verify=%v: outlen %d, want 0", verify, outlen)
				}
				if !bytes.Equal(out, make([]byte, len(out))) {
					t.Errorf("verify=%v: the shim wrote to the output buffer", verify)
				}
			}
		})
	}
	// Control: the same hook with an EC key and a SHA-512-length digest signs.
	ec := genKey(t, EC, WithGroup(P521))
	if rc, outlen, _ := testDigestShim(ec, false, d); rc != testRcOK || outlen == 0 {
		t.Errorf("control: the digest-sign shim on a P-521 key = rc %d, outlen %d; the hook proves nothing", rc, outlen)
	}

	callers := shimCallers(t, "shim.c", []string{"EVP_PKEY_sign(", "EVP_PKEY_verify("})
	for fn := range callers {
		if fn != "awslc_sign_digest" && fn != "awslc_verify_digest" {
			t.Errorf("shim.c: %s calls EVP_PKEY_sign or EVP_PKEY_verify; only the two digest shims may (R27)", fn)
		}
	}
	if !callers["awslc_sign_digest"] || !callers["awslc_verify_digest"] {
		t.Errorf("shim.c: the digest shims do not call EVP_PKEY_sign/EVP_PKEY_verify (%v): the scan is broken", callers)
	}
}

// shimCallers returns the C functions of file whose bodies contain any of calls. A function starts at a
// line that begins with a type at column 0 and ends with "{"; its body ends at a "}" at column 0.
func shimCallers(t *testing.T, file string, calls []string) map[string]bool {
	t.Helper()
	src, err := readFile(file)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	fn := ""
	for _, line := range strings.Split(src, "\n") {
		if fn == "" && len(line) > 0 && line[0] != ' ' && line[0] != '/' && line[0] != '#' && strings.Contains(line, "(") {
			name := line[:strings.Index(line, "(")]
			if i := strings.LastIndexAny(name, " *"); i >= 0 {
				name = name[i+1:]
			}
			if strings.HasSuffix(strings.TrimSpace(line), "{") || !strings.HasSuffix(strings.TrimSpace(line), ";") {
				fn = name
			}
			continue
		}
		if line == "}" {
			fn = ""
			continue
		}
		if fn == "" {
			continue
		}
		code := line
		if i := strings.Index(code, "//"); i >= 0 {
			code = code[:i]
		}
		for _, c := range calls {
			if strings.Contains(code, c) {
				found[fn] = true
			}
		}
	}
	return found
}
