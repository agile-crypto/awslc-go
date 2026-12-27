//go:build cgo && awslc_fips

package awslc

// The FIPS-only tests of E1-5 step 2 (R11, D-12, D-13, F-10, F-56, F-57). They need the module's service
// indicator, which the default flavour does not have, so they live in this file and the default flavour does
// not compile it (scripts/ci.sh lists them as FIPS-only). Every counter assertion compares the two reads of
// one bracket, never a read with a fixed number: the counter's starting value differs from run to run (F-66).

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"runtime"
	"testing"
)

// strictContext returns a RequireApproved context, closed when the test ends.
func strictContext(t *testing.T) *Context {
	t.Helper()
	c, err := NewContext(RequireApproved)
	if err != nil {
		t.Fatalf("NewContext(RequireApproved): %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestStrictContextRefusesAndWipes checks R11 on a service the module does not approve: AES-GCM sealing with
// a caller nonce (F-10). Under RequireApproved, Seal returns ErrNotApproved and the bytes it wrote into dst's
// spare capacity are all zero; under General the same Seal succeeds. The AEAD keeps its context's policy
// after the context is closed (R4), and Open, which the module approves, still works.
func TestStrictContextRefusesAndWipes(t *testing.T) {
	strict := strictContext(t)
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce := make([]byte, 12)
	pt := []byte("a caller-nonce AES-GCM seal the module does not approve")

	general, err := Default.NewAEAD(AES256GCM, key)
	if err != nil {
		t.Fatal(err)
	}
	defer general.Close()
	ct, err := general.SealErr(nil, nonce, pt, nil)
	if err != nil {
		t.Fatalf("General Seal: %v", err)
	}

	a, err := strict.NewAEAD(AES256GCM, key)
	if err != nil {
		t.Fatalf("strict NewAEAD (object setup, passthrough): %v", err)
	}
	defer a.Close()
	if err := strict.Close(); err != nil {
		t.Fatal(err)
	}
	dst := bytes.Repeat([]byte{0xa5}, 128)[:0]
	out, err := a.SealErr(dst, nonce, pt, nil)
	if !errors.Is(err, ErrNotApproved) || out != nil {
		t.Fatalf("strict Seal = %d bytes, %v; want ErrNotApproved", len(out), err)
	}
	if spare := dst[:len(pt)+16]; !allZero(spare) {
		t.Errorf("strict Seal left %x in dst's spare capacity, want all zero", spare)
	}
	t.Logf("R11: strict AES-256-GCM Seal with a caller nonce: %v; the %d bytes it wrote are zero", err, len(pt)+16)

	got, err := a.Open(nil, nonce, ct, nil)
	if err != nil || !bytes.Equal(got, pt) {
		t.Errorf("strict Open (approved) = %q, %v", got, err)
	}
}

// TestSealRandomApproved checks the approved AES-GCM encryption path (F-10, Q-3): for AES-128 and AES-256 in
// a RequireApproved context, SealRandom succeeds, which under that policy means the indicator approved it, and
// writes ciphertext || 16-byte tag || 12-byte nonce. An ordinary AES-GCM AEAD with the same key opens it with
// that nonce, in the same strict context, and the random-nonce AEAD opens it too.
func TestSealRandomApproved(t *testing.T) {
	strict := strictContext(t)
	for _, c := range []struct {
		name CipherName
		key  int
	}{{AES128GCM, 16}, {AES256GCM, 32}} {
		key := bytes.Repeat([]byte{0x17}, c.key)
		pt := []byte("sealed with the module's own nonce")
		aad := []byte("aad")
		r, err := strict.NewAEADRandomNonce(c.name, key)
		if err != nil {
			t.Fatalf("%v: NewAEADRandomNonce: %v", c.name, err)
		}
		out, err := r.SealRandom(nil, pt, aad)
		if err != nil {
			t.Fatalf("%v: strict SealRandom = %v; want it approved", c.name, err)
		}
		if len(out) != len(pt)+16+12 {
			t.Fatalf("%v: SealRandom = %d bytes, want %d", c.name, len(out), len(pt)+28)
		}
		ctTag, nonce := out[:len(out)-12], out[len(out)-12:]
		g, err := strict.NewAEAD(c.name, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := g.Open(nil, nonce, ctTag, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Errorf("%v: Open(ct||tag) with the split-off nonce = %q, %v", c.name, got, err)
		}
		got, err = r.Open(nil, nil, out, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Errorf("%v: random-nonce Open = %q, %v", c.name, got, err)
		}
		if _, err := g.SealErr(nil, nonce, pt, aad); !errors.Is(err, ErrNotApproved) {
			t.Errorf("%v: strict caller-nonce Seal = %v, want ErrNotApproved (the contrast)", c.name, err)
		}
		t.Logf("F-10: %v SealRandom approved under RequireApproved: %d bytes = ct %d || tag 16 || nonce 12", c.name, len(out), len(pt))
		g.Close()
		r.Close()
	}
}

// counterDelta runs f on the calling OS thread and returns the indicator counter before and after it.
func counterDelta(f func() error) (before, after uint64, err error) {
	before = testIndicatorCounter()
	err = f()
	after = testIndicatorCounter()
	return before, after, err
}

// checkSameThread fails the test when a counterDelta's after read is below its before read. The counter is
// the thread's own and only grows, so a smaller after read means the two reads ran on different threads and
// the printed delta is not a measurement. It compares the two reads only, never a fixed value (F-66).
func checkSameThread(t *testing.T, what string, before, after uint64) {
	t.Helper()
	if after < before {
		t.Errorf("%s: counter read %d before and %d after: the two reads ran on different OS threads", what, before, after)
	}
}

// TestStrictKeyEncodingPassesThrough checks D-12 from the binding: in a RequireApproved context the key
// encodings pass through. For an RSA-2048, an EC P-256, an Ed25519 and an ML-DSA-65 key generated in that
// context, MarshalPKCS8, MarshalSPKI, MarshalSEC1 (EC) and the raw public key (Ed25519, ML-DSA) succeed;
// each output parses back, the parsed private key signs a message the original verifies, and Type and Bits
// work. For each call it prints the counter before and after and their difference, which re-checks F-56
// (parse of Ed25519 and ML-DSA moves the counter; every other call leaves it). It asserts no counter value.
func TestStrictKeyEncodingPassesThrough(t *testing.T) {
	strict := strictContext(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	msg := []byte("D-12: parse, marshal and export pass through")
	for _, c := range []struct {
		name string
		alg  KeyAlgorithm
		opts []KeyOption
	}{
		{"RSA-2048", RSA, []KeyOption{WithRSABits(2048)}},
		{"EC P-256", EC, []KeyOption{WithGroup(P256)}},
		{"Ed25519", Ed25519, nil},
		{"ML-DSA-65", MLDSA65, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			// t.Run runs this in a new goroutine, which the parent's LockOSThread does not cover: lock
			// here, or the two reads of one counterDelta may come from two threads (seen on arm64 CI).
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var k *Key
			b, a, err := counterDelta(func() (err error) { k, err = strict.GenerateKey(c.alg, c.opts...); return err })
			if err != nil {
				t.Fatalf("strict GenerateKey: %v", err)
			}
			defer k.Close()
			checkSameThread(t, c.name+" GenerateKey", b, a)
			t.Logf("F-56 %s GenerateKey: before %d after %d delta %d", c.name, b, a, a-b)
			type enc struct {
				name    string
				marshal func() ([]byte, error)
				parse   func([]byte) (*Key, error)
				private bool
			}
			encs := []enc{
				{"MarshalPKCS8", k.MarshalPKCS8, strict.ParsePKCS8PrivateKey, true},
				{"MarshalSPKI", k.MarshalSPKI, strict.ParseSPKIPublicKey, false},
			}
			switch c.alg {
			case EC:
				encs = append(encs, enc{"MarshalSEC1", k.MarshalSEC1, strict.ParseSEC1PrivateKey, true})
			case Ed25519, MLDSA65:
				encs = append(encs, enc{"MarshalRawPublicKey", k.MarshalRawPublicKey,
					func(raw []byte) (*Key, error) { return strict.ParseRawPublicKey(c.alg, raw) }, false})
			}
			for _, e := range encs {
				var der []byte
				b, a, err := counterDelta(func() (err error) { der, err = e.marshal(); return err })
				if err != nil {
					t.Fatalf("strict %s: %v", e.name, err)
				}
				checkSameThread(t, c.name+" "+e.name, b, a)
				t.Logf("F-56 %s %s: before %d after %d delta %d", c.name, e.name, b, a, a-b)
				var p *Key
				b, a, err = counterDelta(func() (err error) { p, err = e.parse(der); return err })
				if err != nil {
					t.Fatalf("strict parse of %s output: %v", e.name, err)
				}
				checkSameThread(t, c.name+" parse("+e.name+")", b, a)
				t.Logf("F-56 %s parse(%s): before %d after %d delta %d", c.name, e.name, b, a, a-b)
				if typ, err := p.Type(); err != nil || typ != c.alg {
					t.Errorf("%s: parsed Type() = %v, %v", e.name, typ, err)
				}
				if bits, err := p.Bits(); err != nil || bits <= 0 {
					t.Errorf("%s: parsed Bits() = %d, %v", e.name, bits, err)
				}
				if e.private {
					sig, err := p.Sign(msg, nil)
					if err != nil {
						t.Fatalf("%s: the parsed key's strict Sign: %v", e.name, err)
					}
					if err := k.Verify(msg, sig, nil); err != nil {
						t.Errorf("%s: the original key does not verify the parsed key's signature: %v", e.name, err)
					}
				} else {
					sig, err := k.Sign(msg, nil)
					if err != nil {
						t.Fatal(err)
					}
					if err := p.Verify(msg, sig, nil); err != nil {
						t.Errorf("%s: the parsed public key does not verify: %v", e.name, err)
					}
				}
				p.Close()
			}
		})
	}
}

// TestStrictBracketExcludesKeyParse checks R11's bracket rule (D-12, F-56, F-66). Ed25519 and ML-DSA-65 keys
// parsed from PKCS#8 in a RequireApproved context sign, and the sign shim's own bracket moved the counter by
// exactly 1: the parse that moves it ran before the bracket. Through test shims on the same bracket helper,
// an Ed25519 PKCS#8 parse followed by MD5 in the bracket reports not approved (and SHA-256 approved, the
// control), and an ML-DSA-65 seed parse inside a bracket moves the counter by more than 1 and reports not
// approved without aborting. Every assertion compares the two reads of one bracket.
func TestStrictBracketExcludesKeyParse(t *testing.T) {
	strict := strictContext(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	msg := []byte("R11: the parse stays outside the bracket")

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	mldsaSeed := fixture(t, "mldsa/mldsa65-seed-only.der")
	for _, c := range []struct {
		name string
		der  []byte
	}{{"Ed25519", edPKCS8}, {"ML-DSA-65 (seed)", mldsaSeed}} {
		b, a, err := counterDelta(func() error {
			k, err := strict.ParsePKCS8PrivateKey(c.der)
			if err == nil {
				k.Close()
			}
			return err
		})
		if err != nil {
			t.Fatalf("%s: strict ParsePKCS8PrivateKey: %v", c.name, err)
		}
		checkSameThread(t, c.name+" ParsePKCS8PrivateKey alone", b, a)
		t.Logf("F-56 %s ParsePKCS8PrivateKey alone (passthrough, no bracket): before %d after %d delta %d", c.name, b, a, a-b)
		k, err := strict.ParsePKCS8PrivateKey(c.der)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := k.Sign(msg, nil)
		if err != nil {
			t.Fatalf("%s: strict Sign of a parsed key = %v; want it approved", c.name, err)
		}
		before, after := testLastBracket()
		t.Logf("R11 %s Sign: its bracket read before %d after %d, moved %d", c.name, before, after, after-before)
		if after != before+1 {
			t.Errorf("%s: the sign shim's bracket moved the counter from %d to %d, want exactly one", c.name, before, after)
		}
		if err := k.Verify(msg, sig, nil); err != nil {
			t.Error(err)
		}
		k.Close()
	}

	for _, c := range []struct {
		name     string
		digest   int
		approved bool
	}{{"MD5", testDigestMD5, false}, {"SHA-256", testDigestSHA256, true}} {
		approved, before, after, err := testParseThenDigestBracket(edPKCS8, c.digest)
		if err != nil {
			t.Fatalf("Ed25519 parse then %s: %v", c.name, err)
		}
		t.Logf("R11 Ed25519 PKCS#8 parse before the bracket, then %s in it: before %d after %d moved %d, approved %v",
			c.name, before, after, after-before, approved)
		if approved != c.approved {
			t.Errorf("Ed25519 parse then %s: approved = %v, want %v", c.name, approved, c.approved)
		}
		if approved != (after == before+1) {
			t.Errorf("approved = %v but the bracket moved %d", approved, after-before)
		}
	}

	approved, before, after, err := testParseInBracket(mldsaSeed)
	if err != nil {
		t.Fatalf("ML-DSA-65 seed parse in a bracket: %v", err)
	}
	t.Logf("R11 ML-DSA-65 seed parse inside a bracket: before %d after %d moved %d, approved %v (no abort)",
		before, after, after-before, approved)
	if approved || after <= before+1 {
		t.Errorf("ML-DSA-65 seed parse in a bracket: moved %d, approved %v; want a move above 1, not approved", after-before, approved)
	}
}

// TestStrictSignDigestNotApproved checks D-13 and R24 from the binding (F-57): in a RequireApproved context,
// SignDigest on a SHA-256 digest with ECDSA P-256, RSA-2048 PSS and RSA-2048 PKCS#1 v1.5 keys, on a SHA-384
// digest with P-384 and on a SHA-512 digest with P-521 returns ErrNotApproved, and the buffer it signed into
// is all zero; VerifyDigest of a valid signature returns ErrNotApproved; Sign over the message with the same
// key succeeds.
func TestStrictSignDigestNotApproved(t *testing.T) {
	strict := strictContext(t)
	msg := []byte("F-57: the module does not approve RSA or EC signatures over a caller's digest")
	for _, c := range []struct {
		name   string
		alg    KeyAlgorithm
		opts   []KeyOption
		digest DigestName
		sign   *SignOptions
	}{
		{"ECDSA P-256 SHA-256", EC, []KeyOption{WithGroup(P256)}, SHA256, &SignOptions{Digest: SHA256}},
		{"RSA-2048 PSS SHA-256", RSA, []KeyOption{WithRSABits(2048)}, SHA256, &SignOptions{Digest: SHA256, Padding: RSAPSS}},
		{"RSA-2048 PKCS#1 v1.5 SHA-256", RSA, []KeyOption{WithRSABits(2048)}, SHA256, &SignOptions{Digest: SHA256, Padding: RSAPKCS1v15}},
		{"ECDSA P-384 SHA-384", EC, []KeyOption{WithGroup(P384)}, SHA384, &SignOptions{Digest: SHA384}},
		{"ECDSA P-521 SHA-512", EC, []KeyOption{WithGroup(P521)}, SHA512, &SignOptions{Digest: SHA512}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, err := strict.GenerateKey(c.alg, c.opts...)
			if err != nil {
				t.Fatalf("strict GenerateKey: %v", err)
			}
			defer k.Close()
			dg, err := Digest(c.digest, msg)
			if err != nil {
				t.Fatal(err)
			}
			buf := bytes.Repeat([]byte{0xa5}, k.size)
			sig, err := k.signDigestInto(dg, c.sign, buf)
			if !errors.Is(err, ErrNotApproved) || sig != nil {
				t.Fatalf("strict SignDigest = %d bytes, %v; want ErrNotApproved", len(sig), err)
			}
			if !allZero(buf) {
				t.Errorf("strict SignDigest left %d non-zero bytes in its output buffer", len(buf)-bytes.Count(buf, []byte{0}))
			}
			if sig, err := k.SignDigest(dg, c.sign); !errors.Is(err, ErrNotApproved) || sig != nil {
				t.Errorf("strict SignDigest (API) = %d bytes, %v", len(sig), err)
			}
			// A valid digest signature from the same key under General, to verify under the strict policy.
			der, err := k.MarshalPKCS8()
			if err != nil {
				t.Fatal(err)
			}
			g, err := Default.ParsePKCS8PrivateKey(der)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			valid, err := g.SignDigest(dg, c.sign)
			if err != nil {
				t.Fatalf("General SignDigest: %v", err)
			}
			if err := g.VerifyDigest(dg, valid, c.sign); err != nil {
				t.Fatalf("General VerifyDigest: %v", err)
			}
			if err := k.VerifyDigest(dg, valid, c.sign); !errors.Is(err, ErrNotApproved) {
				t.Errorf("strict VerifyDigest = %v, want ErrNotApproved", err)
			}
			ms, err := k.Sign(msg, c.sign)
			if err != nil {
				t.Fatalf("strict Sign over the message = %v; want it approved", err)
			}
			if err := k.Verify(msg, ms, c.sign); err != nil {
				t.Errorf("strict Verify over the message = %v", err)
			}
			// The streaming Signer and Verifier hash the message in the module too (EVP_DigestSignFinal):
			// approved under the strict policy, as Sign is.
			s, err := NewSigner(k, c.sign)
			if err != nil {
				t.Fatal(err)
			}
			s.Write(msg)
			ss, err := s.Sign()
			s.Close()
			if err != nil {
				t.Fatalf("strict streaming Signer.Sign = %v; want it approved", err)
			}
			v, err := NewVerifier(k, c.sign)
			if err != nil {
				t.Fatal(err)
			}
			v.Write(msg)
			if err := v.Verify(ss); err != nil {
				t.Errorf("strict streaming Verifier.Verify = %v", err)
			}
			v.Close()
			t.Logf("F-57 %s: SignDigest %v, VerifyDigest %v, Sign over the message approved", c.name, ErrNotApproved, ErrNotApproved)
		})
	}
}

// TestStrictSignDigestEd25519phApproved checks the one digest signature the module approves (F-57, R24,
// D-13): in a RequireApproved context, SignDigest with Prehash on the SHA-512 digest of a message, with an
// empty and with a 12-byte context, returns a signature that crypto/ed25519 verifies as Ed25519ph over the
// message, and VerifyDigest accepts it. A 32-byte digest is refused.
func TestStrictSignDigestEd25519phApproved(t *testing.T) {
	strict := strictContext(t)
	k, err := strict.GenerateKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	pub, err := k.MarshalRawPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("F-57: Ed25519ph over a SHA-512 pre-hash is approved")
	dg := sha512.Sum512(msg)
	for _, ctx := range [][]byte{nil, []byte("twelve bytes")} {
		opts := &SignOptions{Prehash: true, Context: ctx}
		sig, err := k.SignDigest(dg[:], opts)
		if err != nil {
			t.Fatalf("strict Ed25519ph SignDigest (context %q) = %v; want it approved", ctx, err)
		}
		if err := ed25519.VerifyWithOptions(pub, dg[:], sig, &ed25519.Options{Hash: crypto.SHA512, Context: string(ctx)}); err != nil {
			t.Errorf("crypto/ed25519 does not verify the Ed25519ph signature (context %q): %v", ctx, err)
		}
		if err := k.VerifyDigest(dg[:], sig, opts); err != nil {
			t.Errorf("strict VerifyDigest (context %q) = %v", ctx, err)
		}
		t.Logf("F-57 Ed25519ph, %d-byte context: SignDigest approved under RequireApproved, verified by crypto/ed25519 and VerifyDigest", len(ctx))
	}
	short := sha256.Sum256(msg)
	if sig, err := k.SignDigest(short[:], &SignOptions{Prehash: true}); err == nil || sig != nil {
		t.Errorf("Ed25519ph SignDigest of a 32-byte digest = %d bytes, %v; want it refused", len(sig), err)
	}
}
