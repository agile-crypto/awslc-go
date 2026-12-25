//go:build cgo

package awslc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// encodingsDir holds the F-44 fixtures (RFC 8032 test 1 Ed25519 key, RFC 6979 A.2.5 P-256 key, in every form
// AWS-LC, OpenSSL 3.5 and ossl-go emit) and the ML-DSA fixtures OpenSSL 3.5 emits (mldsa/).
const encodingsDir = "../internal/testvectors/encodings"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(encodingsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// form is a length and the first 16 hex digits of the sha256, as the F-44 evidence lists them.
type form struct {
	n   int
	sha string
}

func formOf(b []byte) form {
	s := sha256.Sum256(b)
	return form{len(b), hex.EncodeToString(s[:8])}
}

// The re-marshalled forms of the F-44 evidence (parse-awslc.txt and parse-osslgo.txt).
var (
	edPKCS8      = form{48, "06ceb2d515aec734"}
	ecPKCS8      = form{138, "3c27788b490ee915"}
	ecSEC1       = form{121, "e5c7f4a3be5ddb93"}
	ecPKCS8NoPub = form{67, "a9477441220b6f36"}
	ecSEC1NoPub  = form{51, "7ede9b2074a4339a"}
)

// The RFC keys of the fixtures.
const (
	rfc8032Test1Seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rfc8032Test1Pub  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)

// TestParseEncodingForms parses each F-44 fixture with the awslc function for its structure and
// re-marshals it: PKCS#8 fixtures with ParsePKCS8PrivateKey, SEC1 fixtures with ParseSEC1PrivateKey, then
// MarshalPKCS8 and, for EC, MarshalSEC1. The expected lengths and sha256 prefixes are F-44's (R12, D-11).
// For every EC key it also checks F-55: MarshalSEC1 (EC_KEY_marshal_private_key with the key's own
// EC_KEY_get_enc_flags) gives the same bytes as i2d_PrivateKey.
func TestParseEncodingForms(t *testing.T) {
	accepted := []struct {
		file       string
		sec1       bool // parsed by ParseSEC1PrivateKey
		pkcs8, ec1 form
	}{
		// Ed25519 PKCS#8 v1 and v2 (with the public key): both re-marshal to v1.
		{"awslc-ed-pkcs8.der", false, edPKCS8, form{}},
		{"awslc-ed-i2d.der", false, edPKCS8, form{}},
		{"awslc-ed-pkcs8v2.der", false, edPKCS8, form{}},
		{"cli-ed-pkey.der", false, edPKCS8, form{}},
		{"openssl-ed-i2d.der", false, edPKCS8, form{}},
		{"openssl-ed-pkcs8.der", false, edPKCS8, form{}},
		{"osslgo-ed-pkcs8.der", false, edPKCS8, form{}},
		// EC PKCS#8 with publicKey, and SEC1 with the named curve and publicKey.
		{"awslc-ec-pkcs8.der", false, ecPKCS8, ecSEC1},
		{"openssl-ec-pkcs8.der", false, ecPKCS8, ecSEC1},
		{"osslgo-ec-pkcs8.der", false, ecPKCS8, ecSEC1},
		{"awslc-ec-sec1-f0.der", true, ecPKCS8, ecSEC1},
		{"awslc-ec-i2d.der", true, ecPKCS8, ecSEC1},
		{"cli-ec-ec.der", true, ecPKCS8, ecSEC1},
		{"cli-ec-pkey.der", true, ecPKCS8, ecSEC1},
		{"cli-ec-pkey-trad.der", true, ecPKCS8, ecSEC1},
		{"openssl-ec-i2d.der", true, ecPKCS8, ecSEC1},
		{"openssl-ec-sec1.der", true, ecPKCS8, ecSEC1},
		{"osslgo-ec-sec1.der", true, ecPKCS8, ecSEC1},
		// Without publicKey (OpenSSL include-public=0, openssl ec -no_public): re-marshalled without it.
		{"openssl-ec-pkcs8-nopub.der", false, ecPKCS8NoPub, ecSEC1NoPub},
		{"openssl-ec-sec1-nopub.der", true, ecPKCS8NoPub, ecSEC1NoPub},
		{"cli-ec-ec-nopub.der", true, ecPKCS8NoPub, ecSEC1NoPub},
		{"awslc-ec-sec1-f2.der", true, ecPKCS8NoPub, ecSEC1NoPub},
		// Explicit parameters (openssl ec -param_enc explicit, 364 bytes): re-marshalled with the named
		// curve (ossl-go: 381 and 364, a D-11 difference).
		{"cli-ec-ec-explicit.der", true, ecPKCS8, ecSEC1},
	}
	for _, c := range accepted {
		t.Run(c.file, func(t *testing.T) {
			parse, how := Default.ParsePKCS8PrivateKey, "ParsePKCS8PrivateKey"
			if c.sec1 {
				parse, how = Default.ParseSEC1PrivateKey, "ParseSEC1PrivateKey"
			}
			k, err := parse(fixture(t, c.file))
			if err != nil {
				t.Fatalf("%s: %v", how, err)
			}
			defer k.Close()
			p8, err := k.MarshalPKCS8()
			if err != nil {
				t.Fatalf("MarshalPKCS8: %v", err)
			}
			if got := formOf(p8); got != c.pkcs8 {
				t.Errorf("MarshalPKCS8 = %d bytes %s, want %d bytes %s", got.n, got.sha, c.pkcs8.n, c.pkcs8.sha)
			}
			typ, _ := k.Type()
			if c.ec1 == (form{}) {
				if typ != Ed25519 {
					t.Fatalf("Type() = %v, want Ed25519", typ)
				}
				seed, err := k.MarshalRawPrivateKey()
				if err != nil || hex.EncodeToString(seed) != rfc8032Test1Seed {
					t.Errorf("raw private key = %x, %v; want the RFC 8032 test 1 seed", seed, err)
				}
				pub, err := k.MarshalRawPublicKey()
				if err != nil || hex.EncodeToString(pub) != rfc8032Test1Pub {
					t.Errorf("raw public key = %x, %v; want the RFC 8032 test 1 public key", pub, err)
				}
				return
			}
			if typ != EC || k.curve != P256 {
				t.Fatalf("Type() = %v on %v, want EC P-256", typ, k.curve)
			}
			s1, err := k.MarshalSEC1()
			if err != nil {
				t.Fatalf("MarshalSEC1: %v", err)
			}
			if got := formOf(s1); got != c.ec1 {
				t.Errorf("MarshalSEC1 = %d bytes %s, want %d bytes %s", got.n, got.sha, c.ec1.n, c.ec1.sha)
			}
			// F-55: the bytes of EC_KEY_marshal_private_key with the key's enc flags equal i2d_PrivateKey's.
			ref := testI2DPrivateKey(k)
			if ref == nil || !bytes.Equal(s1, ref) {
				t.Errorf("F-55: MarshalSEC1 (%d bytes) != i2d_PrivateKey (%d bytes)", len(s1), len(ref))
			} else {
				t.Logf("F-55: MarshalSEC1 == i2d_PrivateKey (%d bytes)", len(s1))
			}
		})
	}

	// F-55 for a generated key: 121 bytes, equal to i2d_PrivateKey.
	t.Run("generated P-256", func(t *testing.T) {
		k, err := Default.GenerateKey(EC, WithGroup(P256))
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		s1, err := k.MarshalSEC1()
		if err != nil {
			t.Fatal(err)
		}
		ref := testI2DPrivateKey(k)
		if len(s1) != 121 || !bytes.Equal(s1, ref) {
			t.Errorf("F-55: generated P-256 MarshalSEC1 = %d bytes, i2d_PrivateKey %d bytes, equal %v; want 121, equal",
				len(s1), len(ref), bytes.Equal(s1, ref))
		} else {
			t.Logf("F-55: generated P-256 MarshalSEC1 == i2d_PrivateKey (121 bytes)")
		}
	})

	rejected := []struct {
		file string
		sec1 bool
		why  string
	}{
		{"awslc-ec-sec1-f1.der", true, "SEC1 without parameters (109 bytes, only AWS-LC emits it)"},
		{"awslc-ec-sec1-f3.der", true, "SEC1 without parameters or publicKey (39 bytes, only AWS-LC emits it)"},
		{"neg-ec-pkcs8-truncated.der", false, "a truncated PKCS#8"},
		{"neg-ec-sec1-badpoint.der", true, "SEC1 whose publicKey is not on the curve"},
	}
	for _, c := range rejected {
		t.Run("rejects "+c.file, func(t *testing.T) {
			parse := Default.ParsePKCS8PrivateKey
			if c.sec1 {
				parse = Default.ParseSEC1PrivateKey
			}
			if k, err := parse(fixture(t, c.file)); err == nil {
				k.Close()
				t.Errorf("accepted %s", c.why)
			}
		})
	}

	// Trailing bytes after the structure are an error for every DER parser (D-11).
	t.Run("rejects trailing bytes", func(t *testing.T) {
		for _, c := range []struct {
			file  string
			parse func([]byte) (*Key, error)
		}{
			{"openssl-ec-pkcs8.der", Default.ParsePKCS8PrivateKey},
			{"openssl-ec-sec1.der", Default.ParseSEC1PrivateKey},
		} {
			der := append(fixture(t, c.file), 0)
			if k, err := c.parse(der); err == nil {
				k.Close()
				t.Errorf("%s with one trailing byte accepted", c.file)
			}
		}
	})
}

// TestParseRejectsMismatchedPublicKey: an Ed25519 PKCS#8 v2 whose public key is not the private key's, and
// a SEC1 whose publicKey is the generator, are rejected (F-44; ossl-go accepts both, recorded in doc.go).
func TestParseRejectsMismatchedPublicKey(t *testing.T) {
	if k, err := Default.ParsePKCS8PrivateKey(fixture(t, "neg-ed-pkcs8v2-wrongpub.der")); err == nil {
		k.Close()
		t.Error("ParsePKCS8PrivateKey accepted an Ed25519 v2 key whose public key does not match")
	}
	k, err := Default.ParseSEC1PrivateKey(fixture(t, "neg-ec-sec1-pubisG.der"))
	if err == nil {
		k.Close()
		t.Fatal("ParseSEC1PrivateKey accepted a SEC1 key whose publicKey is the generator")
	}
	var e *Error
	if !errors.As(err, &e) || !e.Has(errLibEC, ecReasonInvalidPrivateKey) {
		t.Errorf("ParseSEC1PrivateKey(pubisG) = %v, want EC INVALID_PRIVATE_KEY (F-44)", err)
	}
}

// AWS-LC's library and reason codes the tests match (err.h, ec.h).
const (
	errLibEC                  = 15
	ecReasonInvalidPrivateKey = 113
	ecReasonMissingParameters = 114
)

// TestParseRejectsOtherStructure: ParsePKCS8PrivateKey rejects the SEC1 fixture and ParseSEC1PrivateKey the
// PKCS#8 fixture; neither falls back to the other parser (F-44, D-11; ossl-go accepts both, recorded in
// doc.go). SEC1 without parameters fails with MISSING_PARAMETERS.
func TestParseRejectsOtherStructure(t *testing.T) {
	if k, err := Default.ParsePKCS8PrivateKey(fixture(t, "awslc-ec-sec1-f0.der")); err == nil {
		k.Close()
		t.Error("ParsePKCS8PrivateKey accepted SEC1 bytes")
	}
	if k, err := Default.ParseSEC1PrivateKey(fixture(t, "awslc-ec-pkcs8.der")); err == nil {
		k.Close()
		t.Error("ParseSEC1PrivateKey accepted PKCS#8 bytes")
	}
	_, err := Default.ParseSEC1PrivateKey(fixture(t, "awslc-ec-sec1-f1.der"))
	var e *Error
	if !errors.As(err, &e) || !e.Has(errLibEC, ecReasonMissingParameters) {
		t.Errorf("ParseSEC1PrivateKey(SEC1 without parameters) = %v, want EC MISSING_PARAMETERS", err)
	}
}

// TestParseMarshalRoundTrip generates one key of each type and checks that every encoding it has parses
// back to a key that marshals to the same bytes: PKCS#8, SEC1 (EC), SPKI, raw (Ed25519, ML-DSA), PEM, and
// Public. Empty input is refused before any cgo call; private encodings of a public key are errors.
func TestParseMarshalRoundTrip(t *testing.T) {
	cases := []struct {
		alg  KeyAlgorithm
		opts []KeyOption
		p8   int // PKCS#8 length, 0 when it varies
	}{
		{RSA, nil, 0},
		{EC, []KeyOption{WithGroup(P224)}, 0},
		{EC, []KeyOption{WithGroup(P256)}, 138},
		{EC, []KeyOption{WithGroup(P384)}, 185},
		{EC, []KeyOption{WithGroup(P521)}, 241},
		{Ed25519, nil, 48},
		// The default flavour writes OpenSSL's seed+expanded form; the FIPS flavour the expanded-only form,
		// 38 bytes shorter (D-18 item 3).
		{MLDSA44, nil, mldsaPKCS8Len(2626, 2588)},
		{MLDSA65, nil, mldsaPKCS8Len(4098, 4060)},
		{MLDSA87, nil, mldsaPKCS8Len(4962, 4924)},
	}
	for _, c := range cases {
		name := c.alg.String()
		if len(c.opts) > 0 {
			k0, _ := Default.GenerateKey(c.alg, c.opts...)
			name += "/" + k0.curve.String()
			k0.Close()
		}
		t.Run(name, func(t *testing.T) {
			k, err := Default.GenerateKey(c.alg, c.opts...)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			p8, err := k.MarshalPKCS8()
			if err != nil {
				t.Fatal(err)
			}
			if c.p8 != 0 && len(p8) != c.p8 {
				t.Errorf("MarshalPKCS8 = %d bytes, want %d", len(p8), c.p8)
			}
			spki, err := k.MarshalSPKI()
			if err != nil {
				t.Fatal(err)
			}
			k2, err := Default.ParsePKCS8PrivateKey(p8)
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey(MarshalPKCS8()): %v", err)
			}
			defer k2.Close()
			mustEqual(t, "PKCS#8 after a round trip", k2.MarshalPKCS8, p8)
			mustEqual(t, "SPKI of the parsed key", k2.MarshalSPKI, spki)

			pub, err := Default.ParseSPKIPublicKey(spki)
			if err != nil {
				t.Fatalf("ParseSPKIPublicKey: %v", err)
			}
			defer pub.Close()
			mustEqual(t, "SPKI after a round trip", pub.MarshalSPKI, spki)
			if _, err := pub.MarshalPKCS8(); err == nil {
				t.Error("MarshalPKCS8 of a public key succeeded")
			}
			pk, err := k.Public()
			if err != nil {
				t.Fatal(err)
			}
			defer pk.Close()
			mustEqual(t, "SPKI of Public()", pk.MarshalSPKI, spki)

			// PEM.
			pp, err := k.MarshalPKCS8PEM()
			if err != nil || !strings.HasPrefix(string(pp), "-----BEGIN PRIVATE KEY-----") {
				t.Fatalf("MarshalPKCS8PEM = %q, %v", pp, err)
			}
			kp, err := Default.ParsePKCS8PrivateKeyPEM(pp)
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, "PKCS#8 after a PEM round trip", kp.MarshalPKCS8, p8)
			kp.Close()
			sp, _ := k.MarshalSPKIPEM()
			ks, err := Default.ParseSPKIPublicKeyPEM(sp)
			if err != nil {
				t.Fatal(err)
			}
			mustEqual(t, "SPKI after a PEM round trip", ks.MarshalSPKI, spki)
			ks.Close()
			if _, err := Default.ParsePKCS8PrivateKeyPEM(sp); err == nil {
				t.Error("ParsePKCS8PrivateKeyPEM accepted a PUBLIC KEY block")
			}

			if c.alg == EC {
				s1, err := k.MarshalSEC1()
				if err != nil {
					t.Fatal(err)
				}
				k3, err := Default.ParseSEC1PrivateKey(s1)
				if err != nil {
					t.Fatal(err)
				}
				mustEqual(t, "SEC1 after a round trip", k3.MarshalSEC1, s1)
				mustEqual(t, "PKCS#8 of the SEC1-parsed key", k3.MarshalPKCS8, p8)
				k3.Close()
				s1p, _ := k.MarshalSEC1PEM()
				k4, err := Default.ParseSEC1PrivateKeyPEM(s1p)
				if err != nil || !strings.HasPrefix(string(s1p), "-----BEGIN EC PRIVATE KEY-----") {
					t.Fatalf("SEC1 PEM: %q, %v", s1p, err)
				}
				mustEqual(t, "SEC1 after a PEM round trip", k4.MarshalSEC1, s1)
				k4.Close()
				if _, err := pub.MarshalSEC1(); err == nil {
					t.Error("MarshalSEC1 of a public key succeeded")
				}
			} else if _, err := k.MarshalSEC1(); err == nil {
				t.Errorf("MarshalSEC1 of a %v key succeeded", c.alg)
			}

			rawPriv, errPriv := k.MarshalRawPrivateKey()
			rawPub, errPub := k.MarshalRawPublicKey()
			if c.alg == RSA || c.alg == EC {
				if errPriv == nil || errPub == nil {
					t.Errorf("raw encodings of a %v key: %v, %v; want errors", c.alg, errPriv, errPub)
				}
				return
			}
			if errPriv != nil || errPub != nil {
				t.Fatalf("raw encodings: %v, %v", errPriv, errPub)
			}
			kr, err := Default.ParseRawPrivateKey(c.alg, rawPriv)
			if err != nil {
				t.Fatalf("ParseRawPrivateKey: %v", err)
			}
			mustEqual(t, "raw private key after a round trip", kr.MarshalRawPrivateKey, rawPriv)
			mustEqual(t, "SPKI of the raw-parsed key", kr.MarshalSPKI, spki)
			kr.Close()
			ku, err := Default.ParseRawPublicKey(c.alg, rawPub)
			if err != nil {
				t.Fatalf("ParseRawPublicKey: %v", err)
			}
			mustEqual(t, "SPKI of the raw public key", ku.MarshalSPKI, spki)
			ku.Close()
		})
	}

	t.Run("refusals", func(t *testing.T) {
		for _, f := range []func([]byte) (*Key, error){
			Default.ParsePKCS8PrivateKey, Default.ParseSEC1PrivateKey, Default.ParseSPKIPublicKey,
		} {
			if _, err := f(nil); err == nil {
				t.Error("a parser accepted empty input")
			}
		}
		if _, err := Default.ParseRawPrivateKey(RSA, []byte{1}); err == nil {
			t.Error("ParseRawPrivateKey(RSA) succeeded")
		}
		if _, err := Default.ParseRawPublicKey(Ed25519, make([]byte, 31)); err == nil {
			t.Error("ParseRawPublicKey accepted a 31-byte Ed25519 key")
		}
		if _, err := Default.ParseSPKIPublicKey(fixture(t, "openssl-ec-pkcs8.der")); err == nil {
			t.Error("ParseSPKIPublicKey accepted a private key")
		}
	})
}

func mustEqual(t *testing.T, what string, f func() ([]byte, error), want []byte) {
	t.Helper()
	got, err := f()
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s: %d bytes differ from the %d expected", what, len(got), len(want))
	}
}

// mldsaPKCS8Len is the length of an ML-DSA PKCS#8 that MarshalPKCS8 writes for a key with its seed: the
// seed+expanded form (seedPriv bytes) in the default flavour, the expanded-only form (priv bytes) in the
// FIPS flavour, whose module has no seed getter (D-18 item 3).
func mldsaPKCS8Len(seedPriv, priv int) int {
	if fipsBuild {
		return priv
	}
	return seedPriv
}

// mldsaReemitted is what MarshalPKCS8 writes for an ML-DSA key that has its seed: OpenSSL's seed+expanded
// form in the default flavour, the expanded-only form (OpenSSL's priv-only fixture for the same key) in the
// FIPS flavour (D-18 item 3).
func mldsaReemitted(seedPriv, privOnly []byte) []byte {
	if fipsBuild {
		return privOnly
	}
	return seedPriv
}

// TestMLDSAPKCS8Forms answers F-20 and checks Q-4. For ML-DSA-44/65/87 it parses the three PKCS#8 forms
// OpenSSL 3.5.10 writes for one fixed key (seed only, expanded key only, seed and expanded key: the
// mldsa/ fixtures) and checks that MarshalPKCS8 writes what OpenSSL re-emits for each (seed and expanded key
// for a key that has its seed; expanded key only for one parsed without it), that the SPKI matches
// OpenSSL's, and that a seed-and-expanded form whose seed does not match its key is rejected. It also logs
// what AWS-LC's own EVP_marshal_private_key writes (the 54-byte seed-only form), which MarshalPKCS8 does not
// emit.
func TestMLDSAPKCS8Forms(t *testing.T) {
	for _, c := range []struct {
		level          string
		seedPriv, priv int
		native         int
	}{
		{"44", 2626, 2588, 54},
		{"65", 4098, 4060, 54},
		{"87", 4962, 4924, 54},
	} {
		t.Run("ML-DSA-"+c.level, func(t *testing.T) {
			f := func(form string) []byte { return fixture(t, "mldsa/mldsa"+c.level+"-"+form+".der") }
			seedPriv, privOnly, spki := f("seed-priv"), f("priv-only"), f("spki")
			if len(seedPriv) != c.seedPriv || len(privOnly) != c.priv {
				t.Fatalf("fixtures are %d and %d bytes, want %d and %d", len(seedPriv), len(privOnly), c.seedPriv, c.priv)
			}
			for _, in := range []struct {
				form string
				want []byte
			}{
				{"seed-only", mldsaReemitted(seedPriv, privOnly)},
				{"seed-priv", mldsaReemitted(seedPriv, privOnly)},
				{"priv-only", privOnly},
			} {
				k, err := Default.ParsePKCS8PrivateKey(f(in.form))
				if err != nil {
					t.Fatalf("ParsePKCS8PrivateKey(OpenSSL %s): %v", in.form, err)
				}
				p8, err := k.MarshalPKCS8()
				if err != nil {
					t.Fatalf("%s: MarshalPKCS8: %v", in.form, err)
				}
				if !bytes.Equal(p8, in.want) {
					t.Errorf("%s: MarshalPKCS8 = %d bytes, want OpenSSL's %d-byte re-emission", in.form, len(p8), len(in.want))
				}
				mustEqual(t, in.form+": SPKI", k.MarshalSPKI, spki)
				if in.form == "seed-only" {
					native := testNativePKCS8(k)
					t.Logf("F-20: ML-DSA-%s: AWS-LC EVP_marshal_private_key = %d bytes (seed only, equal to OpenSSL's seed-only form: %v); MarshalPKCS8 = %d bytes (OpenSSL's default seed+expanded form)",
						c.level, len(native), bytes.Equal(native, f("seed-only")), len(p8))
					if len(native) != c.native || !bytes.Equal(native, f("seed-only")) {
						t.Errorf("F-20: AWS-LC's own form = %d bytes, want the %d-byte seed-only form", len(native), c.native)
					}
				}
				k.Close()
			}
			// A seed that does not match the expanded key: flip one byte of the seed inside seed-priv.
			bad := bytes.Clone(seedPriv)
			i := bytes.Index(bad, f("seed-only")[len(f("seed-only"))-32:])
			if i < 0 {
				t.Fatal("seed not found in the seed-priv fixture")
			}
			bad[i] ^= 1
			if k, err := Default.ParsePKCS8PrivateKey(bad); err == nil {
				k.Close()
				t.Error("ParsePKCS8PrivateKey accepted a seed that does not match the expanded key")
			}
		})
	}
}

// TestParseRawRejectsWrongLength checks that a raw key of the wrong length is refused in Go, before any cgo
// call (R13): every length but the key type's own (and, for an ML-DSA private key, its 32-byte seed).
func TestParseRawRejectsWrongLength(t *testing.T) {
	for _, alg := range []KeyAlgorithm{Ed25519, MLDSA44, MLDSA65, MLDSA87} {
		for _, c := range []struct {
			what  string
			n     int
			parse func(KeyAlgorithm, []byte) (*Key, error)
		}{
			{"private, 31 bytes", 31, Default.ParseRawPrivateKey},
			{"private, 33 bytes", 33, Default.ParseRawPrivateKey},
			{"private, one byte short", rawPrivateLen[alg] - 1, Default.ParseRawPrivateKey},
			{"private, one byte long", rawPrivateLen[alg] + 1, Default.ParseRawPrivateKey},
			{"public, 31 bytes", 31, Default.ParseRawPublicKey},
			{"public, one byte short", rawPublicLen[alg] - 1, Default.ParseRawPublicKey},
			{"public, one byte long", rawPublicLen[alg] + 1, Default.ParseRawPublicKey},
		} {
			raw := make([]byte, c.n)
			before := runtime.NumCgoCall()
			k, err := c.parse(alg, raw)
			calls := runtime.NumCgoCall() - before
			if err == nil {
				k.Close()
				t.Errorf("%v %s: accepted", alg, c.what)
				continue
			}
			if calls != 0 {
				t.Errorf("%v %s: %d cgo calls before refusing (%v); want 0", alg, c.what, calls, err)
			}
			// Only an ML-DSA private key names the seed as a second valid length.
			wantSeed := alg != Ed25519 && strings.HasPrefix(c.what, "private")
			if got := strings.Contains(err.Error(), "(the seed)"); got != wantSeed {
				t.Errorf("%v %s: error %q names the seed: %v, want %v", alg, c.what, err, got, wantSeed)
			}
		}
	}
}

// TestParseRawPrivateKeyMLDSASeed checks that ParseRawPrivateKey takes a 32-byte ML-DSA seed for each of
// ML-DSA-44/65/87 (F40). The seed is the one inside OpenSSL 3.5.10's seed-only PKCS#8 fixture; the key it
// builds must have OpenSSL's SPKI, re-emit OpenSSL's seed-and-expanded PKCS#8, give OpenSSL's expanded key
// as its raw private key, and keep its public key through a PKCS#8 PEM round trip.
func TestParseRawPrivateKeyMLDSASeed(t *testing.T) {
	for _, c := range []struct {
		level string
		alg   KeyAlgorithm
	}{
		{"44", MLDSA44},
		{"65", MLDSA65},
		{"87", MLDSA87},
	} {
		t.Run("ML-DSA-"+c.level, func(t *testing.T) {
			f := func(form string) []byte { return fixture(t, "mldsa/mldsa"+c.level+"-"+form+".der") }
			seedOnly, privOnly := f("seed-only"), f("priv-only")
			seed := bytes.Clone(seedOnly[len(seedOnly)-mldsaSeedLen:])
			k, err := Default.ParseRawPrivateKey(c.alg, seed)
			if err != nil {
				t.Fatalf("ParseRawPrivateKey(%v, 32-byte seed): %v", c.alg, err)
			}
			defer k.Close()
			if got, err := k.Type(); err != nil || got != c.alg {
				t.Errorf("Type() = %v, %v; want %v", got, err, c.alg)
			}
			mustEqual(t, "SPKI of the seed-parsed key", k.MarshalSPKI, f("spki"))
			mustEqual(t, "PKCS#8 of the seed-parsed key", k.MarshalPKCS8, mldsaReemitted(f("seed-priv"), privOnly))
			mustEqual(t, "raw private key of the seed-parsed key", k.MarshalRawPrivateKey,
				privOnly[len(privOnly)-rawPrivateLen[c.alg]:])
			text, err := k.MarshalPKCS8PEM()
			if err != nil {
				t.Fatalf("MarshalPKCS8PEM: %v", err)
			}
			k2, err := Default.ParsePKCS8PrivateKeyPEM(text)
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKeyPEM: %v", err)
			}
			defer k2.Close()
			mustEqual(t, "SPKI after a PKCS#8 PEM round trip", k2.MarshalSPKI, f("spki"))
			// The seed length is a private key's only: a 32-byte ML-DSA public key is refused, in Go (R13).
			before := runtime.NumCgoCall()
			kp, err := Default.ParseRawPublicKey(c.alg, seed)
			calls := runtime.NumCgoCall() - before
			if err == nil {
				kp.Close()
				t.Errorf("ParseRawPublicKey(%v) accepted a 32-byte key", c.alg)
			} else if calls != 0 {
				t.Errorf("ParseRawPublicKey(%v, 32 bytes): %d cgo calls before refusing (%v); want 0", c.alg, calls, err)
			}
		})
	}
}

// TestParsePEMRejectsMultipleBlocks checks that each PEM parser refuses text with a second PEM block after
// the first, whatever the second block's label, and that one block alone parses.
func TestParsePEMRejectsMultipleBlocks(t *testing.T) {
	ed, err := Default.GenerateKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	defer ed.Close()
	ec, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Close()
	p8, _ := ed.MarshalPKCS8PEM()
	s1, _ := ec.MarshalSEC1PEM()
	spki, _ := ed.MarshalSPKIPEM()
	for _, c := range []struct {
		name  string
		block []byte
		parse func([]byte) (*Key, error)
	}{
		{"ParsePKCS8PrivateKeyPEM", p8, Default.ParsePKCS8PrivateKeyPEM},
		{"ParseSEC1PrivateKeyPEM", s1, Default.ParseSEC1PrivateKeyPEM},
		{"ParseSPKIPublicKeyPEM", spki, Default.ParseSPKIPublicKeyPEM},
	} {
		k, err := c.parse(c.block)
		if err != nil {
			t.Fatalf("%s(one block) = %v", c.name, err)
		}
		k.Close()
		for _, second := range [][]byte{c.block, p8, spki} {
			text := append(append(bytes.Clone(c.block), "\n"...), second...)
			if k, err := c.parse(text); err == nil {
				k.Close()
				t.Errorf("%s accepted two PEM blocks", c.name)
			}
		}
	}
}

// TestParsePEMRejectsMalformed checks that the PEM parsers refuse a wrong label, headers, bad base64, a
// missing or mismatched END line and text with no block, and accept PEM with CRLF line ends, tabs or spaces
// in the base64 and text around the block.
func TestParsePEMRejectsMalformed(t *testing.T) {
	ed, err := Default.GenerateKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	defer ed.Close()
	good, _ := ed.MarshalPKCS8PEM()
	lines := strings.Split(strings.TrimSpace(string(good)), "\n")
	body := strings.Join(lines[1:len(lines)-1], "\n")
	for _, c := range []struct {
		name string
		text string
		ok   bool
	}{
		{"as marshalled", string(good), true},
		{"CRLF", strings.ReplaceAll(string(good), "\n", "\r\n"), true},
		{"text around", "a key:\n" + string(good) + "end\n", true},
		{"spaces in base64", "-----BEGIN PRIVATE KEY-----\n" + body[:10] + " \t" + body[10:] + "\n-----END PRIVATE KEY-----\n", true},
		{"wrong label", "-----BEGIN EC PRIVATE KEY-----\n" + body + "\n-----END EC PRIVATE KEY-----\n", false},
		{"headers", "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n" + body + "\n-----END PRIVATE KEY-----\n", false},
		{"bad base64", "-----BEGIN PRIVATE KEY-----\n" + body + "!\n-----END PRIVATE KEY-----\n", false},
		{"no END", "-----BEGIN PRIVATE KEY-----\n" + body + "\n", false},
		{"other END", "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n", false},
		{"no block", body, false},
		{"empty", "", false},
	} {
		k, err := Default.ParsePKCS8PrivateKeyPEM([]byte(c.text))
		if err == nil {
			k.Close()
		}
		if (err == nil) != c.ok {
			t.Errorf("%s: ParsePKCS8PrivateKeyPEM = %v, want ok %v", c.name, err, c.ok)
		}
	}
}
