//go:build cgo && linux

package awslc

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"math"
	"math/big"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// The tests of RSA-OAEP, ML-KEM and key agreement (ECDH, X25519). None of them links ossl-go: the peers are the
// standard library (crypto/rsa, crypto/ecdh) and published vectors (FIPS 203 ACVP, Wycheproof), so the file
// runs unchanged in the FIPS flavour. It is Linux only because DecapsulateInto writes into a SecureBuffer,
// which is Linux only, and because the child-process test uses internal/residue.

// mlkemSizes are the ciphertext and shared-secret lengths of FIPS 203 Table 3.
var mlkemSizes = map[KeyAlgorithm]struct{ ct, ss int }{
	MLKEM512: {768, 32}, MLKEM768: {1088, 32}, MLKEM1024: {1568, 32},
}

// stdPrivate returns the standard library's form of k's private key, through its PKCS#8.
func stdPrivate(t testing.TB, k *Key) crypto.PrivateKey {
	t.Helper()
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("x509.ParsePKCS8PrivateKey: %v", err)
	}
	return priv
}

func hexOf(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// noCgo runs f and fails the test when f made a cgo call.
func noCgo(t *testing.T, what string, f func()) {
	t.Helper()
	before := runtime.NumCgoCall()
	f()
	if d := runtime.NumCgoCall() - before; d != 0 {
		t.Errorf("%s made %d cgo calls; want 0", what, d)
	}
}

// ---- RSA-OAEP ----

// TestOAEPMGF1DefaultsToHash is ossl-go's test of the same name (asym_test.go@279f497), ported: MGF1 follows
// the OAEP digest, so an explicit MGF1Hash equal to Hash is the same scheme as leaving it unset, and another
// MGF1 digest is a different scheme. It then checks the default against the standard library, whose
// crypto/rsa uses the OAEP hash for MGF1 too: for SHA-256 and SHA-384, awslc's ciphertext with MGF1Hash unset
// decrypts with rsa.DecryptOAEP, and rsa.EncryptOAEP's ciphertext decrypts with awslc (R14).
func TestOAEPMGF1DefaultsToHash(t *testing.T) {
	k := genKey(t, RSA)
	msg := []byte("mgf1")
	ct, err := k.Encrypt(msg, &OAEPOptions{Hash: SHA256})
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.Decrypt(ct, &OAEPOptions{Hash: SHA256, MGF1Hash: SHA256})
	if err != nil {
		t.Fatalf("explicit MGF1Hash equal to Hash did not match the default: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatal("round trip mismatch")
	}
	if _, err := k.Decrypt(ct, &OAEPOptions{Hash: SHA256, MGF1Hash: SHA512}); !errors.Is(err, ErrVerification) {
		t.Fatalf("a ciphertext decrypted under a different MGF1 digest: %v", err)
	}

	std := stdPrivate(t, k).(*rsa.PrivateKey)
	for _, c := range []struct {
		d DigestName
		h func() hash.Hash
	}{{SHA256, sha256.New}, {SHA384, sha512.New384}} {
		label := []byte("label " + c.d.String())
		ct, err := k.Encrypt(msg, &OAEPOptions{Hash: c.d, Label: label})
		if err != nil {
			t.Fatalf("%v: Encrypt: %v", c.d, err)
		}
		got, err := rsa.DecryptOAEP(c.h(), nil, std, ct, label)
		if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("%v: crypto/rsa.DecryptOAEP of awslc's ciphertext = %q, %v; want %q", c.d, got, err, msg)
		}
		sct, err := rsa.EncryptOAEP(c.h(), rand.Reader, &std.PublicKey, msg, label)
		if err != nil {
			t.Fatal(err)
		}
		got, err = k.Decrypt(sct, &OAEPOptions{Hash: c.d, Label: label})
		if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("%v: awslc Decrypt of crypto/rsa's ciphertext = %q, %v; want %q", c.d, got, err, msg)
		}
	}
}

// TestOAEPDefaults checks nil options: SHA-256 with an empty label, as crypto/rsa decrypts it, and the limit
// MaxOAEPPlaintext computes (modulus bytes - 2*hash - 2), which Encrypt holds to.
func TestOAEPDefaults(t *testing.T) {
	k := genKey(t, RSA)
	std := stdPrivate(t, k).(*rsa.PrivateKey)
	ct, err := k.Encrypt([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rsa.DecryptOAEP(sha256.New(), nil, std, ct, nil); err != nil || string(got) != "x" {
		t.Errorf("nil options are not SHA-256 with an empty label: %q, %v", got, err)
	}
	for _, c := range []struct {
		o    *OAEPOptions
		want int
	}{{nil, 190}, {&OAEPOptions{Hash: SHA1}, 214}, {&OAEPOptions{Hash: SHA384}, 158}, {&OAEPOptions{Hash: SHA512}, 126}} {
		n, err := k.MaxOAEPPlaintext(c.o)
		if err != nil || n != c.want {
			t.Errorf("MaxOAEPPlaintext(%+v) = %d, %v; want %d", c.o, n, err, c.want)
			continue
		}
		if _, err := k.Encrypt(make([]byte, n), c.o); err != nil {
			t.Errorf("Encrypt of %d bytes (the maximum): %v", n, err)
		}
		noCgo(t, "Encrypt of one byte over the maximum", func() {
			if _, err := k.Encrypt(make([]byte, n+1), c.o); err == nil {
				t.Errorf("Encrypt of %d bytes accepted; the maximum is %d", n+1, n)
			}
		})
	}
	pt, err := k.Decrypt(mustEncrypt(t, k, nil, nil), nil)
	if err != nil || pt == nil || len(pt) != 0 {
		t.Errorf("empty plaintext round trip = %v (nil %v), %v", pt, pt == nil, err)
	}
}

func mustEncrypt(t *testing.T, k *Key, msg []byte, o *OAEPOptions) []byte {
	t.Helper()
	ct, err := k.Encrypt(msg, o)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// TestOAEPRejectsBadOptions checks that OAEP refuses, in Go and before any cgo call, a key that is not RSA, a
// digest OAEP does not take, decryption without a private key, and a closed key (R13).
func TestOAEPRejectsBadOptions(t *testing.T) {
	k := genKey(t, RSA)
	pub, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	ec := genKey(t, EC, WithGroup(P256))
	ct := mustEncrypt(t, k, []byte("m"), nil)
	for name, f := range map[string]func() error{
		"Encrypt with an EC key":    func() error { _, err := ec.Encrypt([]byte("m"), nil); return err },
		"Decrypt with an EC key":    func() error { _, err := ec.Decrypt(ct, nil); return err },
		"Max with an EC key":        func() error { _, err := ec.MaxOAEPPlaintext(nil); return err },
		"Hash SHAKE-128":            func() error { _, err := k.Encrypt([]byte("m"), &OAEPOptions{Hash: SHAKE128}); return err },
		"Hash MD5":                  func() error { _, err := k.Encrypt([]byte("m"), &OAEPOptions{Hash: MD5}); return err },
		"Hash 99":                   func() error { _, err := k.Encrypt([]byte("m"), &OAEPOptions{Hash: 99}); return err },
		"MGF1Hash SHAKE-256":        func() error { _, err := k.Decrypt(ct, &OAEPOptions{MGF1Hash: SHAKE256}); return err },
		"Max with Hash 99":          func() error { _, err := k.MaxOAEPPlaintext(&OAEPOptions{Hash: 99}); return err },
		"Decrypt with a public key": func() error { _, err := pub.Decrypt(ct, nil); return err },
	} {
		noCgo(t, name, func() {
			if err := f(); err == nil || errors.Is(err, ErrVerification) {
				t.Errorf("%s: %v; want an error that is not ErrVerification", name, err)
			}
		})
	}
	if got, err := pub.Decrypt(nil, nil); err == nil || got != nil {
		t.Errorf("Decrypt(nil) with a public key = %v, %v", got, err)
	}
}

// TestOAEPDecryptErrorIsBare checks R15: every OAEP decryption failure is exactly ErrVerification, the bare
// sentinel with no wrapping and no detail, so that no caller can tell a bad padding from a wrong label or a
// wrong key (Manger's attack). Failures: a changed first, middle and last byte, a truncated and an extended
// ciphertext, an empty one, all zeros, all 0xff (above the modulus), another key, another label, another
// digest, another MGF1 digest.
func TestOAEPDecryptErrorIsBare(t *testing.T) {
	k := genKey(t, RSA)
	other := genKey(t, RSA)
	o := &OAEPOptions{Hash: SHA256, Label: []byte("label")}
	ct := mustEncrypt(t, k, []byte("secret message"), o)
	flip := func(i int) []byte { c := bytes.Clone(ct); c[i] ^= 0x01; return c }
	cases := []struct {
		name string
		key  *Key
		ct   []byte
		o    *OAEPOptions
	}{
		{"first byte changed", k, flip(0), o},
		{"middle byte changed", k, flip(len(ct) / 2), o},
		{"last byte changed", k, flip(len(ct) - 1), o},
		{"truncated", k, ct[:len(ct)-1], o},
		{"extended", k, append(bytes.Clone(ct), 0), o},
		{"empty", k, nil, o},
		{"all zeros", k, make([]byte, len(ct)), o},
		{"all 0xff", k, bytes.Repeat([]byte{0xff}, len(ct)), o},
		{"another key", other, ct, o},
		{"another label", k, ct, &OAEPOptions{Hash: SHA256, Label: []byte("labels")}},
		{"no label", k, ct, &OAEPOptions{Hash: SHA256}},
		{"another digest", k, ct, &OAEPOptions{Hash: SHA384, Label: o.Label}},
		{"another MGF1 digest", k, ct, &OAEPOptions{Hash: SHA256, MGF1Hash: SHA1, Label: o.Label}},
	}
	for _, c := range cases {
		pt, err := c.key.Decrypt(c.ct, c.o)
		if err != ErrVerification || pt != nil {
			t.Errorf("%s: Decrypt = %q, %#v; want nil and exactly ErrVerification", c.name, pt, err)
		}
	}
	if pt, err := k.Decrypt(ct, o); err != nil || string(pt) != "secret message" {
		t.Fatalf("the unchanged ciphertext: %q, %v", pt, err)
	}
}

// TestOAEPLabelOverMaxInt32Rejected checks R8: an OAEP label of math.MaxInt32+1 bytes, a sparse read-only
// mapping that is never touched, is refused before any cgo call by Encrypt and Decrypt.
func TestOAEPLabelOverMaxInt32Rejected(t *testing.T) {
	big, err := syscall.Mmap(-1, 0, math.MaxInt32+1, syscall.PROT_READ, syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_NORESERVE)
	if err != nil {
		t.Fatalf("sparse mmap of %d bytes: %v", math.MaxInt32+1, err)
	}
	defer syscall.Munmap(big)
	k := genKey(t, RSA)
	ct := mustEncrypt(t, k, []byte("m"), nil)
	o := &OAEPOptions{Label: big}
	noCgo(t, "Encrypt with the huge label", func() {
		if _, err := k.Encrypt([]byte("m"), o); err == nil {
			t.Error("Encrypt accepted a label of math.MaxInt32+1 bytes")
		}
	})
	noCgo(t, "Decrypt with the huge label", func() {
		if _, err := k.Decrypt(ct, o); err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("Decrypt with a label of math.MaxInt32+1 bytes: %v; want a length error", err)
		}
	})
	// The largest label a C int holds is accepted by the Go check; one byte more is not.
	if checkOAEPLabelLen(0) != nil || checkOAEPLabelLen(math.MaxInt32) != nil || checkOAEPLabelLen(math.MaxInt32+1) == nil {
		t.Error("OAEP label bound is not exactly math.MaxInt32")
	}
}

// TestOAEPLabelIsBinding checks that the label crosses into AWS-LC (through the arena, R3): a ciphertext under
// one label does not decrypt under another, and every label length from 1 to 300 bytes round-trips with
// crypto/rsa.
func TestOAEPLabelIsBinding(t *testing.T) {
	k := genKey(t, RSA)
	std := stdPrivate(t, k).(*rsa.PrivateKey)
	for _, n := range []int{1, 2, 31, 32, 33, 300} {
		label := bytes.Repeat([]byte{byte(n)}, n)
		ct := mustEncrypt(t, k, []byte("m"), &OAEPOptions{Label: label})
		if got, err := rsa.DecryptOAEP(sha256.New(), nil, std, ct, label); err != nil || string(got) != "m" {
			t.Errorf("%d-byte label: crypto/rsa = %q, %v", n, got, err)
		}
		if _, err := k.Decrypt(ct, &OAEPOptions{Label: label[1:]}); err != ErrVerification {
			t.Errorf("%d-byte label: decrypted under a shorter label: %v", n, err)
		}
	}
}

// TestWycheproofRSAOAEP runs Wycheproof's RSAES-OAEP decryption vectors for 2048-, 3072- and 4096-bit keys
// (testvectors_v1 at the pinned commit; rsa_oaep_misc_test.json is left out: most of its keys are below the
// 2048 bits the binding parses). A valid case decrypts to its message; an invalid one is exactly
// ErrVerification.
func TestWycheproofRSAOAEP(t *testing.T) {
	files, err := os.ReadDir("../internal/testvectors/wycheproof/v1")
	if err != nil {
		t.Fatal(err)
	}
	digests := map[string]DigestName{
		"SHA-1": SHA1, "SHA-224": SHA224, "SHA-256": SHA256, "SHA-384": SHA384, "SHA-512": SHA512,
		"SHA-512/224": SHA512_224, "SHA-512/256": SHA512_256,
	}
	nfiles, valid, invalid := 0, 0, 0
	for _, f := range files {
		name := f.Name()
		if !strings.HasPrefix(name, "rsa_oaep_") || name == "rsa_oaep_misc_test.json" {
			continue
		}
		nfiles++
		var v struct {
			NumberOfTests int
			TestGroups    []struct {
				PrivateKeyPkcs8, Sha, MgfSha, Mgf string
				Tests                             []struct {
					TcID                            int
					Comment, Msg, Ct, Label, Result string
				}
			}
		}
		readJSON(t, "../internal/testvectors/wycheproof/v1/"+name, &v)
		n := 0
		for _, g := range v.TestGroups {
			if g.Mgf != "MGF1" {
				t.Fatalf("%s: mgf %q", name, g.Mgf)
			}
			k, err := Default.ParsePKCS8PrivateKey(hexOf(t, g.PrivateKeyPkcs8))
			if err != nil {
				t.Fatalf("%s: ParsePKCS8PrivateKey: %v", name, err)
			}
			o := &OAEPOptions{Hash: digests[g.Sha], MGF1Hash: digests[g.MgfSha]}
			if o.Hash == 0 || o.MGF1Hash == 0 {
				t.Fatalf("%s: digests %q, %q", name, g.Sha, g.MgfSha)
			}
			for _, c := range g.Tests {
				n++
				o.Label = hexOf(t, c.Label)
				pt, err := k.Decrypt(hexOf(t, c.Ct), o)
				switch c.Result {
				case "valid":
					valid++
					if err != nil || !bytes.Equal(pt, hexOf(t, c.Msg)) {
						t.Errorf("%s tcId %d (%s): Decrypt = %x, %v; want %s", name, c.TcID, c.Comment, pt, err, c.Msg)
					}
				case "invalid":
					invalid++
					if err != ErrVerification {
						t.Errorf("%s tcId %d (%s): Decrypt = %x, %v; want exactly ErrVerification", name, c.TcID, c.Comment, pt, err)
					}
				default:
					t.Fatalf("%s tcId %d: result %q", name, c.TcID, c.Result)
				}
			}
			k.Close()
		}
		if n != v.NumberOfTests {
			t.Fatalf("%s: ran %d tests, the file has %d", name, n, v.NumberOfTests)
		}
	}
	if nfiles != 21 {
		t.Fatalf("read %d rsa_oaep files, want 21", nfiles)
	}
	t.Logf("Wycheproof RSA-OAEP: %d files, %d valid and %d invalid cases", nfiles, valid, invalid)
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// ---- KEM ----

// TestKEMRoundTrip is ossl-go's test of the same name (asym_test.go@279f497), ported for ML-KEM-512, ML-KEM-768
// and ML-KEM-1024; its hybrid, X25519, X448 and RSA rows are not (D-8, D-10, D-17). Encapsulation needs only
// the public key; the lengths are FIPS 203's.
func TestKEMRoundTrip(t *testing.T) {
	for _, alg := range []KeyAlgorithm{MLKEM512, MLKEM768, MLKEM1024} {
		t.Run(alg.String(), func(t *testing.T) {
			k := genKey(t, alg)
			pub, err := k.Public()
			if err != nil {
				t.Fatal(err)
			}
			defer pub.Close()
			for _, enc := range []*Key{k, pub} {
				ct, ss, err := enc.Encapsulate()
				if err != nil {
					t.Fatalf("Encapsulate: %v", err)
				}
				if len(ct) != mlkemSizes[alg].ct || len(ss) != mlkemSizes[alg].ss {
					t.Fatalf("Encapsulate returned ct=%d ss=%d; want %d and %d", len(ct), len(ss), mlkemSizes[alg].ct, mlkemSizes[alg].ss)
				}
				ss2, err := k.Decapsulate(ct)
				if err != nil {
					t.Fatalf("Decapsulate: %v", err)
				}
				if !bytes.Equal(ss, ss2) {
					t.Fatal("decapsulated secret differs from the encapsulated one")
				}
			}
			if _, err := pub.Decapsulate(make([]byte, mlkemSizes[alg].ct)); err == nil {
				t.Error("Decapsulate with a public key succeeded")
			}
			for _, bad := range [][]byte{nil, make([]byte, mlkemSizes[alg].ct-1), make([]byte, mlkemSizes[alg].ct+1)} {
				noCgo(t, "Decapsulate of a wrong-length ciphertext", func() {
					if _, err := k.Decapsulate(bad); err == nil {
						t.Errorf("Decapsulate accepted a %d-byte ciphertext", len(bad))
					}
				})
			}
			bits, _ := k.Bits()
			size, _ := k.Size()
			t.Logf("%-12s ct=%d ss=%d bits=%d size=%d", alg, mlkemSizes[alg].ct, mlkemSizes[alg].ss, bits, size)
		})
	}
}

// TestKEMRejectsSignatureOnlyKeys is ossl-go's test of the same name, ported: a key with no KEM refuses
// Encapsulate, with an error and no output, before any cgo call. EC P-256 is added: awslc serves no EC KEM.
func TestKEMRejectsSignatureOnlyKeys(t *testing.T) {
	for _, c := range []struct {
		alg  KeyAlgorithm
		opts []KeyOption
	}{{Ed25519, nil}, {MLDSA65, nil}, {EC, []KeyOption{WithGroup(P256)}}} {
		k := genKey(t, c.alg, c.opts...)
		noCgo(t, c.alg.String()+" Encapsulate", func() {
			if ct, ss, err := k.Encapsulate(); err == nil || ct != nil || ss != nil {
				t.Errorf("%v: Encapsulate = %d, %d bytes, %v; want an error", c.alg, len(ct), len(ss), err)
			}
			if ss, err := k.Decapsulate(make([]byte, 1088)); err == nil || ss != nil {
				t.Errorf("%v: Decapsulate = %v, %v; want an error", c.alg, ss, err)
			}
		})
	}
}

// TestSignRejectsNonSigningKeys checks R13 for the key types this step serves that cannot sign: Sign and
// Verify on an X25519 key (private and public) and on ML-KEM-512/768/1024 keys return an error that is not
// ErrVerification, and no signature, before any cgo call, as SignDigest, NewSigner and NewVerifier already do.
func TestSignRejectsNonSigningKeys(t *testing.T) {
	x := genKey(t, X25519)
	xpub, err := x.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer xpub.Close()
	keys := map[string]*Key{"X25519": x, "X25519 public": xpub}
	for _, alg := range []KeyAlgorithm{MLKEM512, MLKEM768, MLKEM1024} {
		keys[alg.String()] = genKey(t, alg)
	}
	for name, k := range keys {
		noCgo(t, name+" Sign and Verify", func() {
			if sig, err := k.Sign([]byte("m"), nil); err == nil || errors.Is(err, ErrVerification) || sig != nil {
				t.Errorf("%s: Sign = %d bytes, %v; want an error that is not ErrVerification", name, len(sig), err)
			}
			if err := k.Verify([]byte("m"), []byte("sig"), nil); err == nil || errors.Is(err, ErrVerification) {
				t.Errorf("%s: Verify = %v; want an error that is not ErrVerification", name, err)
			}
		})
	}
}

// kemUnavailable checks that Encapsulate on pub, and Decapsulate and DecapsulateInto on priv, each return
// ErrUnavailable and no output, leave the SecureBuffer zero, and make no cgo call.
func kemUnavailable(t *testing.T, pub, priv *Key, ctLen int) {
	t.Helper()
	sb, err := NewSecureBuffer(64)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	noCgo(t, "Encapsulate", func() {
		if ct, ss, err := pub.Encapsulate(); !errors.Is(err, ErrUnavailable) || ct != nil || ss != nil {
			t.Errorf("Encapsulate = %d, %d bytes, %v; want ErrUnavailable and no output", len(ct), len(ss), err)
		}
	})
	noCgo(t, "Decapsulate", func() {
		if ss, err := priv.Decapsulate(make([]byte, ctLen)); !errors.Is(err, ErrUnavailable) || ss != nil {
			t.Errorf("Decapsulate = %d bytes, %v; want ErrUnavailable and no output", len(ss), err)
		}
	})
	noCgo(t, "DecapsulateInto", func() {
		if n, err := priv.DecapsulateInto(make([]byte, ctLen), sb); !errors.Is(err, ErrUnavailable) || n != 0 {
			t.Errorf("DecapsulateInto = %d, %v; want 0 and ErrUnavailable", n, err)
		}
	})
	if !allZero(sb.Bytes()) {
		t.Error("DecapsulateInto wrote into the SecureBuffer")
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// TestRSAKEMDefault checks R14 and D-10: AWS-LC has no RSA KEM (no RSASVE), so on an RSA-2048 public key
// Encapsulate, and on its private key Decapsulate and DecapsulateInto, return ErrUnavailable with no output
// and no cgo call, where ossl-go selects RSASVE automatically.
func TestRSAKEMDefault(t *testing.T) {
	k := genKey(t, RSA)
	pub, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	kemUnavailable(t, pub, k, 256)
}

// TestX25519KEMUnavailable checks D-17 and verifies F-67: X25519 keys refuse Encapsulate, Decapsulate and
// DecapsulateInto with ErrUnavailable, no output and no cgo call. Through a test hook that calls the KEM shims
// directly, skipping Go's check, AWS-LC itself refuses both on an X25519 key (its X25519 method has no
// encapsulate and no decapsulate) with an error, outlen 0 and no secret written; the entries are logged.
func TestX25519KEMUnavailable(t *testing.T) {
	k := genKey(t, X25519)
	pub, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	kemUnavailable(t, pub, k, 32)

	r := testKEMShims(k)
	encErr, encOut, decErr, decOut, wrote := r.encErr, r.encOut, r.decErr, r.decOut, r.wrote
	for _, r := range []struct {
		op     string
		err    error
		outlen int
	}{{"encapsulate", encErr, encOut}, {"decapsulate", decErr, decOut}} {
		var e *Error
		if !errors.As(r.err, &e) || r.outlen != 0 {
			t.Fatalf("F-67: the %s shim on an X25519 key = %v, outlen %d; want an *Error and 0 (if it succeeds, the step stops for a design update)", r.op, r.err, r.outlen)
		}
		if !e.Has(libEVP, reasonOperationNotSupportedForKeyType) {
			t.Errorf("F-67: the %s shim's entries %+v lack EVP OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE", r.op, e.Entries)
		}
		t.Logf("F-67: %s shim on an X25519 key: %v; entries %+v; outlen %d", r.op, e, e.Entries, r.outlen)
	}
	if wrote {
		t.Error("F-67: a KEM shim wrote into the output buffers of an X25519 key")
	}
}

// AWS-LC's reason code the tests match with Error.Has (evp_errors.h); libEVP is errors_test.go's.
const reasonOperationNotSupportedForKeyType = 125 // EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE

// TestDecapsulateInto checks D-17's DecapsulateInto: for each ML-KEM key, into a 32-byte and a 64-byte
// SecureBuffer filled with 0xAA beforehand it returns 32 and writes the bytes Decapsulate returns for the
// same ciphertext at the start, and the rest of the buffer is zero; into a 31-byte buffer it returns an
// error, before any cgo call, and
// the buffer stays zero. A closed SecureBuffer is ErrClosed.
func TestDecapsulateInto(t *testing.T) {
	for _, alg := range []KeyAlgorithm{MLKEM512, MLKEM768, MLKEM1024} {
		t.Run(alg.String(), func(t *testing.T) {
			k := genKey(t, alg)
			ct, ss, err := k.Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			want, err := k.Decapsulate(ct)
			if err != nil || !bytes.Equal(want, ss) {
				t.Fatalf("Decapsulate: %v", err)
			}
			for _, size := range []int{32, 64} {
				sb, err := NewSecureBuffer(size)
				if err != nil {
					t.Fatal(err)
				}
				// A reused buffer: what it held before must not stay next to the new secret (D-17 item 1).
				for i := range sb.Bytes() {
					sb.Bytes()[i] = 0xAA
				}
				n, err := k.DecapsulateInto(ct, sb)
				b := sb.Bytes()
				if err != nil || n != 32 || !bytes.Equal(b[:32], want) || !allZero(b[32:]) {
					t.Errorf("DecapsulateInto a %d-byte buffer = %d, %v; buffer %x; want 32 and the secret then zeros", size, n, err, b)
				}
				sb.Close()
			}
			sb, err := NewSecureBuffer(31)
			if err != nil {
				t.Fatal(err)
			}
			noCgo(t, "DecapsulateInto a 31-byte buffer", func() {
				if n, err := k.DecapsulateInto(ct, sb); err == nil || n != 0 {
					t.Errorf("DecapsulateInto a 31-byte buffer = %d, %v; want 0 and an error", n, err)
				}
			})
			if !allZero(sb.Bytes()) {
				t.Error("DecapsulateInto wrote into a buffer too short for the secret")
			}
			sb.Close()
			if n, err := k.DecapsulateInto(ct, sb); !errors.Is(err, ErrClosed) || n != 0 {
				t.Errorf("DecapsulateInto a closed SecureBuffer = %d, %v; want ErrClosed", n, err)
			}
			if n, err := k.DecapsulateInto(ct, nil); !errors.Is(err, ErrClosed) || n != 0 {
				t.Errorf("DecapsulateInto a nil SecureBuffer = %d, %v; want ErrClosed", n, err)
			}
		})
	}
}

// TestMLKEMImplicitRejection checks FIPS 203's implicit rejection: a corrupted ciphertext (a changed first,
// middle or last byte) decapsulates without an error to a 32-byte secret that differs from the encapsulated
// one, and the same corrupted ciphertext gives the same secret again (it is derived from the key's z).
func TestMLKEMImplicitRejection(t *testing.T) {
	for _, alg := range []KeyAlgorithm{MLKEM512, MLKEM768, MLKEM1024} {
		t.Run(alg.String(), func(t *testing.T) {
			k := genKey(t, alg)
			ct, ss, err := k.Encapsulate()
			if err != nil {
				t.Fatal(err)
			}
			for _, i := range []int{0, len(ct) / 2, len(ct) - 1} {
				bad := bytes.Clone(ct)
				bad[i] ^= 0xff
				got, err := k.Decapsulate(bad)
				if err != nil {
					t.Fatalf("byte %d changed: Decapsulate returned an error (%v); implicit rejection no longer holds", i, err)
				}
				if len(got) != len(ss) || bytes.Equal(got, ss) {
					t.Fatalf("byte %d changed: rejection secret %x (%d bytes), the real one %x", i, got, len(got), ss)
				}
				again, err := k.Decapsulate(bad)
				if err != nil || !bytes.Equal(got, again) {
					t.Fatalf("byte %d changed: the rejection secret is not stable: %x, %x, %v", i, got, again, err)
				}
			}
		})
	}
}

// TestKEMSetParamsRejectsWrongKeyType checks R18 (F-08) for ML-KEM, as TestPQDSASetParamsRejectsWrongKeyType
// does for ML-DSA: AWS-LC's EVP_PKEY_CTX_kem_set_params does not check the ctx's key type. The binding's
// setter, awslc_pctx_kem_set_params, is called on an EC P-256 sign ctx and an RSA keygen ctx: it returns an
// error and the ctx is unchanged: the ECDSA signature over a SHA-256 digest from that ctx verifies with the
// standard library, and RSA-2048 keygen on that ctx succeeds. The raw setter's result on a second ctx of each
// kind is logged.
func TestKEMSetParamsRejectsWrongKeyType(t *testing.T) {
	t.Run("EC P-256 sign ctx", func(t *testing.T) {
		k := genKey(t, EC, WithGroup(P256))
		d := sha256.Sum256([]byte("kem setter"))
		setter, raw, used, sig, err := testKEMSetter(k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		if setter != 0 {
			t.Errorf("the checked setter on an EC ctx returned %d, want 0", setter)
		}
		if used != 1 || !ecdsa.VerifyASN1(stdPublic(t, k).(*ecdsa.PublicKey), d[:], sig) {
			t.Errorf("the EC ctx changed: sign rc %d, the standard library rejects its SHA-256 signature", used)
		}
		t.Logf("F-08: the unchecked EVP_PKEY_CTX_kem_set_params on an EC sign ctx returned %d", raw)
	})
	t.Run("RSA keygen ctx", func(t *testing.T) {
		setter, raw, used, _, err := testKEMSetter(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if setter != 0 {
			t.Errorf("the checked setter on an RSA ctx returned %d, want 0", setter)
		}
		if used != 1 {
			t.Error("the RSA ctx changed: RSA-2048 keygen on it failed")
		}
		t.Logf("F-08: the unchecked EVP_PKEY_CTX_kem_set_params on an RSA keygen ctx returned %d", raw)
	})
}

// TestHybridKEMNotOffered checks D-8 (F-12): X25519MLKEM768 is not a key algorithm of this binding:
// ParseKeyAlgorithmName refuses the name, and no KeyAlgorithm constant has it. ParseKeyAlgorithmName reads
// every name the enum has.
func TestHybridKEMNotOffered(t *testing.T) {
	for _, s := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024"} {
		if a, err := ParseKeyAlgorithmName(s); err == nil {
			t.Errorf("ParseKeyAlgorithmName(%q) = %v, nil; want an error", s, a)
		}
	}
	for a := KeyAlgorithm(1); a < KeyAlgorithm(len(keyNames)); a++ {
		if strings.Contains(a.String(), "X25519ML") {
			t.Errorf("KeyAlgorithm %d is %q", a, a)
		}
		if got, err := ParseKeyAlgorithmName(a.String()); err != nil || got != a {
			t.Errorf("ParseKeyAlgorithmName(%q) = %v, %v; want %v", a.String(), got, err, a)
		}
	}
}

// ---- FIPS 203 ----

// mlkemOID are the id-alg-ml-kem-* object identifiers (NIST CSOR, RFC 9935).
var mlkemOID = map[KeyAlgorithm]asn1.ObjectIdentifier{
	MLKEM512:  {2, 16, 840, 1, 101, 3, 4, 4, 1},
	MLKEM768:  {2, 16, 840, 1, 101, 3, 4, 4, 2},
	MLKEM1024: {2, 16, 840, 1, 101, 3, 4, 4, 3},
}

// mlkemPKCS8Expanded wraps an expanded decapsulation key dk in RFC 9935's PKCS#8 expandedKey form.
func mlkemPKCS8Expanded(t *testing.T, alg KeyAlgorithm, dk []byte) []byte {
	t.Helper()
	inner, err := asn1.Marshal(dk)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: mlkemOID[alg]}, inner})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// mlkemSPKI wraps an encapsulation key ek in its SubjectPublicKeyInfo.
func mlkemSPKI(t *testing.T, alg KeyAlgorithm, ek []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: mlkemOID[alg]}, asn1.BitString{Bytes: ek, BitLength: 8 * len(ek)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestMLKEMFIPS203KAT runs NIST's ACVP vectors for ML-KEM (FIPS 203), every case of both files:
//
//   - keyGen (AFT): deterministic key generation from d||z, through a test hook, gives exactly ek and dk; the
//     generated key's PKCS#8 parses back with the public API to the same key.
//   - encapDecap, encapsulation (AFT): deterministic encapsulation under ek with m, through a test hook,
//     gives exactly c and k; the public Decapsulate of c under dk gives k.
//   - encapDecap, decapsulation (VAL): the public Decapsulate of c under dk gives exactly k, for a valid c and
//     for a modified one, where k is the implicit-rejection secret.
//   - encapDecap, decapsulationKeyCheck and encapsulationKeyCheck (VAL): a dk with a modified H is refused
//     by ParsePKCS8PrivateKey; an ek whose coefficients are not reduced is refused by Encapsulate (FIPS 203
//     section 7.2's modulus check); valid keys are accepted.
func TestMLKEMFIPS203KAT(t *testing.T) {
	algs := map[string]KeyAlgorithm{"ML-KEM-512": MLKEM512, "ML-KEM-768": MLKEM768, "ML-KEM-1024": MLKEM1024}
	type tcase struct {
		TcID                  int
		TestPassed            *bool
		Reason                string
		D, Z, Ek, Dk, C, K, M string
	}
	type file struct {
		Mode       string
		TestGroups []struct {
			TgID                             int
			TestType, ParameterSet, Function string
			Tests                            []tcase
		}
	}
	var kg, ed file
	readJSON(t, "../internal/testvectors/fips203/ML-KEM-keyGen-FIPS203.json", &kg)
	readJSON(t, "../internal/testvectors/fips203/ML-KEM-encapDecap-FIPS203.json", &ed)
	count := map[string]int{}

	for _, g := range kg.TestGroups {
		alg := algs[g.ParameterSet]
		for _, c := range g.Tests {
			count["keyGen"]++
			seed := append(hexOf(t, c.D), hexOf(t, c.Z)...)
			ek, dk, der, err := testMLKEMKeygenDeterministic(alg, seed)
			if err != nil {
				t.Fatalf("keyGen tg %d tc %d: %v", g.TgID, c.TcID, err)
			}
			if !bytes.Equal(ek, hexOf(t, c.Ek)) || !bytes.Equal(dk, hexOf(t, c.Dk)) {
				t.Errorf("keyGen tg %d tc %d: ek or dk differs from the vector", g.TgID, c.TcID)
			}
			k, err := Default.ParsePKCS8PrivateKey(der)
			if err != nil {
				t.Fatalf("keyGen tg %d tc %d: the generated key's PKCS#8 does not parse: %v", g.TgID, c.TcID, err)
			}
			if typ, _ := k.Type(); typ != alg {
				t.Errorf("keyGen tg %d tc %d: parsed type %v", g.TgID, c.TcID, typ)
			}
			spki, err := k.MarshalSPKI()
			if err != nil || !bytes.Equal(spki, mlkemSPKI(t, alg, hexOf(t, c.Ek))) {
				t.Errorf("keyGen tg %d tc %d: the parsed key's SPKI differs: %v", g.TgID, c.TcID, err)
			}
			k.Close()
		}
	}

	for _, g := range ed.TestGroups {
		alg := algs[g.ParameterSet]
		for _, c := range g.Tests {
			count[g.Function]++
			switch g.Function {
			case "encapsulation":
				pub, err := Default.ParseSPKIPublicKey(mlkemSPKI(t, alg, hexOf(t, c.Ek)))
				if err != nil {
					t.Fatalf("encapsulation tg %d tc %d: ParseSPKIPublicKey: %v", g.TgID, c.TcID, err)
				}
				ct, ss, err := testMLKEMEncapsulateDeterministic(pub, hexOf(t, c.M))
				if err != nil || !bytes.Equal(ct, hexOf(t, c.C)) || !bytes.Equal(ss, hexOf(t, c.K)) {
					t.Errorf("encapsulation tg %d tc %d: c or k differs from the vector (%v)", g.TgID, c.TcID, err)
				}
				pub.Close()
				priv, err := Default.ParsePKCS8PrivateKey(mlkemPKCS8Expanded(t, alg, hexOf(t, c.Dk)))
				if err != nil {
					t.Fatalf("encapsulation tg %d tc %d: ParsePKCS8PrivateKey: %v", g.TgID, c.TcID, err)
				}
				if got, err := priv.Decapsulate(hexOf(t, c.C)); err != nil || !bytes.Equal(got, hexOf(t, c.K)) {
					t.Errorf("encapsulation tg %d tc %d: Decapsulate = %x, %v; want %s", g.TgID, c.TcID, got, err, c.K)
				}
				priv.Close()
			case "decapsulation":
				priv, err := Default.ParsePKCS8PrivateKey(mlkemPKCS8Expanded(t, alg, hexOf(t, c.Dk)))
				if err != nil {
					t.Fatalf("decapsulation tg %d tc %d: ParsePKCS8PrivateKey: %v", g.TgID, c.TcID, err)
				}
				if got, err := priv.Decapsulate(hexOf(t, c.C)); err != nil || !bytes.Equal(got, hexOf(t, c.K)) {
					t.Errorf("decapsulation tg %d tc %d (%s): Decapsulate = %x, %v; want %s", g.TgID, c.TcID, c.Reason, got, err, c.K)
				}
				priv.Close()
			case "decapsulationKeyCheck":
				priv, err := Default.ParsePKCS8PrivateKey(mlkemPKCS8Expanded(t, alg, hexOf(t, c.Dk)))
				if (err == nil) != *c.TestPassed {
					t.Errorf("decapsulationKeyCheck tg %d tc %d (%s): ParsePKCS8PrivateKey: %v", g.TgID, c.TcID, c.Reason, err)
				}
				priv.Close()
			case "encapsulationKeyCheck":
				pub, err := Default.ParseSPKIPublicKey(mlkemSPKI(t, alg, hexOf(t, c.Ek)))
				if err == nil {
					_, _, err = pub.Encapsulate()
					pub.Close()
				}
				if (err == nil) != *c.TestPassed {
					t.Errorf("encapsulationKeyCheck tg %d tc %d (%s): parse and Encapsulate: %v", g.TgID, c.TcID, c.Reason, err)
				}
			default:
				t.Fatalf("tg %d: function %q", g.TgID, g.Function)
			}
		}
	}
	want := map[string]int{"keyGen": 75, "encapsulation": 75, "decapsulation": 30, "decapsulationKeyCheck": 30, "encapsulationKeyCheck": 30}
	for f, n := range want {
		if count[f] != n {
			t.Errorf("ran %d %s cases, want %d", count[f], f, n)
		}
	}
	t.Logf("FIPS 203 ACVP: %v", count)
}

// ---- Key agreement ----

// TestDeriveCofactorModeUnavailable checks D-17: Derive with CofactorMode set returns ErrUnavailable, no
// output and no cgo call, on P-256 and X25519 keys (AWS-LC has no cofactor ECDH). With nil options and with
// CofactorMode false, P-256, P-384, P-521 and X25519 derive, both ways and against a public-only peer, the
// secret crypto/ecdh computes for the same pair.
func TestDeriveCofactorModeUnavailable(t *testing.T) {
	for _, c := range []struct {
		alg  KeyAlgorithm
		opts []KeyOption
	}{{X25519, nil}, {EC, []KeyOption{WithGroup(P256)}}} {
		a, b := genKey(t, c.alg, c.opts...), genKey(t, c.alg, c.opts...)
		noCgo(t, c.alg.String()+" Derive with CofactorMode", func() {
			if s, err := a.Derive(b, &DeriveOptions{CofactorMode: true}); !errors.Is(err, ErrUnavailable) || s != nil {
				t.Errorf("%v: Derive with CofactorMode = %x, %v; want ErrUnavailable and no output", c.alg, s, err)
			}
		})
	}
	for _, c := range []struct {
		name string
		alg  KeyAlgorithm
		opts []KeyOption
	}{
		{"P-256", EC, []KeyOption{WithGroup(P256)}}, {"P-384", EC, []KeyOption{WithGroup(P384)}},
		{"P-521", EC, []KeyOption{WithGroup(P521)}}, {"X25519", X25519, nil},
	} {
		a, b := genKey(t, c.alg, c.opts...), genKey(t, c.alg, c.opts...)
		want := stdECDH(t, a, b)
		for _, o := range []*DeriveOptions{nil, {}} {
			ab, err := a.Derive(b, o)
			if err != nil || !bytes.Equal(ab, want) {
				t.Errorf("%s %+v: a.Derive(b) = %x, %v; crypto/ecdh says %x", c.name, o, ab, err, want)
			}
			bpub, err := b.Public()
			if err != nil {
				t.Fatal(err)
			}
			ab2, err := a.Derive(bpub, o)
			bpub.Close()
			if err != nil || !bytes.Equal(ab2, want) {
				t.Errorf("%s: a.Derive(b's public key) = %x, %v", c.name, ab2, err)
			}
			ba, err := b.Derive(a, o)
			if err != nil || !bytes.Equal(ba, want) {
				t.Errorf("%s: b.Derive(a) = %x, %v", c.name, ba, err)
			}
		}
	}
}

// stdECDH computes a's and b's shared secret with crypto/ecdh from a's private and b's public key.
func stdECDH(t *testing.T, a, b *Key) []byte {
	t.Helper()
	var priv *ecdh.PrivateKey
	switch p := stdPrivate(t, a).(type) {
	case *ecdh.PrivateKey:
		priv = p
	case *ecdsa.PrivateKey:
		var err error
		if priv, err = p.ECDH(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("private key %T", p)
	}
	var pub *ecdh.PublicKey
	switch p := stdPublic(t, b).(type) {
	case *ecdh.PublicKey:
		pub = p
	case *ecdsa.PublicKey:
		var err error
		if pub, err = p.ECDH(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("public key %T", p)
	}
	s, err := priv.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestDeriveRejectsMismatchedPeer checks R13 in a child process, so that a pairing that made AWS-LC abort
// would fail this test only: Derive refuses, in Go and before any cgo call, a peer on another curve, an EC key
// against an X25519 peer and the reverse, an RSA and an ML-KEM peer, a closed and a nil peer, a key with no
// private half, and a key type that has no agreement.
func TestDeriveRejectsMismatchedPeer(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	p256, p384 := genKey(t, EC, WithGroup(P256)), genKey(t, EC, WithGroup(P384))
	x, x2 := genKey(t, X25519), genKey(t, X25519)
	rsaKey, kem, ed := genKey(t, RSA), genKey(t, MLKEM768), genKey(t, Ed25519)
	closed := genKey(t, EC, WithGroup(P256))
	closed.Close()
	p256pub, err := p256.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer p256pub.Close()
	for _, c := range []struct {
		name    string
		k, peer *Key
		closed  bool
	}{
		{"P-256 with a P-384 peer", p256, p384, false},
		{"P-384 with a P-256 peer", p384, p256, false},
		{"P-256 with an X25519 peer", p256, x, false},
		{"X25519 with a P-256 peer", x, p256, false},
		{"P-256 with an RSA peer", p256, rsaKey, false},
		{"P-256 with an ML-KEM-768 peer", p256, kem, false},
		{"X25519 with an Ed25519 peer", x, ed, false},
		{"RSA with an RSA peer", rsaKey, rsaKey, false},
		{"ML-KEM-768 with an ML-KEM-768 peer", kem, kem, false},
		{"Ed25519 with an Ed25519 peer", ed, ed, false},
		{"a public P-256 key", p256pub, p256, false},
		{"P-256 with a closed peer", p256, closed, true},
		{"X25519 with a nil peer", x, nil, true},
		{"a closed key", closed, p256, true},
	} {
		noCgo(t, c.name, func() {
			s, err := c.k.Derive(c.peer, nil)
			if err == nil || s != nil {
				t.Errorf("%s: Derive = %x, %v; want an error", c.name, s, err)
			}
			if c.closed != errors.Is(err, ErrClosed) {
				t.Errorf("%s: Derive error %v; ErrClosed %v, want %v", c.name, err, !c.closed, c.closed)
			}
		})
	}
	if s, err := x.Derive(x2, nil); err != nil || len(s) != 32 {
		t.Fatalf("a matched X25519 pair: %x, %v", s, err)
	}
}

// TestDeriveSharedKey checks DeriveSharedKey against crypto/hkdf's construction: HKDF-SHA-256 with no salt
// and the context as info. An empty secret is an error.
func TestDeriveSharedKey(t *testing.T) {
	a, b := genKey(t, X25519), genKey(t, X25519)
	s, err := a.Derive(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := DeriveSharedKey(s, "enc", 32)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hkdf.Key(sha256.New, s, nil, "enc", 32)
	if err != nil || !bytes.Equal(k1, want) {
		t.Fatalf("DeriveSharedKey = %x; crypto/hkdf's HKDF-SHA-256 says %x (%v)", k1, want, err)
	}
	k2, err := DeriveSharedKey(s, "mac", 32)
	if err != nil || bytes.Equal(k1, k2) {
		t.Errorf("two contexts gave the same key: %x, %v", k2, err)
	}
	for _, sec := range [][]byte{nil, {}} {
		if _, err := DeriveSharedKey(sec, "enc", 32); err == nil {
			t.Error("DeriveSharedKey of an empty secret succeeded")
		}
	}
}

// TestWycheproofX25519 runs Wycheproof's x25519_test.json (518 cases). The raw 32-byte keys are wrapped in
// PKCS#8 and SPKI with the standard library (whose X25519 NewPublicKey checks only the length, so every edge
// case point reaches AWS-LC unchanged) and loaded with the binding's DER parsers. A valid case gives the
// expected secret; an invalid one fails at ParseSPKIPublicKey or Derive; an acceptable one does either, and
// the test logs which.
func TestWycheproofX25519(t *testing.T) {
	var v struct {
		NumberOfTests int
		TestGroups    []struct {
			Curve string
			Tests []struct {
				TcID                                     int
				Comment, Public, Private, Shared, Result string
				Flags                                    []string
			}
		}
	}
	readJSON(t, "../internal/testvectors/wycheproof/v1/x25519_test.json", &v)
	n, acceptOK, acceptFail := 0, 0, 0
	for _, g := range v.TestGroups {
		if g.Curve != "curve25519" {
			t.Fatalf("curve %q", g.Curve)
		}
		for _, c := range g.Tests {
			n++
			sp, err := ecdh.X25519().NewPrivateKey(hexOf(t, c.Private))
			if err != nil {
				t.Fatalf("tcId %d: crypto/ecdh refuses the private key: %v", c.TcID, err)
			}
			pp, err := ecdh.X25519().NewPublicKey(hexOf(t, c.Public))
			if err != nil {
				t.Fatalf("tcId %d: crypto/ecdh refuses the public key: %v", c.TcID, err)
			}
			got, err := wycheproofDerive(t, sp, pp)
			acceptOK, acceptFail = judgeAgreement(t, "tcId "+itoa(c.TcID)+" ("+c.Comment+")", c.Result, got, err, hexOf(t, c.Shared), acceptOK, acceptFail)
		}
	}
	if n != v.NumberOfTests {
		t.Fatalf("ran %d tests, the file has %d", n, v.NumberOfTests)
	}
	t.Logf("Wycheproof X25519: %d cases; acceptable: %d derived the expected secret, %d refused", n, acceptOK, acceptFail)
}

func itoa(i int) string { return big.NewInt(int64(i)).String() }

// wycheproofDerive loads the private key priv through PKCS#8 and the peer through SPKI (pubDER, or pub
// marshalled), and derives.
func wycheproofDerive(t *testing.T, priv any, pub any) ([]byte, error) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	k, err := Default.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey of a vector's private key: %v", err)
	}
	defer k.Close()
	spki, ok := pub.([]byte)
	if !ok {
		if spki, err = x509.MarshalPKIXPublicKey(pub); err != nil {
			t.Fatalf("x509.MarshalPKIXPublicKey: %v", err)
		}
	}
	peer, err := Default.ParseSPKIPublicKey(spki)
	if err != nil {
		return nil, err
	}
	defer peer.Close()
	return k.Derive(peer, nil)
}

// judgeAgreement applies a Wycheproof verdict to one derivation.
func judgeAgreement(t *testing.T, what, result string, got []byte, err error, want []byte, acceptOK, acceptFail int) (int, int) {
	t.Helper()
	switch result {
	case "valid":
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: valid: Derive = %x, %v; want %x", what, got, err, want)
		}
	case "invalid":
		if err == nil {
			t.Errorf("%s: invalid: Derive = %x, nil; want an error", what, got)
		}
	case "acceptable":
		switch {
		case err != nil:
			acceptFail++
		case bytes.Equal(got, want):
			acceptOK++
		default:
			t.Errorf("%s: acceptable: Derive = %x; want %x or an error", what, got, want)
		}
	default:
		t.Fatalf("%s: result %q", what, result)
	}
	return acceptOK, acceptFail
}

// TestWycheproofECDH runs Wycheproof's ecdh_secp{224,256,384,521}r1_test.json, whose public keys are SPKI DER,
// passed unchanged to ParseSPKIPublicKey, so AWS-LC judges every malformed or off-curve point. The private
// scalar is padded to the curve's size and wrapped in PKCS#8 with the standard library. The verdicts are
// TestWycheproofX25519's, with one recorded exception: an "invalid" case flagged NoCofactor (one per curve: an
// SPKI with explicit curve parameters that omit the optional-in-ASN.1 cofactor, which RFC 3279 requires) is
// read by AWS-LC's SPKI parser as the named curve, and must derive exactly the expected secret.
func TestWycheproofECDH(t *testing.T) {
	curves := map[string]elliptic.Curve{
		"secp224r1": elliptic.P224(), "secp256r1": elliptic.P256(), "secp384r1": elliptic.P384(), "secp521r1": elliptic.P521(),
	}
	total := 0
	for _, name := range []string{"secp224r1", "secp256r1", "secp384r1", "secp521r1"} {
		var v struct {
			NumberOfTests int
			TestGroups    []struct {
				Curve, Encoding string
				Tests           []struct {
					TcID                                     int
					Comment, Public, Private, Shared, Result string
					Flags                                    []string
				}
			}
		}
		readJSON(t, "../internal/testvectors/wycheproof/v1/ecdh_"+name+"_test.json", &v)
		n, acceptOK, acceptFail, noCofactor := 0, 0, 0, 0
		curve := curves[name]
		size := (curve.Params().BitSize + 7) / 8
		for _, g := range v.TestGroups {
			if g.Curve != name || g.Encoding != "asn" {
				t.Fatalf("%s: group curve %q encoding %q", name, g.Curve, g.Encoding)
			}
			for _, c := range g.Tests {
				n++
				d := new(big.Int).SetBytes(hexOf(t, c.Private))
				if d.BitLen() > 8*size {
					t.Fatalf("%s tcId %d: the scalar is longer than the curve", name, c.TcID)
				}
				sp, err := ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, size)))
				if err != nil {
					t.Fatalf("%s tcId %d: crypto/ecdsa refuses the private key: %v", name, c.TcID, err)
				}
				got, err := wycheproofDerive(t, sp, hexOf(t, c.Public))
				what := name + " tcId " + itoa(c.TcID) + " (" + c.Comment + ")"
				if c.Result == "invalid" && slices.Contains(c.Flags, "NoCofactor") {
					noCofactor++
					if err != nil || !bytes.Equal(got, hexOf(t, c.Shared)) {
						t.Errorf("%s: NoCofactor: Derive = %x, %v; want the expected secret %s (read as the named curve)", what, got, err, c.Shared)
					}
					t.Logf("%s: invalid in Wycheproof (no cofactor in explicit parameters); AWS-LC reads it as %s and derives the expected secret", what, name)
					continue
				}
				acceptOK, acceptFail = judgeAgreement(t, what, c.Result, got, err, hexOf(t, c.Shared), acceptOK, acceptFail)
			}
		}
		if n != v.NumberOfTests {
			t.Fatalf("%s: ran %d tests, the file has %d", name, n, v.NumberOfTests)
		}
		if noCofactor != 1 {
			t.Errorf("%s: %d invalid NoCofactor cases, want 1", name, noCofactor)
		}
		total += n
		t.Logf("Wycheproof ECDH %s: %d cases; acceptable: %d derived the expected secret, %d refused", name, n, acceptOK, acceptFail)
	}
	if total != 714+612+1047+916 {
		t.Fatalf("ran %d ECDH cases", total)
	}
}

// TestDeriveLockOrder checks that Derive takes its two keys' read locks in one fixed order (by address), so
// that a.Derive(b) and b.Derive(a) cannot deadlock behind a Close of each (R9). It builds the race
// deterministically: lo and hi are the two keys by address. The test holds lo's read lock, as a Derive
// between them does first, and a Close of lo waits. hi.Derive(lo) then waits for lo without holding hi's lock,
// so a Close of hi finishes at once. Locks taken in argument order would hold hi's lock while waiting for lo,
// and the Close of hi would block until lo is released.
func TestDeriveLockOrder(t *testing.T) {
	a, b := genKey(t, X25519), genKey(t, X25519)
	lo, hi := a, b
	if uintptr(unsafe.Pointer(b)) < uintptr(unsafe.Pointer(a)) {
		lo, hi = b, a
	}
	lo.mu.RLock()
	released := false
	release := func() {
		if !released {
			released = true
			lo.mu.RUnlock()
		}
	}
	defer release()
	closedLo := make(chan error, 1)
	go func() { closedLo <- lo.Close() }()
	time.Sleep(50 * time.Millisecond) // the Close of lo is now waiting for the read lock the test holds
	derived := make(chan error, 1)
	go func() { _, err := hi.Derive(lo, nil); derived <- err }()
	time.Sleep(50 * time.Millisecond) // hi.Derive(lo) is now waiting for lo
	closedHi := make(chan error, 1)
	go func() { closedHi <- hi.Close() }()
	waitFor := []chan error{closedLo, derived}
	select {
	case err := <-closedHi:
		if err != nil {
			t.Errorf("Close of hi: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Close of hi blocked while hi.Derive(lo) waited for lo: Derive held hi's lock first, so a crossed Derive and Close deadlock")
		waitFor = append(waitFor, closedHi)
	}
	release()
	for _, c := range waitFor {
		select {
		case err := <-c:
			if err != nil && !errors.Is(err, ErrClosed) {
				t.Errorf("after the release: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a call did not return after the read lock was released")
		}
	}
}

// TestAsymCgoCalls is the cgo budget of this file's operations (R1): Encrypt and Decrypt without a label,
// Encapsulate, Decapsulate, DecapsulateInto and Derive are one cgo call each. With a label, OAEP takes three:
// the label's copy into the arena, the shim, and the arena's free.
func TestAsymCgoCalls(t *testing.T) {
	r := genKey(t, RSA)
	ct := mustEncrypt(t, r, []byte("m"), nil)
	lct := mustEncrypt(t, r, []byte("m"), &OAEPOptions{Label: []byte("l")})
	kem := genKey(t, MLKEM768)
	kct, _, err := kem.Encapsulate()
	if err != nil {
		t.Fatal(err)
	}
	sb, err := NewSecureBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	a, b := genKey(t, EC, WithGroup(P256)), genKey(t, EC, WithGroup(P256))
	for _, c := range []struct {
		name string
		want int64
		f    func() error
	}{
		{"Encrypt", 1, func() error { _, err := r.Encrypt([]byte("m"), nil); return err }},
		{"Decrypt", 1, func() error { _, err := r.Decrypt(ct, nil); return err }},
		{"Encrypt with a label", 3, func() error { _, err := r.Encrypt([]byte("m"), &OAEPOptions{Label: []byte("l")}); return err }},
		{"Decrypt with a label", 3, func() error { _, err := r.Decrypt(lct, &OAEPOptions{Label: []byte("l")}); return err }},
		{"Encapsulate", 1, func() error { _, _, err := kem.Encapsulate(); return err }},
		{"Decapsulate", 1, func() error { _, err := kem.Decapsulate(kct); return err }},
		{"DecapsulateInto", 1, func() error { _, err := kem.DecapsulateInto(kct, sb); return err }},
		{"Derive", 1, func() error { _, err := a.Derive(b, nil); return err }},
	} {
		before := runtime.NumCgoCall()
		if err := c.f(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if d := runtime.NumCgoCall() - before; d != c.want {
			t.Errorf("%s made %d cgo calls, want %d", c.name, d, c.want)
		}
	}
}
