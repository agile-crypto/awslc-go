//go:build cgo

package awslc

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Expected NIDs and sizes, written out from AWS-LC v5.18.0's include/openssl/nid.h, aead.h and cipher.h, so
// they do not come from the code under test. Every constant of every enum must have a row: a constant added
// without one fails the count check.
var (
	wantDigest = map[DigestName]struct{ nid, size int }{
		SHA1: {64, 20}, SHA224: {675, 28}, SHA256: {672, 32}, SHA384: {673, 48}, SHA512: {674, 64},
		SHA512_224: {978, 28}, SHA512_256: {962, 32},
		SHA3_224: {965, 28}, SHA3_256: {966, 32}, SHA3_384: {967, 48}, SHA3_512: {968, 64},
		// XOFs: AWS-LC gives them md_size 0 (crypto/fipsmodule/digest/digests.c:410, EVP_shake128).
		SHAKE128: {979, 0}, SHAKE256: {980, 0}, MD5: {4, 16},
	}
	wantCipher = map[CipherName]struct{ nid, keyLen int }{
		AES128GCM: {895, 16}, AES192GCM: {898, 24}, AES256GCM: {901, 32},
		AES128CCM: {896, 16}, AES192CCM: {899, 24}, AES256CCM: {902, 32},
		AES128CBC: {419, 16}, AES192CBC: {423, 24}, AES256CBC: {427, 32},
		AES128CTR: {904, 16}, AES192CTR: {905, 24}, AES256CTR: {906, 32},
		AES128Wrap: {788, 16}, AES192Wrap: {789, 24}, AES256Wrap: {790, 32},
		AES128WrapPad: {897, 16}, AES192WrapPad: {900, 24}, AES256WrapPad: {903, 32},
		ChaCha20Poly1305: {950, 32},
	}
	wantMAC = map[MACName]int{HMAC: 855, CMAC: 894}
	wantKey = map[KeyAlgorithm]int{
		RSA: 6, EC: 408, Ed25519: 949, X25519: 948,
		MLKEM512: 988, MLKEM768: 989, MLKEM1024: 990, MLDSA44: 994, MLDSA65: 995, MLDSA87: 996,
	}
	wantCurve = map[Curve]struct{ nid, bits int }{
		P224: {713, 224}, P256: {415, 256}, P384: {715, 384}, P521: {716, 521},
	}
)

// TestNamesResolve resolves every constant through the C switch the shims use and checks it against the
// header values above; then checks that Parse*Name reverses String and refuses names AWS-LC does not have.
func TestNamesResolve(t *testing.T) {
	check := func(kind string, n, want int) {
		t.Helper()
		if n != want {
			t.Errorf("%s: %d constants, %d expected rows: every constant needs a row", kind, n, want)
		}
	}
	check("DigestName", len(digestNames)-1, len(wantDigest))
	check("CipherName", len(cipherNames)-1, len(wantCipher))
	check("MACName", len(macNames)-1, len(wantMAC))
	check("KeyAlgorithm", len(keyNames)-1, len(wantKey))
	check("Curve", len(curveNames)-1, len(wantCurve))

	for d, w := range wantDigest {
		nid, size, sn, ok := testNameInfo(nameKindDigest, int(d))
		if !ok || nid != w.nid || size != w.size || sn == "" {
			t.Errorf("%s resolves to ok %v, NID %d (%q), size %d; want NID %d, size %d", d, ok, nid, sn, size, w.nid, w.size)
		}
		if p, err := ParseDigestName(d.String()); err != nil || p != d {
			t.Errorf("ParseDigestName(%q) = %v, %v", d.String(), p, err)
		}
	}
	for c, w := range wantCipher {
		nid, keyLen, sn, ok := testNameInfo(nameKindCipher, int(c))
		if !ok || nid != w.nid || keyLen != w.keyLen || sn == "" {
			t.Errorf("%s resolves to ok %v, NID %d (%q), key %d; want NID %d, key %d", c, ok, nid, sn, keyLen, w.nid, w.keyLen)
		}
		if p, err := ParseCipherName(c.String()); err != nil || p != c {
			t.Errorf("ParseCipherName(%q) = %v, %v", c.String(), p, err)
		}
	}
	for m, w := range wantMAC {
		nid, _, sn, ok := testNameInfo(nameKindMAC, int(m))
		if !ok || nid != w || sn == "" {
			t.Errorf("%s resolves to ok %v, NID %d (%q); want NID %d", m, ok, nid, sn, w)
		}
		if p, err := ParseMACName(m.String()); err != nil || p != m {
			t.Errorf("ParseMACName(%q) = %v, %v", m.String(), p, err)
		}
	}
	for k, w := range wantKey {
		nid, _, sn, ok := testNameInfo(nameKindKey, int(k))
		if !ok || nid != w || sn == "" {
			t.Errorf("%s resolves to ok %v, NID %d (%q); want NID %d", k, ok, nid, sn, w)
		}
		if p, err := ParseKeyAlgorithm(k.String()); err != nil || p != k {
			t.Errorf("ParseKeyAlgorithm(%q) = %v, %v", k.String(), p, err)
		}
	}
	for c, w := range wantCurve {
		nid, bits, sn, ok := testNameInfo(nameKindCurve, int(c))
		if !ok || nid != w.nid || bits != w.bits || sn == "" {
			t.Errorf("%s resolves to ok %v, NID %d (%q), %d bits; want NID %d, %d bits", c, ok, nid, sn, bits, w.nid, w.bits)
		}
		if p, err := ParseCurve(c.String()); err != nil || p != c {
			t.Errorf("ParseCurve(%q) = %v, %v", c.String(), p, err)
		}
	}

	// The C switch refuses ids outside the enums.
	for _, k := range []int{nameKindDigest, nameKindCipher, nameKindMAC, nameKindKey, nameKindCurve} {
		for _, id := range []int{0, -1, 1000} {
			if _, _, _, ok := testNameInfo(k, id); ok {
				t.Errorf("kind %d id %d resolved", k, id)
			}
		}
	}

	// Names ossl-go has and AWS-LC v5.18.0 does not, and names nobody has, are refused by every parser.
	for _, s := range []string{
		"ED448", "X448", "SLH-DSA-SHA2-128s", "AES-128-OCB", "ARGON2ID", "KMAC-128", "GMAC",
		"BLAKE2B-512", "SM3", "SM4-CBC", "CAMELLIA-128-CBC", "X25519MLKEM768", "secp256k1",
		"", "sha2-256", "SHA256", "AES-256-GCM ", "no-such-name",
	} {
		if v, err := ParseDigestName(s); err == nil {
			t.Errorf("ParseDigestName(%q) = %v", s, v)
		}
		if v, err := ParseCipherName(s); err == nil {
			t.Errorf("ParseCipherName(%q) = %v", s, v)
		}
		if v, err := ParseMACName(s); err == nil {
			t.Errorf("ParseMACName(%q) = %v", s, v)
		}
		if v, err := ParseKeyAlgorithm(s); err == nil {
			t.Errorf("ParseKeyAlgorithm(%q) = %v", s, v)
		}
		if v, err := ParseCurve(s); err == nil {
			t.Errorf("ParseCurve(%q) = %v", s, v)
		}
	}
	if s := DigestName(0).String(); s != "DigestName(0)" {
		t.Errorf("DigestName(0).String() = %q", s)
	}

	// String of the first value past each enum, and of 0 and -1, is Type(value), never a name or a panic.
	for _, c := range []struct {
		typ  string
		n    int
		name func(int) string
	}{
		{"DigestName", len(wantDigest), func(v int) string { return DigestName(v).String() }},
		{"CipherName", len(wantCipher), func(v int) string { return CipherName(v).String() }},
		{"MACName", len(wantMAC), func(v int) string { return MACName(v).String() }},
		{"KeyAlgorithm", len(wantKey), func(v int) string { return KeyAlgorithm(v).String() }},
		{"Curve", len(wantCurve), func(v int) string { return Curve(v).String() }},
	} {
		for _, v := range []int{c.n + 1, 0, -1} {
			want := c.typ + "(" + strconv.Itoa(v) + ")"
			var got string
			func() {
				defer func() {
					if r := recover(); r != nil {
						got = fmt.Sprint("panic: ", r)
					}
				}()
				got = c.name(v)
			}()
			if got != want {
				t.Errorf("%s(%d).String() = %q, want %q", c.typ, v, got, want)
			}
		}
		if got := c.name(c.n); strings.Contains(got, "(") {
			t.Errorf("%s(%d).String() = %q: the last constant has no name", c.typ, c.n, got)
		}
	}
}
