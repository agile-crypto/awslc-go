//go:build cgo

package awslc

import (
	"errors"
	"strings"
	"testing"
)

// TestStructuralVerdictMatchesReality is ossl-go's test of the same name, ported without its testing.Short
// skip: for each capability, Supports (the structural check) agrees with the trial (the real operation),
// in both directions, in this flavour. The rejections are combinations whose parts are all available.
func TestStructuralVerdictMatchesReality(t *testing.T) {
	caps := []Capability{
		SignatureCapability{Key: EC, Curve: P256, Digest: SHA256},
		SignatureCapability{Key: EC, Curve: P384, Digest: SHA384},
		SignatureCapability{Key: EC, Curve: P256, Digest: SHA256, Format: SignatureP1363},
		SignatureCapability{Key: EC, Curve: P256, Digest: SHA256, Deterministic: true},
		SignatureCapability{Key: Ed25519},
		SignatureCapability{Key: Ed25519, Context: true},
		SignatureCapability{Key: Ed25519, Prehash: true},
		SignatureCapability{Key: Ed25519, Prehash: true, Context: true},
		SignatureCapability{Key: MLDSA65},
		SignatureCapability{Key: MLDSA65, Context: true},
		SignatureCapability{Key: MLDSA65, Deterministic: true},
		SignatureCapability{Key: RSA, Digest: SHA256},
		SignatureCapability{Key: RSA, Digest: SHA256, Padding: RSAPKCS1v15},
		// Rejections, to confirm agreement in both directions.
		SignatureCapability{Key: Ed25519, Digest: SHA256},
		SignatureCapability{Key: EC, Curve: P256, Digest: SHAKE256},
		SignatureCapability{Key: EC, Curve: P256, Digest: SHA256, Prehash: true},
		SignatureCapability{Key: MLDSA65, Format: SignatureP1363},
		AEADCapability{Cipher: AES256GCM},
		AEADCapability{Cipher: AES192GCM},
		AEADCapability{Cipher: AES128GCM, RandomNonce: true},
		AEADCapability{Cipher: AES192GCM, RandomNonce: true},
		AEADCapability{Cipher: AES128CCM, IVBytes: 7, TagBytes: 4},
		AEADCapability{Cipher: ChaCha20Poly1305},
		AEADCapability{Cipher: AES256GCM, TagBytes: 4},
		CipherCapability{Cipher: AES128CBC},
		CipherCapability{Cipher: AES256CTR},
		CipherCapability{Cipher: AES128CBC, Padding: PaddingNone},
		KEMCapability{Key: MLKEM768},
		KEMCapability{Key: RSA},
		KEMCapability{Key: X25519},
		AgreementCapability{Key: EC, Curve: P256},
		AgreementCapability{Key: X25519},
		AgreementCapability{Key: EC, Curve: P256, CofactorMode: true},
	}
	for _, c := range caps {
		structural := Default.Supports(c) == nil
		actual := c.trial(Default) == nil
		if structural != actual {
			t.Errorf("%s: Supports said %v but the real operation said %v", c.describe(), structural, actual)
		}
	}
}

// TestTablesMatchLibrary re-runs every entry of this flavour's own table (defaultTable in the default
// flavour, fipsTable in the FIPS flavour) with VerifyCapability under General, and every entry of
// defaultTable in both: an entry is in the table only because it works (DESIGN 6.7). In the FIPS flavour,
// the default-table entries D-18 refuses there (ChaCha20-Poly1305, ML-DSA with a context) fail with
// ErrUnavailable instead, and no other entry fails.
func TestTablesMatchLibrary(t *testing.T) {
	if len(defaultTable) == 0 || len(fipsTable) == 0 {
		t.Fatalf("defaultTable has %d entries and fipsTable %d", len(defaultTable), len(fipsTable))
	}
	seen := map[string]bool{}
	for _, e := range defaultTable {
		if seen[e.id] {
			t.Errorf("defaultTable lists %s twice", e.id)
		}
		seen[e.id] = true
		err := Default.VerifyCapability(e.cap)
		if fipsBuild && fipsRefused(e.cap) {
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s (%s): VerifyCapability in the FIPS flavour = %v, want ErrUnavailable (D-18)", e.id, e.cap.describe(), err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s (%s): VerifyCapability = %v", e.id, e.cap.describe(), err)
		}
	}
	for _, e := range fipsTable {
		if !seen[e.id] {
			t.Errorf("fipsTable entry %s is not in defaultTable", e.id)
		}
		if err := Default.VerifyCapability(e.cap); err != nil {
			t.Errorf("fipsTable %s (%s): VerifyCapability = %v", e.id, e.cap.describe(), err)
		}
	}
	t.Logf("defaultTable: %d entries; fipsTable: %d entries; %s flavour", len(defaultTable), len(fipsTable),
		map[bool]string{false: "default", true: "FIPS"}[fipsBuild])
}

// fipsRefused reports whether D-18 refuses c in the FIPS flavour: ChaCha20-Poly1305 (item 7) and ML-DSA
// with a signing context (item 2).
func fipsRefused(c Capability) bool {
	switch v := c.(type) {
	case AEADCapability:
		return v.Cipher == ChaCha20Poly1305
	case SignatureCapability:
		return isMLDSA(v.Key) && v.Context
	}
	return false
}

// TestRSAKEMNotInTables checks that neither table has an RSA KEM (D-10, F-43), an X25519 KEM (D-17), a
// hybrid X25519MLKEM768 KEM (D-8, F-12) or a cofactor ECDH entry, and that each is false (Supports and
// VerifyCapability) in this flavour. X25519MLKEM768 has no KeyAlgorithm: ParseKeyAlgorithmName refuses it,
// so no capability can name it (D-4).
func TestRSAKEMNotInTables(t *testing.T) {
	never := []Capability{
		KEMCapability{Key: RSA},
		KEMCapability{Key: X25519},
		AgreementCapability{Key: EC, Curve: P256, CofactorMode: true},
		AgreementCapability{Key: EC, Curve: P384, CofactorMode: true},
	}
	for _, table := range []struct {
		name    string
		entries []tableEntry
	}{{"defaultTable", defaultTable}, {"fipsTable", fipsTable}} {
		for _, e := range table.entries {
			switch v := e.cap.(type) {
			case KEMCapability:
				if v.Key != MLKEM512 && v.Key != MLKEM768 && v.Key != MLKEM1024 {
					t.Errorf("%s: %s is a %v KEM; only ML-KEM is offered", table.name, e.id, v.Key)
				}
			case AgreementCapability:
				if v.CofactorMode {
					t.Errorf("%s: %s is cofactor ECDH", table.name, e.id)
				}
			}
			if strings.Contains(strings.ToLower(e.id), "x25519-mlkem") || strings.Contains(strings.ToLower(e.id), "hybrid") {
				t.Errorf("%s: %s is a hybrid entry", table.name, e.id)
			}
		}
	}
	for _, c := range never {
		if err := Default.Supports(c); err == nil {
			t.Errorf("Supports(%s) = nil, want false", c.describe())
		}
		if err := Default.VerifyCapability(c); err == nil {
			t.Errorf("VerifyCapability(%s) = nil, want false", c.describe())
		}
	}
	for _, s := range []string{"X25519MLKEM768", "X25519-ML-KEM-768", "ML-KEM-768-X25519"} {
		if k, err := ParseKeyAlgorithmName(s); err == nil {
			t.Errorf("ParseKeyAlgorithmName(%q) = %v, want an error", s, k)
		}
	}
}

// TestSupportsRejectsMalformedCapabilities checks the structural rules on malformed input and a nil
// capability, as ossl-go's test of the same name does, and that a closed or nil Context is ErrClosed.
func TestSupportsRejectsMalformedCapabilities(t *testing.T) {
	cases := map[string]Capability{
		"no key algorithm":      SignatureCapability{},
		"EC without a curve":    SignatureCapability{Key: EC, Digest: SHA256},
		"curve on a non-EC key": SignatureCapability{Key: Ed25519, Curve: P256},
		"unknown key algorithm": SignatureCapability{Key: KeyAlgorithm(99)},
		"unknown curve":         SignatureCapability{Key: EC, Curve: Curve(99), Digest: SHA256},
		"unknown digest":        SignatureCapability{Key: EC, Curve: P256, Digest: DigestName(99)},
		"KEM key that signs":    SignatureCapability{Key: MLKEM768},
		"no AEAD cipher":        AEADCapability{},
		"AEAD that is CBC":      AEADCapability{Cipher: AES256CBC},
		"wrong AEAD key length": AEADCapability{Cipher: AES256GCM, KeyBytes: 3},
		"no cipher":             CipherCapability{},
		"cipher that is GCM":    CipherCapability{Cipher: AES256GCM},
		"KEM with no key":       KEMCapability{},
		"KEM with an EC key":    KEMCapability{Key: EC},
		"agreement with ML-KEM": AgreementCapability{Key: MLKEM768},
		"EC agreement no curve": AgreementCapability{Key: EC},
	}
	for desc, c := range cases {
		if err := Default.Supports(c); err == nil {
			t.Errorf("%s: accepted", desc)
		}
	}
	if err := Default.Supports(nil); err == nil {
		t.Error("Supports(nil) accepted")
	}
	if err := Default.VerifyCapability(nil); err == nil {
		t.Error("VerifyCapability(nil) accepted")
	}
	closed, _ := NewContext(General)
	closed.Close()
	var nilCtx *Context
	for _, c := range []*Context{closed, nilCtx} {
		if err := c.Supports(AEADCapability{Cipher: AES256GCM}); !errors.Is(err, ErrClosed) {
			t.Errorf("Supports on a closed or nil Context = %v, want ErrClosed", err)
		}
		if err := c.VerifyCapability(AEADCapability{Cipher: AES256GCM}); !errors.Is(err, ErrClosed) {
			t.Errorf("VerifyCapability on a closed or nil Context = %v, want ErrClosed", err)
		}
	}
}
