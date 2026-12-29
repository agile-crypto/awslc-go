//go:build cgo

package awslc

import (
	"errors"
	"runtime"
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

// TestCapabilityTrialCgoCalls is the trials' cgo budget (R1, R7): each trial runs every step of its
// operation, one cgo call each (key generation, sign and verify; NewAEAD, seal and open; and the frees), so
// a trial that stopped early, before its verify or its round trip, is caught. The counts are those of the
// binding's own calls, the same in both flavours.
func TestCapabilityTrialCgoCalls(t *testing.T) {
	for _, c := range []struct {
		cap   Capability
		calls int64
	}{
		{SignatureCapability{Key: Ed25519}, 4},                         // generate, sign, verify, free
		{SignatureCapability{Key: Ed25519, Prehash: true}, 5},          // generate, digest, sign digest, verify digest, free
		{SignatureCapability{Key: EC, Curve: P256, Digest: SHA256}, 4}, // generate, sign, verify, free
		{SignatureCapability{Key: MLDSA44}, 4},                         // generate, sign, verify, free
		{AEADCapability{Cipher: AES128GCM}, 6},                         // secure alloc, init, seal, open, cleanup, unmap
		{AEADCapability{Cipher: AES128GCM, RandomNonce: true}, 6},      // the same, with the random-nonce init
		{AEADCapability{Cipher: AES128CCM}, 4},                         // new, seal, open, free
		{CipherCapability{Cipher: AES128CBC}, 5},                       // new, encrypt, decrypt, two frees (the shim wipes the padding)
		{CipherCapability{Cipher: AES128CTR}, 5},                       // new, encrypt, decrypt, two frees
		{KEMCapability{Key: MLKEM512}, 4},                              // generate, encapsulate, decapsulate, free
		{AgreementCapability{Key: X25519}, 6},                          // two generates, two derives, two frees
		{AgreementCapability{Key: EC, Curve: P256}, 6},                 // the same
	} {
		before := runtime.NumCgoCall()
		err := c.cap.trial(Default)
		if fipsBuild && fipsRefused(c.cap) {
			continue
		}
		if n := runtime.NumCgoCall() - before; err != nil || n != c.calls {
			t.Errorf("%s: trial = %v with %d cgo calls, want nil with %d", c.cap.describe(), err, n, c.calls)
		}
	}
}

// TestCapabilityDescribe checks the names capabilities give themselves in errors and logs.
func TestCapabilityDescribe(t *testing.T) {
	for _, c := range []struct {
		cap  Capability
		want string
	}{
		{SignatureCapability{Key: EC, Curve: P256, Digest: SHA256, Format: SignatureP1363}, "EC/P-256/SHA2-256/IEEE P1363"},
		{SignatureCapability{Key: RSA, Digest: SHA256, Padding: RSAPKCS1v15}, "RSA/SHA2-256/PKCS#1v1.5"},
		{SignatureCapability{Key: Ed25519, Prehash: true, Context: true}, "ED25519/prehash/context"},
		{SignatureCapability{Key: MLDSA65, Deterministic: true}, "ML-DSA-65/deterministic"},
		{AEADCapability{Cipher: AES128CCM, IVBytes: 7, TagBytes: 4}, "AES-128-CCM (iv=7 tag=4)"},
		{AEADCapability{Cipher: AES128GCM, TagBytes: 12}, "AES-128-GCM (iv=0 tag=12)"},
		{AEADCapability{Cipher: AES256GCM, RandomNonce: true}, "AES-256-GCM (random nonce)"},
		{AEADCapability{Cipher: AES256GCM}, "AES-256-GCM"},
		{CipherCapability{Cipher: AES128CBC, Padding: PaddingNone}, "AES-128-CBC (padding none)"},
		{CipherCapability{Cipher: AES128CTR}, "AES-128-CTR"},
		{KEMCapability{Key: MLKEM768}, "ML-KEM-768 KEM"},
		{AgreementCapability{Key: EC, Curve: P384, CofactorMode: true}, "EC/P-384/cofactor agreement"},
		{AgreementCapability{Key: X25519}, "X25519 agreement"},
	} {
		if got := c.cap.describe(); got != c.want {
			t.Errorf("describe() = %q, want %q", got, c.want)
		}
	}
}

// TestCapabilityStructuralRules checks the structural rules that the reality test cannot tell apart from
// a failing trial: each is a configuration that is refused before any operation, or accepted with a default
// filled in.
func TestCapabilityStructuralRules(t *testing.T) {
	accept := []Capability{
		SignatureCapability{Key: RSA, Digest: SHA256},                // RSABits zero: the 2048-bit default
		SignatureCapability{Key: RSA, Digest: SHA256, RSABits: 3072}, // an explicit size
		AEADCapability{Cipher: AES128GCM, RandomNonce: true, IVBytes: 12, TagBytes: 16},
	}
	for _, c := range accept {
		if err := Default.Supports(c); err != nil {
			t.Errorf("Supports(%s) = %v, want nil", c.describe(), err)
		}
	}
	refuse := []Capability{
		SignatureCapability{Key: RSA, Digest: SHA256, RSABits: 1024},
		SignatureCapability{Key: Ed25519, RSABits: 2048},
		AEADCapability{Cipher: AES128GCM, RandomNonce: true, IVBytes: 8},
		AEADCapability{Cipher: AES128GCM, RandomNonce: true, TagBytes: 12},
		AEADCapability{Cipher: AES128CCM, RandomNonce: true},
		CipherCapability{Cipher: AES128CTR, Padding: PaddingNone},
		CipherCapability{Cipher: AES128CBC, Padding: PaddingScheme(9)},
		CipherCapability{Cipher: AES128CBC, KeyBytes: 3},
		AgreementCapability{Key: X25519, Curve: P256},
		AgreementCapability{Key: EC, Curve: Curve(99)},
	}
	for _, c := range refuse {
		if err := Default.Supports(c); err == nil {
			t.Errorf("Supports(%s) = nil, want an error", c.describe())
		}
		before := runtime.NumCgoCall()
		if err := Default.VerifyCapability(c); err == nil {
			t.Errorf("VerifyCapability(%s) = nil, want an error", c.describe())
		}
		if n := runtime.NumCgoCall() - before; n != 0 {
			t.Errorf("VerifyCapability(%s) made %d cgo calls; the structural check comes first", c.describe(), n)
		}
	}
	// A KEM trial checks its key type before generating one.
	before := runtime.NumCgoCall()
	if err := (KEMCapability{Key: RSA}).trial(Default); err == nil || runtime.NumCgoCall() != before {
		t.Errorf("RSA KEM trial = %v with %d cgo calls, want an error and none", err, runtime.NumCgoCall()-before)
	}
}

// TestCapabilityTrialRejectsDifferentOutput makes the second half of each round trip succeed but return other
// bytes (trialOutputHook flips one bit of what it returned) and expects the trial to fail on the comparison,
// not to report the capability as working. Without the flip each trial passes and reaches the comparison
// exactly once. These are the five comparisons after a call that succeeded: random-nonce Open, Open, Decrypt,
// Decapsulate and the second Derive.
func TestCapabilityTrialRejectsDifferentOutput(t *testing.T) {
	defer func() { trialOutputHook = nil }()
	for _, c := range []struct {
		cap  Capability
		want string
	}{
		{AEADCapability{Cipher: AES128GCM, RandomNonce: true}, "different plaintext"},
		{AEADCapability{Cipher: AES128GCM}, "different plaintext"},
		{CipherCapability{Cipher: AES128CBC}, "different plaintext"},
		{KEMCapability{Key: MLKEM768}, "different secret"},
		{AgreementCapability{Key: EC, Curve: P256}, "different secrets"},
	} {
		calls := 0
		trialOutputHook = func([]byte) { calls++ }
		if err := c.cap.trial(Default); err != nil || calls != 1 {
			t.Errorf("%s: trial = %v with %d comparisons, want nil with 1", c.cap.describe(), err, calls)
		}
		calls = 0
		trialOutputHook = func(got []byte) {
			calls++
			got[0] ^= 1
		}
		err := c.cap.trial(Default)
		if err == nil || !strings.Contains(err.Error(), c.want) || calls != 1 {
			t.Errorf("%s: trial with a changed output = %v after %d comparisons, want %q after 1", c.cap.describe(), err, calls, c.want)
		}
		trialOutputHook = nil
	}
}
