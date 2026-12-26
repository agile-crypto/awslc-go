//go:build cgo && awslc_fips

package awslc

import (
	"errors"
	"runtime"
	"testing"
)

// TestFIPSTableIsApproved runs every entry of the FIPS table in a RequireApproved context: VerifyCapability
// succeeds, so every service shim of the trial was approved, and the trial's last service bracket moved the
// counter by exactly 1 (R11, R23, input 6.6). The table has an ed25519ph entry (F-57, D-13). No assertion
// compares a counter read with a fixed value (F-66).
func TestFIPSTableIsApproved(t *testing.T) {
	strict := strictContext(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ed25519ph := false
	for _, e := range fipsTable {
		if err := strict.VerifyCapability(e.cap); err != nil {
			t.Errorf("%s (%s): VerifyCapability under RequireApproved = %v", e.id, e.cap.describe(), err)
			continue
		}
		before, after := testLastBracket()
		if after != before+1 {
			t.Errorf("%s: the trial's last bracket moved the counter from %d to %d, want exactly one", e.id, before, after)
		}
		if sc, ok := e.cap.(SignatureCapability); ok && sc.Key == Ed25519 && sc.Prehash {
			ed25519ph = true
		}
	}
	if !ed25519ph {
		t.Error("fipsTable has no ed25519ph entry (F-57: the module approves Ed25519ph over a pre-hash)")
	}
	t.Logf("R23: all %d fipsTable entries approved under RequireApproved", len(fipsTable))
}

// TestStrictSupportsMatchesFIPSTable checks R23: for every capability of the default table, a
// RequireApproved context's Supports is nil exactly when that capability is an entry of the FIPS table. An
// entry is its capability, not its template id: the FIPS table's AES-GCM entries are the random-nonce form
// (Q-3), so the default table's caller-nonce AES-GCM is false under the strict policy. It prints the entries
// for which Supports is false.
func TestStrictSupportsMatchesFIPSTable(t *testing.T) {
	strict := strictContext(t)
	inFIPS := map[Capability]bool{}
	for _, e := range fipsTable {
		inFIPS[e.cap] = true
	}
	var refused []string
	for _, e := range defaultTable {
		err := strict.Supports(e.cap)
		if (err == nil) != inFIPS[e.cap] {
			t.Errorf("%s (%s): strict Supports = %v, but in fipsTable = %v", e.id, e.cap.describe(), err, inFIPS[e.cap])
		}
		if err != nil {
			refused = append(refused, e.id+" ("+e.cap.describe()+")")
		}
	}
	for _, e := range fipsTable {
		if err := strict.Supports(e.cap); err != nil {
			t.Errorf("fipsTable %s (%s): strict Supports = %v", e.id, e.cap.describe(), err)
		}
	}
	t.Logf("R23: strict Supports is false for %d of %d default-table entries: %v", len(refused), len(defaultTable), refused)
}

// TestFIPSTableOmitsAES192GCM checks R19 (F-19, F-53): the FIPS table has no AES-192-GCM entry for seal or
// open, and a strict context's VerifyCapability for it is false, with or without the random nonce.
func TestFIPSTableOmitsAES192GCM(t *testing.T) {
	strict := strictContext(t)
	for _, e := range fipsTable {
		if a, ok := e.cap.(AEADCapability); ok && a.Cipher == AES192GCM {
			t.Errorf("fipsTable has %s, an AES-192-GCM entry", e.id)
		}
	}
	for _, c := range []AEADCapability{{Cipher: AES192GCM}, {Cipher: AES192GCM, RandomNonce: true}} {
		if err := strict.VerifyCapability(c); err == nil {
			t.Errorf("strict VerifyCapability(%s) = nil, want false", c.describe())
		} else if !errors.Is(err, ErrNotApproved) && !errors.Is(err, ErrUnavailable) {
			t.Logf("strict VerifyCapability(%s) = %v", c.describe(), err)
		}
	}
}
