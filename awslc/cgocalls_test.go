//go:build cgo

package awslc

import (
	"errors"
	"runtime"
	"testing"
)

// TestOneCgoCallPerOperation checks R1: one operation is one cgo call. For each public operation in the
// table, after one warm-up call on the same object, runtime.NumCgoCall grows by exactly 1 across one call.
// runtime.NumCgoCall counts the calls of the whole process, so the test runs alone (no t.Parallel in the
// package), on a goroutine locked to its thread, after a GC whose cleanups have run: no other goroutine of
// the test binary makes a cgo call while it measures. A failing call (Open under a wrong tag) is one call too.
// This is the measure ossl-go#10's TestReproCgoCallsPerOperation uses, where the same operations take 9 to 41.
func TestOneCgoCallPerOperation(t *testing.T) {
	msg := []byte("one operation, one cgo call")
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	aead, err := Default.NewAEAD(AES256GCM, key)
	if err != nil {
		t.Fatal(err)
	}
	defer aead.Close()
	ct := aead.Seal(nil, nonce, msg, nil)
	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 1
	dst := make([]byte, 0, len(ct)+16)
	ed := genKey(t, Ed25519)
	edSig, err := ed.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ec := genKey(t, EC, WithGroup(P256))
	ecSig, err := ec.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name string
		op   func() error
	}{
		{"Digest", func() error { _, err := Digest(SHA256, msg); return err }},
		{"HKDF", func() error { _, err := Default.HKDF(SHA256, key, nonce, msg, 32); return err }},
		{"AEAD.Seal", func() error { _, err := aead.SealErr(dst[:0], nonce, msg, nil); return err }},
		{"AEAD.Open", func() error { _, err := aead.Open(dst[:0], nonce, ct, nil); return err }},
		{"AEAD.Open with a wrong tag", func() error {
			if _, err := aead.Open(dst[:0], nonce, bad, nil); !errors.Is(err, ErrVerification) {
				return errors.New("Open under a wrong tag did not fail with ErrVerification")
			}
			return nil
		}},
		{"Ed25519 Sign", func() error { _, err := ed.Sign(msg, nil); return err }},
		{"Ed25519 Verify", func() error { return ed.Verify(msg, edSig, nil) }},
		{"ECDSA P-256 Sign", func() error { _, err := ec.Sign(msg, nil); return err }},
		{"ECDSA P-256 Verify", func() error { return ec.Verify(msg, ecSig, nil) }},
	} {
		if err := c.op(); err != nil { // warm-up on the same object
			t.Fatalf("%s (warm-up): %v", c.name, err)
		}
		n, err := cgoCallsOf(c.op)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if n != 1 {
			t.Errorf("%s made %d cgo calls, want exactly 1 (R1)", c.name, n)
			continue
		}
		t.Logf("%s: 1 cgo call", c.name)
	}
}

// cgoCallsOf runs op once and returns how many cgo calls the process made meanwhile. It first runs the
// collector and lets pending cleanups finish, so that no AddCleanup free runs during the count.
func cgoCallsOf(op func() error) (int64, error) {
	runtime.GC()
	runtime.GC()
	runtime.Gosched()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := runtime.NumCgoCall()
	err := op()
	return runtime.NumCgoCall() - before, err
}
