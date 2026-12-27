//go:build cgo

package awslc

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
)

// TestRandomNonceAEADKeySizes checks the random-nonce AEAD's key sizes in both flavours (R19, F-53):
// NewAEADRandomNonce takes AES-128-GCM and AES-256-GCM keys and returns ErrUnavailable for AES-192-GCM, which
// has no _randnonce in AWS-LC, before any cgo call; any other name is an error too. Each AEAD it makes seals
// to ciphertext || 16-byte tag || 12-byte nonce, and opens what it sealed.
func TestRandomNonceAEADKeySizes(t *testing.T) {
	for _, c := range []struct {
		name CipherName
		key  int
	}{{AES128GCM, 16}, {AES256GCM, 32}} {
		a, err := Default.NewAEADRandomNonce(c.name, make([]byte, c.key))
		if err != nil {
			t.Fatalf("NewAEADRandomNonce(%v): %v", c.name, err)
		}
		pt := []byte("random-nonce probe")
		out, err := a.SealRandom(nil, pt, []byte("aad"))
		if err != nil {
			t.Fatalf("%v SealRandom: %v", c.name, err)
		}
		if len(out) != len(pt)+16+12 {
			t.Errorf("%v SealRandom = %d bytes, want %d (ciphertext, tag, nonce)", c.name, len(out), len(pt)+28)
		}
		got, err := a.Open(nil, nil, out, []byte("aad"))
		if err != nil || !bytes.Equal(got, pt) {
			t.Errorf("%v Open(SealRandom) = %q, %v", c.name, got, err)
		}
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	}
	before := runtime.NumCgoCall()
	a, err := Default.NewAEADRandomNonce(AES192GCM, make([]byte, 24))
	if calls := runtime.NumCgoCall() - before; a != nil || !errors.Is(err, ErrUnavailable) || calls != 0 {
		t.Errorf("NewAEADRandomNonce(AES-192-GCM) = %v, %v with %d cgo calls; want ErrUnavailable and none", a, err, calls)
	}
	for _, name := range []CipherName{AES128CCM, ChaCha20Poly1305, AES128CBC} {
		if a, err := Default.NewAEADRandomNonce(name, make([]byte, 32)); a != nil || err == nil {
			t.Errorf("NewAEADRandomNonce(%v) = %v, %v; want an error", name, a, err)
		}
	}
	if a, err := Default.NewAEADRandomNonce(AES128GCM, make([]byte, 32)); a != nil || err == nil {
		t.Errorf("NewAEADRandomNonce(AES-128-GCM, 32-byte key) = %v, %v; want an error", a, err)
	}
}

// TestRandomNonceAEADRefusesCallerNonce checks the random-nonce AEAD's API: Seal with a caller nonce is an
// error (the module picks it), Open takes no nonce, a tampered SealRandom output is ErrVerification, and
// SealRandom on an ordinary AEAD is an error.
func TestRandomNonceAEADRefusesCallerNonce(t *testing.T) {
	a, err := Default.NewAEADRandomNonce(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.NonceSize() != 0 || a.Overhead() != 28 {
		t.Errorf("NonceSize, Overhead = %d, %d; want 0 and 28 (tag and nonce)", a.NonceSize(), a.Overhead())
	}
	if _, err := a.SealErr(nil, make([]byte, 12), []byte("x"), nil); err == nil {
		t.Error("SealErr with a caller nonce on a random-nonce AEAD succeeded")
	}
	out, err := a.SealRandom(nil, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(nil, make([]byte, 12), out, nil); err == nil {
		t.Error("Open with a nonce on a random-nonce AEAD succeeded")
	}
	out[0] ^= 1
	if _, err := a.Open(nil, nil, out, nil); err != ErrVerification {
		t.Errorf("Open(tampered) = %v, want ErrVerification", err)
	}
	g, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := g.SealRandom(nil, []byte("x"), nil); err == nil {
		t.Error("SealRandom on a caller-nonce AEAD succeeded")
	}
	two, _ := a.SealRandom(nil, []byte("x"), nil)
	three, _ := a.SealRandom(nil, []byte("x"), nil)
	if bytes.Equal(two[len(two)-12:], three[len(three)-12:]) {
		t.Error("two SealRandom calls used the same nonce")
	}
	var nilAEAD *AEAD
	if out, err := nilAEAD.SealRandom(nil, []byte("x"), nil); out != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("nil AEAD SealRandom = %v, %v; want ErrClosed", out, err)
	}
	if out, err := nilAEAD.SealErr(nil, make([]byte, 12), []byte("x"), nil); out != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("nil AEAD SealErr = %v, %v; want ErrClosed", out, err)
	}
}
