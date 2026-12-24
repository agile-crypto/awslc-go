//go:build cgo && linux

package awslc

import (
	"testing"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// The symmetric residue tests (R4), ported from ossl-go#8's TestReproResidueAEADOpen and
// TestReproResidueCipherDecrypt, and the "no Go copy of a symmetric key" checks. Each runs in its own child
// process with AWS-LC's allocator made plain malloc and free (residueProbe), so only an explicit wipe hides
// a copy.

// TestResidueAEADOpen: the 256-byte plaintext after Seal then Open (AES-256-GCM). The plaintext must not be
// present before Open (the setup check of ossl-go#8), and after the caller wipes Open's output, nothing.
func TestResidueAEADOpen(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	p, pt := residueProbe(t, 256)
	a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	nonce := make([]byte, 12)
	ct, err := a.SealErr(nil, nonce, pt, nil)
	if err != nil {
		t.Fatal(err)
	}
	Zero(pt)
	testSignalSelf()
	if hits := p.Count(t); len(hits) != 0 {
		t.Fatalf("setup: plaintext already present before Open: %v", hits)
	}
	out, err := a.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	residueCheck(t, p, "plaintext returned by AEAD.Open", pt, out)
}

// TestResidueCipherDecrypt: the 256-byte plaintext after Encrypt then Decrypt, AES-256-CBC with PKCS#7 and
// with no padding (the API's other padding).
func TestResidueCipherDecrypt(t *testing.T) {
	for _, pad := range []PaddingScheme{PaddingPKCS7, PaddingNone} {
		t.Run(pad.String(), func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			p, pt := residueProbe(t, 256)
			x, err := Default.NewCipher(AES256CBC, make([]byte, 32), WithPadding(pad))
			if err != nil {
				t.Fatal(err)
			}
			defer x.Close()
			iv := make([]byte, 16)
			ct, err := x.Encrypt(nil, iv, pt)
			if err != nil {
				t.Fatal(err)
			}
			Zero(pt)
			testSignalSelf()
			if hits := p.Count(t); len(hits) != 0 {
				t.Fatalf("setup: plaintext already present before Decrypt: %v", hits)
			}
			out, err := x.Decrypt(nil, iv, ct)
			if err != nil {
				t.Fatal(err)
			}
			residueCheck(t, p, "plaintext returned by Cipher.Decrypt ("+pad.String()+")", pt, out)
		})
	}
}

// TestResidueAEADKeyAfterClose: the 32-byte key after construction, one Seal and Open, and Close; for each
// kind of AEAD context (EVP_AEAD_CTX for GCM and ChaCha20-Poly1305, the keyed EVP_CIPHER_CTX template for CCM).
func TestResidueAEADKeyAfterClose(t *testing.T) {
	for _, name := range []CipherName{AES256GCM, ChaCha20Poly1305, AES256CCM} {
		t.Run(name.String(), func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			p, key := residueProbeKeyTail(t, 32)
			a, err := Default.NewAEAD(name, key)
			if err != nil {
				t.Fatal(err)
			}
			nonce := make([]byte, 12)
			ct, err := a.SealErr(nil, nonce, []byte("message"), nil)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := a.Open(nil, nonce, ct, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			residueCheck(t, p, name.String()+" key after Close", key, ct, pt)
		})
	}
}

// TestResidueCipherKeyAfterClose: the 32-byte key after construction, Encrypt, Decrypt and Close (AES-256-CBC,
// whose encrypt and decrypt schedules differ, and AES-256-CTR).
func TestResidueCipherKeyAfterClose(t *testing.T) {
	for _, name := range []CipherName{AES256CBC, AES256CTR} {
		t.Run(name.String(), func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			p, key := residueProbeKeyTail(t, 32)
			x, err := Default.NewCipher(name, key)
			if err != nil {
				t.Fatal(err)
			}
			iv := make([]byte, 16)
			ct, err := x.Encrypt(nil, iv, []byte("message"))
			if err != nil {
				t.Fatal(err)
			}
			pt, err := x.Decrypt(nil, iv, ct)
			if err != nil {
				t.Fatal(err)
			}
			if err := x.Close(); err != nil {
				t.Fatal(err)
			}
			residueCheck(t, p, name.String()+" key after Close", key, ct, pt)
		})
	}
}

// TestResidueKeyWrapKeyAfterClose: the 32-byte KEK after construction, Wrap, Unwrap and Close, for KW and KWP.
func TestResidueKeyWrapKeyAfterClose(t *testing.T) {
	for _, padded := range []bool{false, true} {
		t.Run(map[bool]string{false: "KW", true: "KWP"}[padded], func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			p, kek := residueProbeKeyTail(t, 32)
			w, err := Default.NewKeyWrap(kek, padded)
			if err != nil {
				t.Fatal(err)
			}
			wr, err := w.Wrap(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			back, err := w.Unwrap(wr)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			residueCheck(t, p, "key wrap KEK after Close", kek, wr, back)
		})
	}
}
