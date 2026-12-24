//go:build !cgo

package awslc

import (
	"errors"
	"testing"
)

// TestNoCgoReturnsErrUnavailable checks the CGO_ENABLED=0 build: every operation returns ErrUnavailable,
// and what needs no library (Zero, names, Context bookkeeping) still works.
func TestNoCgoReturnsErrUnavailable(t *testing.T) {
	if err := CheckVersion(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("CheckVersion() = %v", err)
	}
	if err := SelfTest(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("SelfTest() = %v", err)
	}
	if Version() != "" || BuildVersion() != "" || FIPS() {
		t.Errorf("Version %q, BuildVersion %q, FIPS %v; want empty, empty, false", Version(), BuildVersion(), FIPS())
	}
	if b, err := NewSecureBuffer(32); b != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("NewSecureBuffer = %v, %v", b, err)
	}
	var sb *SecureBuffer
	if sb.Bytes() != nil || sb.Len() != 0 || sb.Close() != nil {
		t.Error("nil SecureBuffer methods")
	}
	b := []byte{1, 2, 3}
	Zero(b)
	if b[0]|b[1]|b[2] != 0 {
		t.Errorf("Zero left %v", b)
	}
	if err := Default.SelfTest(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Default.SelfTest() = %v", err)
	}
	if d, err := ParseDigestName("SHA2-256"); err != nil || d != SHA256 {
		t.Errorf("ParseDigestName = %v, %v", d, err)
	}
}

// TestNoCgoKeysUnavailable: every key constructor returns ErrUnavailable without cgo.
func TestNoCgoKeysUnavailable(t *testing.T) {
	if k, err := Default.GenerateKey(Ed25519); k != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("GenerateKey = %v, %v", k, err)
	}
	if k, err := Default.ParsePKCS8PrivateKey([]byte{0x30}); k != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("ParsePKCS8PrivateKey = %v, %v", k, err)
	}
	var k *Key
	if _, err := k.MarshalSPKI(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("MarshalSPKI = %v", err)
	}
}

// TestNoCgoDigestReturnsErrUnavailable checks the digest mirrors of the CGO_ENABLED=0 build.
func TestNoCgoDigestReturnsErrUnavailable(t *testing.T) {
	if h, err := Default.NewHash(SHA256); h != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("NewHash = %v, %v", h, err)
	}
	if out, err := Digest(SHA256, nil); out != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("Digest = %x, %v", out, err)
	}
	if out, err := DigestXOF(SHAKE128, nil, 16); out != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("DigestXOF = %x, %v", out, err)
	}
}

// TestNoCgoMACKDFReturnErrUnavailable checks the MAC and KDF mirrors of the CGO_ENABLED=0 build.
func TestNoCgoMACKDFReturnErrUnavailable(t *testing.T) {
	if m, err := Default.NewMAC(HMAC, []byte("k"), MACParams{Digest: SHA256}); m != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("NewMAC = %v, %v", m, err)
	}
	for name, call := range map[string]func() ([]byte, error){
		"HKDF":        func() ([]byte, error) { return Default.HKDF(SHA256, []byte("s"), nil, nil, 32) },
		"HKDFExpand":  func() ([]byte, error) { return Default.HKDFExpand(SHA256, []byte("s"), nil, 32) },
		"PBKDF2":      func() ([]byte, error) { return Default.PBKDF2(SHA256, []byte("p"), nil, 1, 32) },
		"Scrypt":      func() ([]byte, error) { return Default.Scrypt([]byte("p"), nil, 16, 1, 1, 32) },
		"SSKDFDigest": func() ([]byte, error) { return Default.SSKDFDigest(SHA256, []byte("s"), nil, 32) },
		"SSKDFHMAC":   func() ([]byte, error) { return Default.SSKDFHMAC(SHA256, []byte("s"), nil, nil, 32) },
		"KBKDF":       func() ([]byte, error) { return Default.KBKDF(SHA256, []byte("s"), nil, 32) },
	} {
		if out, err := call(); out != nil || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s = %x, %v", name, out, err)
		}
	}
}
