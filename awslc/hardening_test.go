//go:build cgo && linux

package awslc

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// Hardening tests: the rest of ossl-go's hardening_test.go (ossl/hardening_test.go@279f497) that awslc's own
// files do not already hold, and the hostile-input run in a child process (R13).
//
// Already in awslc and not repeated here: TestAEADCloseIsSafeAgainstInFlightOperations and
// TestAEADConcurrentSealOpen (aead_test.go), TestSignOptionsRejectsInapplicableOptions and
// TestSignContextLengthLimit (sign_test.go), the XOF cases (TestXOFNotEmpty, digest_test.go). Not ported:
// the RSA-PSS key type (AWS-LC's EVP keys are RSA, the PSS padding is an option), the per-key Context
// record (awslc keys copy the policy, R7, and ossl-go's provider Context does not exist) and the params
// arena (awslc's arena has its own tests, arena_test.go).

// TestDigestRejectsXOF: Digest of a SHAKE name is an error that points at DigestXOF, never empty bytes.
func TestDigestRejectsXOF(t *testing.T) {
	for _, name := range []DigestName{SHAKE128, SHAKE256} {
		out, err := Digest(name, []byte("abc"))
		if err == nil || out != nil {
			t.Fatalf("Digest(%v) = %d bytes, %v; want an error and no bytes", name, len(out), err)
		}
		if !strings.Contains(err.Error(), "XOF") {
			t.Fatalf("Digest(%v) error %q does not point at the XOF form", name, err)
		}
	}
	x, err := DigestXOF(SHAKE256, []byte("input-one"), 32)
	if err != nil {
		t.Fatal(err)
	}
	y, err := DigestXOF(SHAKE256, []byte("input-two"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(x, y) {
		t.Fatal("DigestXOF produced equal output for distinct inputs")
	}
}

// TestAEADRejectsWeakTagSize: a GCM or ChaCha20-Poly1305 tag below 96 bits is refused; 12 to 16 bytes work.
func TestAEADRejectsWeakTagSize(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	names := []CipherName{AES256GCM}
	if !fipsBuild {
		names = append(names, ChaCha20Poly1305)
	}
	for _, name := range names {
		for _, n := range []int{-1, 1, 4, 8, 11, 17, 32} {
			if a, err := Default.NewAEAD(name, key, WithTagSize(n)); err == nil || a != nil {
				t.Errorf("NewAEAD(%v, tag=%d) succeeded; want rejection", name, n)
			}
		}
	}
	for _, n := range []int{12, 13, 14, 15, 16} {
		a, err := Default.NewAEAD(AES256GCM, key, WithTagSize(n))
		if err != nil {
			t.Errorf("NewAEAD(AES-256-GCM, tag=%d): %v", n, err)
			continue
		}
		if a.Overhead() != n {
			t.Errorf("tag=%d: Overhead() = %d", n, a.Overhead())
		}
		a.Close()
	}
}

// TestAEADCCMTagAndNonceBounds: CCM's tag is an even 4..16 bytes and its nonce 7..13 bytes (SP 800-38C).
func TestAEADCCMTagAndNonceBounds(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, n := range []int{4, 6, 8, 10, 12, 14, 16} {
		a, err := Default.NewAEAD(AES256CCM, key, WithTagSize(n))
		if err != nil {
			t.Errorf("NewAEAD(AES-256-CCM, tag=%d): %v", n, err)
			continue
		}
		a.Close()
	}
	for _, n := range []int{2, 3, 5, 18} {
		if _, err := Default.NewAEAD(AES256CCM, key, WithTagSize(n)); err == nil {
			t.Errorf("NewAEAD(AES-256-CCM, tag=%d) succeeded; want rejection", n)
		}
	}
	for _, n := range []int{7, 10, 13} {
		a, err := Default.NewAEAD(AES256CCM, key, WithIVSize(n))
		if err != nil {
			t.Errorf("NewAEAD(AES-256-CCM, nonce=%d): %v", n, err)
			continue
		}
		a.Close()
	}
	for _, n := range []int{-1, 6, 14, 16} {
		if _, err := Default.NewAEAD(AES256CCM, key, WithIVSize(n)); err == nil {
			t.Errorf("NewAEAD(AES-256-CCM, nonce=%d) succeeded; want rejection", n)
		}
	}
}

// TestAEADSealErrNeverPanics: a nonce of the wrong length is an error from SealErr, never a panic.
func TestAEADSealErrNeverPanics(t *testing.T) {
	a, err := Default.NewAEAD(AES256GCM, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("SealErr panicked instead of returning an error: %v", r)
		}
	}()
	for _, nonce := range [][]byte{nil, {}, bytes.Repeat([]byte{2}, 11), bytes.Repeat([]byte{2}, 13)} {
		if out, err := a.SealErr(nil, nonce, []byte("data"), nil); err == nil || out != nil {
			t.Fatalf("SealErr accepted a %d-byte nonce", len(nonce))
		}
	}
}

// TestRSAPSSHonoursOptions: PSS is RSA's default and its salt length reaches AWS-LC: a signature made with
// the maximum salt verifies under it and fails under the digest-length salt.
func TestRSAPSSHonoursOptions(t *testing.T) {
	k := genKey(t, RSA)
	msg := []byte("m")
	max := &SignOptions{PSSSaltLen: PSSSaltLengthMax}
	sig, err := k.Sign(msg, max)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := k.Verify(msg, sig, max); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := k.Verify(msg, sig, &SignOptions{PSSSaltLen: PSSSaltLengthHash}); !errors.Is(err, ErrVerification) {
		t.Fatalf("Verify under a mismatched salt policy = %v, want ErrVerification", err)
	}
	if err := k.Verify(msg, sig, &SignOptions{Padding: RSAPKCS1v15}); !errors.Is(err, ErrVerification) {
		t.Fatalf("Verify of a PSS signature as PKCS#1 v1.5 = %v, want ErrVerification", err)
	}
}

// hostileCase is one input of TestHostileInputsInChildProcess. run returns the error the binding gave; a
// nil error is a failure (every case is invalid input).
type hostileCase struct {
	name string
	run  func(t *testing.T) error
}

// hostileCases are the caller-controlled inputs closest to the paths F-08 found or checked for an abort in
// AWS-LC: mismatched peer types and parameters for key agreement, wrong-type and wrong-operation signing,
// the PQ setters on the wrong key type (R18), and malformed key encodings. The binding checks each in Go
// or in its shim before AWS-LC sees it (R13), so each must return an error and the process must live. The
// aborts F-08 did see (RSA_set_ex_data with index -1, an X509 verify callback returning other than 0 or 1,
// a failed FIPS self-test) have no binding entry point: nothing in the API reaches them.
func hostileCases() []hostileCase {
	gen := func(t *testing.T, alg KeyAlgorithm, opts ...KeyOption) *Key { return genKey(t, alg, opts...) }
	cases := []hostileCase{
		{"derive P-256 with a P-384 peer", func(t *testing.T) error {
			_, err := gen(t, EC, WithGroup(P256)).Derive(gen(t, EC, WithGroup(P384)), nil)
			return err
		}},
		{"derive EC with an RSA peer", func(t *testing.T) error {
			_, err := gen(t, EC, WithGroup(P256)).Derive(gen(t, RSA), nil)
			return err
		}},
		{"derive with an ML-KEM key", func(t *testing.T) error {
			k := gen(t, MLKEM768)
			_, err := k.Derive(k, nil)
			return err
		}},
		{"derive with a public-only key", func(t *testing.T) error {
			a := gen(t, EC, WithGroup(P256))
			pub, err := a.Public()
			if err != nil {
				t.Fatal(err)
			}
			defer pub.Close()
			_, err = pub.Derive(a, nil)
			return err
		}},
		{"sign with a public-only key", func(t *testing.T) error {
			pub, err := gen(t, EC, WithGroup(P256)).Public()
			if err != nil {
				t.Fatal(err)
			}
			defer pub.Close()
			_, err = pub.Sign([]byte("m"), nil)
			return err
		}},
		{"sign with an ML-KEM key", func(t *testing.T) error { _, err := gen(t, MLKEM768).Sign([]byte("m"), nil); return err }},
		{"sign digest with an ML-DSA key (R25, R27)", func(t *testing.T) error {
			_, err := gen(t, MLDSA65).SignDigest(make([]byte, 32), nil)
			return err
		}},
		{"verify digest with a pure Ed25519 key", func(t *testing.T) error {
			return gen(t, Ed25519).VerifyDigest(make([]byte, 64), make([]byte, 64), nil)
		}},
		{"encapsulate with an EC key", func(t *testing.T) error {
			_, _, err := gen(t, EC, WithGroup(P256)).Encapsulate()
			return err
		}},
		{"decapsulate with an ML-DSA key", func(t *testing.T) error {
			_, err := gen(t, MLDSA44).Decapsulate(make([]byte, 1088))
			return err
		}},
		{"OAEP with an EC key", func(t *testing.T) error {
			_, err := gen(t, EC, WithGroup(P256)).Encrypt([]byte("m"), nil)
			return err
		}},
		{"PQDSA setter on an EC ctx (R18)", func(t *testing.T) error {
			return setterRefused(t, testPQSetter)
		}},
		{"KEM setter on an EC ctx (R18)", func(t *testing.T) error {
			return setterRefused(t, testKEMSetter)
		}},
		{"SEC1 point not on the curve", func(t *testing.T) error {
			_, err := Default.ParseSEC1PrivateKey(fixture(t, "neg-ec-sec1-badpoint.der"))
			return err
		}},
		{"PKCS#8 v2 with a public key that does not match", func(t *testing.T) error {
			_, err := Default.ParsePKCS8PrivateKey(fixture(t, "neg-ed-pkcs8v2-wrongpub.der"))
			return err
		}},
		{"PKCS#8 truncated", func(t *testing.T) error {
			_, err := Default.ParsePKCS8PrivateKey(fixture(t, "neg-ec-pkcs8-truncated.der"))
			return err
		}},
		{"SPKI with an unknown algorithm", func(t *testing.T) error {
			_, err := Default.ParseSPKIPublicKey([]byte{0x30, 0x0d, 0x30, 0x08, 0x06, 0x06, 0x2a, 0x03, 0x04, 0x05, 0x06,
				0x07, 0x03, 0x01, 0x00})
			return err
		}},
		{"raw ML-KEM private key of the wrong length", func(t *testing.T) error {
			_, err := Default.ParseRawPrivateKey(MLKEM768, make([]byte, 100))
			return err
		}},
		{"raw Ed25519 public key of the wrong length", func(t *testing.T) error {
			_, err := Default.ParseRawPublicKey(Ed25519, make([]byte, 31))
			return err
		}},
	}
	if !fipsBuild {
		cases = append(cases,
			hostileCase{"derive X25519 with a P-256 peer", func(t *testing.T) error {
				_, err := gen(t, X25519).Derive(gen(t, EC, WithGroup(P256)), nil)
				return err
			}},
			hostileCase{"derive P-256 with an X25519 peer", func(t *testing.T) error {
				_, err := gen(t, EC, WithGroup(P256)).Derive(gen(t, X25519), nil)
				return err
			}},
			hostileCase{"sign with an X25519 key", func(t *testing.T) error {
				_, err := gen(t, X25519).Sign([]byte("m"), nil)
				return err
			}})
	}
	return cases
}

// setterRefused runs a checked PQ setter shim (R18) on an EC P-256 sign ctx. The refusal is the error the
// case returns: the setter returned 0 and the ctx still signs. A setter that took the EC ctx is no error,
// and fails the case.
func setterRefused(t *testing.T, run func(*Key, []byte) (int, int, int, []byte, error)) error {
	t.Helper()
	d, err := Digest(SHA256, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	setter, _, used, _, err := run(genKey(t, EC, WithGroup(P256)), d)
	if err != nil {
		t.Fatal(err)
	}
	if setter != 0 {
		return nil
	}
	if used != 1 {
		t.Fatalf("the setter refused, but the EC ctx no longer signs (rc %d)", used)
	}
	return errors.New("the checked setter refused an EC ctx (returned 0); the ctx still signs")
}

// TestHostileInputsInChildProcess runs each hostile input in its own child process (R13): the child must
// exit 0 with the case's error logged, so an abort in AWS-LC would kill only the child and fail the test
// by name. The control case calls abort() and must see the child die of SIGABRT, which shows that a child
// abort is visible to the parent.
func TestHostileInputsInChildProcess(t *testing.T) {
	t.Run("ControlAbort", func(t *testing.T) {
		// GOTRACEBACK=crash makes the Go runtime re-raise the C SIGABRT after its report, as an uncaught
		// abort does in a C program; without it the runtime exits 2.
		inChild, state, out := residue.StartChild(t, []string{"GOTRACEBACK=crash"})
		if inChild {
			// No core file for an abort on purpose.
			if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
				t.Fatal(err)
			}
			testAbort()
			t.Fatal("abort() returned")
			return
		}
		ws, ok := state.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGABRT {
			t.Fatalf("the control child: %s, want killed by SIGABRT\n%s", state, out)
		}
		t.Logf("control child: %s", state)
	})
	for _, c := range hostileCases() {
		t.Run(c.name, func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			err := c.run(t)
			if err == nil {
				t.Fatalf("%s: no error", c.name)
			}
			t.Logf("%s: %v", c.name, err)
		})
	}
}
