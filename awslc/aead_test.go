//go:build cgo

package awslc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

func aesName(mode string, keyBytes int) CipherName {
	m := map[string]map[int]CipherName{
		"GCM": {16: AES128GCM, 24: AES192GCM, 32: AES256GCM},
		"CCM": {16: AES128CCM, 24: AES192CCM, 32: AES256CCM},
		"CBC": {16: AES128CBC, 24: AES192CBC, 32: AES256CBC},
		"CTR": {16: AES128CTR, 24: AES192CTR, 32: AES256CTR},
	}
	return m[mode][keyBytes]
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fipsRefusesAEAD is the FIPS flavour's expectation for an AEAD this flavour does not offer
// (ChaCha20-Poly1305, D-18 item 7). For such a name it runs newAEAD, requires ErrUnavailable, no AEAD and no
// cgo call, and returns true: the caller's row is done. For any other name, or in the default flavour, it
// runs nothing and returns false, and the row runs as it always has.
func fipsRefusesAEAD(t testing.TB, name CipherName, newAEAD func() (*AEAD, error)) bool {
	t.Helper()
	if !fipsBuild || name != ChaCha20Poly1305 {
		return false
	}
	before := runtime.NumCgoCall()
	a, err := newAEAD()
	if n := runtime.NumCgoCall() - before; n != 0 {
		t.Errorf("FIPS flavour: %v constructor made %d cgo calls before refusing, want 0", name, n)
	}
	if a != nil || !errors.Is(err, ErrUnavailable) {
		t.Errorf("FIPS flavour: %v constructor = %v, %v; want nil and ErrUnavailable (D-18 item 7)", name, a, err)
	}
	return true
}

// runWycheproofAEAD runs a Wycheproof AEAD file: a valid case must seal to ct||tag and open back to msg; an
// invalid case must be refused by NewAEAD (its sizes) or fail Open with exactly ErrVerification.
func runWycheproofAEAD(t *testing.T, file string, name func(keyBytes int) CipherName) {
	groups, n, err := testvectors.ReadWycheproof(file)
	if err != nil {
		t.Fatal(err)
	}
	var valid, refused, failedOpen, acceptable int
	for _, g := range groups {
		for _, tc := range g.Tests {
			key, iv, aad, msg := tc.Hex("key"), tc.Hex("iv"), tc.Hex("aad"), tc.Hex("msg")
			sealed := append(tc.Hex("ct"), tc.Hex("tag")...)
			a, err := Default.NewAEAD(name(len(key)), key, WithIVSize(len(iv)), WithTagSize(g.Ints["tagSize"]/8))
			if err != nil {
				if tc.Result == "valid" {
					t.Errorf("tcId %d (%s): NewAEAD refused a valid case: %v", tc.TcID, tc.Comment, err)
				}
				refused++
				continue
			}
			got, serr := a.SealErr(nil, iv, msg, aad)
			pt, oerr := a.Open(nil, iv, sealed, aad)
			a.Close()
			switch tc.Result {
			case "valid":
				if serr != nil || !bytes.Equal(got, sealed) {
					t.Errorf("tcId %d (%s): Seal = %x, %v\nwant %x", tc.TcID, tc.Comment, got, serr, sealed)
				}
				if oerr != nil || !bytes.Equal(pt, msg) {
					t.Errorf("tcId %d (%s): Open = %x, %v\nwant %x", tc.TcID, tc.Comment, pt, oerr, msg)
				}
				valid++
			case "invalid":
				if oerr != ErrVerification {
					t.Errorf("tcId %d (%s, %v): Open = %x, %v; want ErrVerification", tc.TcID, tc.Comment, tc.Flags, pt, oerr)
				}
				failedOpen++
			default:
				acceptable++
			}
		}
	}
	t.Logf("Wycheproof %s: %d cases: %d valid, %d invalid refused by NewAEAD, %d invalid failed Open, %d acceptable",
		file, n, valid, refused, failedOpen, acceptable)
}

func TestWycheproofAESGCM(t *testing.T) {
	runWycheproofAEAD(t, "v1/aes_gcm_test.json", func(k int) CipherName { return aesName("GCM", k) })
}

func TestWycheproofChaCha20Poly1305(t *testing.T) {
	// D-18 item 7: in the FIPS flavour every case's NewAEAD returns ErrUnavailable before any cgo call.
	if fipsBuild {
		groups, n, err := testvectors.ReadWycheproof("v1/chacha20_poly1305_test.json")
		if err != nil {
			t.Fatal(err)
		}
		refused := 0
		for _, g := range groups {
			for _, tc := range g.Tests {
				key, iv := tc.Hex("key"), tc.Hex("iv")
				if !fipsRefusesAEAD(t, ChaCha20Poly1305, func() (*AEAD, error) {
					return Default.NewAEAD(ChaCha20Poly1305, key, WithIVSize(len(iv)), WithTagSize(g.Ints["tagSize"]/8))
				}) {
					t.Fatal("fipsRefusesAEAD did not run in the FIPS flavour")
				}
				refused++
			}
		}
		if refused != n || n == 0 {
			t.Fatalf("FIPS flavour: %d of %d cases refused", refused, n)
		}
		t.Logf("Wycheproof v1/chacha20_poly1305_test.json, FIPS flavour: all %d cases refused by NewAEAD with ErrUnavailable, no cgo call (D-18 item 7)", n)
		return
	}
	runWycheproofAEAD(t, "v1/chacha20_poly1305_test.json", func(int) CipherName { return ChaCha20Poly1305 })
}

// TestWycheproofAESCCM runs Wycheproof's AES-CCM file, NIST SP 800-38C's examples 1-3 and RFC 3610's packet
// vector 1 (the KATs of F-18's probe), then F-18's sizes: every nonce of 7 to 13 bytes with every even tag of
// 4 to 16 bytes round-trips and refuses a changed tag; the defaults are a 12-byte nonce and a 16-byte tag
// (not AWS-LC's own 14); sizes outside SP 800-38C's range are refused.
func TestWycheproofAESCCM(t *testing.T) {
	runWycheproofAEAD(t, "v1/aes_ccm_test.json", func(k int) CipherName { return aesName("CCM", k) })

	for _, k := range []struct{ name, key, nonce, aad, pt, want string }{
		{"RFC 3610 packet 1", "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000003020100a0a1a2a3a4a5", "0001020304050607",
			"08090a0b0c0d0e0f101112131415161718191a1b1c1d1e", "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"},
		{"SP 800-38C example 1", "404142434445464748494a4b4c4d4e4f", "10111213141516", "0001020304050607",
			"20212223", "7162015b4dac255d"},
		{"SP 800-38C example 2", "404142434445464748494a4b4c4d4e4f", "1011121314151617", "000102030405060708090a0b0c0d0e0f",
			"202122232425262728292a2b2c2d2e2f", "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd"},
		{"SP 800-38C example 3", "404142434445464748494a4b4c4d4e4f", "101112131415161718191a1b",
			"000102030405060708090a0b0c0d0e0f10111213", "202122232425262728292a2b2c2d2e2f3031323334353637",
			"e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951"},
	} {
		key, nonce, aad, pt, want := unhex(t, k.key), unhex(t, k.nonce), unhex(t, k.aad), unhex(t, k.pt), unhex(t, k.want)
		a, err := Default.NewAEAD(AES128CCM, key, WithIVSize(len(nonce)), WithTagSize(len(want)-len(pt)))
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if got, err := a.SealErr(nil, nonce, pt, aad); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: Seal = %x, %v\nwant %x", k.name, got, err, want)
		}
		if got, err := a.Open(nil, nonce, want, aad); err != nil || !bytes.Equal(got, pt) {
			t.Errorf("%s: Open = %x, %v", k.name, got, err)
		}
		a.Close()
	}

	key := bytes.Repeat([]byte{0x40}, 32)
	pt, aad := bytes.Repeat([]byte{0x20}, 23), bytes.Repeat([]byte{0x01}, 13)
	sizes := 0
	for _, name := range []CipherName{AES128CCM, AES256CCM} {
		for nonceLen := 7; nonceLen <= 13; nonceLen++ {
			for tagLen := 4; tagLen <= 16; tagLen += 2 {
				a, err := Default.NewAEAD(name, key[:map[CipherName]int{AES128CCM: 16, AES256CCM: 32}[name]],
					WithIVSize(nonceLen), WithTagSize(tagLen))
				if err != nil {
					t.Fatalf("%v nonce %d tag %d: %v", name, nonceLen, tagLen, err)
				}
				nonce := bytes.Repeat([]byte{0x10}, nonceLen)
				ct, err := a.SealErr(nil, nonce, pt, aad)
				if err != nil || len(ct) != len(pt)+tagLen || a.Overhead() != tagLen || a.NonceSize() != nonceLen {
					t.Fatalf("%v nonce %d tag %d: Seal %d bytes, %v", name, nonceLen, tagLen, len(ct), err)
				}
				if got, err := a.Open(nil, nonce, ct, aad); err != nil || !bytes.Equal(got, pt) {
					t.Fatalf("%v nonce %d tag %d: Open %x, %v", name, nonceLen, tagLen, got, err)
				}
				ct[len(ct)-1] ^= 1
				if _, err := a.Open(nil, nonce, ct, aad); err != ErrVerification {
					t.Fatalf("%v nonce %d tag %d: changed tag: %v", name, nonceLen, tagLen, err)
				}
				a.Close()
				sizes++
			}
		}
	}
	a, err := Default.NewAEAD(AES128CCM, key[:16])
	if err != nil {
		t.Fatal(err)
	}
	if a.NonceSize() != 12 || a.Overhead() != 16 {
		t.Errorf("CCM defaults: nonce %d, tag %d; want 12, 16", a.NonceSize(), a.Overhead())
	}
	a.Close()
	for _, bad := range [][2]int{{6, 16}, {14, 16}, {12, 2}, {12, 3}, {12, 5}, {12, 18}, {12, 0}, {0, 16}} {
		if a, err := Default.NewAEAD(AES128CCM, key[:16], WithIVSize(bad[0]), WithTagSize(bad[1])); err == nil {
			a.Close()
			t.Errorf("CCM nonce %d tag %d accepted", bad[0], bad[1])
		}
	}
	t.Logf("F-18: %d CCM sizes (AES-128 and AES-256, nonce 7..13, even tag 4..16) round-trip and refuse a changed tag; defaults nonce 12, tag 16", sizes)
}

// TestOpenWritesIntoDst checks R4's "decrypt into dst": Open appends the plaintext into dst's spare
// capacity, in place, with no other buffer; a failed Open leaves zeros in that capacity, never plaintext.
func TestOpenWritesIntoDst(t *testing.T) {
	for _, name := range []CipherName{AES256GCM, ChaCha20Poly1305, AES256CCM} {
		t.Run(name.String(), func(t *testing.T) {
			if fipsRefusesAEAD(t, name, func() (*AEAD, error) { return Default.NewAEAD(name, bytes.Repeat([]byte{7}, 32)) }) {
				return
			}
			a, err := Default.NewAEAD(name, bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			nonce, pt, aad := make([]byte, a.NonceSize()), bytes.Repeat([]byte("plaintext!"), 10), []byte("aad")
			ct, err := a.SealErr(nil, nonce, pt, aad)
			if err != nil {
				t.Fatal(err)
			}
			dst := make([]byte, 3, 3+len(pt))
			copy(dst, "abc")
			out, err := a.Open(dst, nonce, ct, aad)
			if err != nil {
				t.Fatal(err)
			}
			if unsafe.SliceData(out) != unsafe.SliceData(dst) || !bytes.Equal(out[:3], []byte("abc")) || !bytes.Equal(out[3:], pt) {
				t.Fatalf("Open did not write into dst's capacity: %x", out)
			}
			// In place, as crypto/cipher allows: dst = ct[:0].
			ct2 := append([]byte(nil), ct...)
			if out, err := a.Open(ct2[:0], nonce, ct2, aad); err != nil || !bytes.Equal(out, pt) || unsafe.SliceData(out) != unsafe.SliceData(ct2) {
				t.Fatalf("in-place Open = %x, %v", out, err)
			}
			buf := make([]byte, 0, len(pt))
			full := buf[:cap(buf)]
			for i := range full {
				full[i] = 0xAA
			}
			ct[len(ct)-1] ^= 1
			if out, err := a.Open(buf, nonce, ct, aad); err != ErrVerification || out != nil {
				t.Fatalf("Open of a changed tag = %x, %v", out, err)
			}
			if !bytes.Equal(full, make([]byte, len(full))) {
				t.Fatalf("a failed Open left %x in dst's capacity, want zeros", full)
			}
			if _, err := a.Open(ct[1:1], nonce, ct, aad); err == nil {
				t.Fatal("Open into a buffer that overlaps the ciphertext inexactly: no error")
			}
		})
	}
}

// TestOracleErrorsAreBare checks R15: every oracle-tier failure returns exactly ErrVerification (==, not a
// wrapped error with detail): AEAD Open with a changed tag, ciphertext or AAD, or a ciphertext shorter than
// the tag; CBC decryption with bad padding; key unwrap of a changed or malformed input.
func TestOracleErrorsAreBare(t *testing.T) {
	for _, name := range []CipherName{AES128GCM, AES256GCM, ChaCha20Poly1305, AES128CCM, AES256CCM} {
		if fipsRefusesAEAD(t, name, func() (*AEAD, error) { return Default.NewAEAD(name, make([]byte, 32)) }) {
			continue
		}
		a, err := Default.NewAEAD(name, make([]byte, map[bool]int{true: 32, false: 16}[name == AES256GCM || name == ChaCha20Poly1305 || name == AES256CCM]))
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, a.NonceSize())
		ct, _ := a.SealErr(nil, nonce, []byte("secret message"), []byte("aad"))
		for what, mut := range map[string]func() ([]byte, []byte){
			"tag":        func() ([]byte, []byte) { c := bytes.Clone(ct); c[len(c)-1] ^= 1; return c, []byte("aad") },
			"ciphertext": func() ([]byte, []byte) { c := bytes.Clone(ct); c[0] ^= 1; return c, []byte("aad") },
			"aad":        func() ([]byte, []byte) { return ct, []byte("aae") },
			"short":      func() ([]byte, []byte) { return ct[:a.Overhead()-1], []byte("aad") },
			"empty":      func() ([]byte, []byte) { return nil, []byte("aad") },
		} {
			c, ad := mut()
			if _, err := a.Open(nil, nonce, c, ad); err != ErrVerification {
				t.Errorf("%v Open with a changed %s = %v; want exactly ErrVerification", name, what, err)
			}
		}
		a.Close()
	}
	x, err := Default.NewCipher(AES256CBC, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	iv := make([]byte, 16)
	ct, _ := x.Encrypt(nil, iv, []byte("sixteen byte msg"))
	ct[len(ct)-1] ^= 0x55 // the padding block decrypts to garbage
	for what, c := range map[string][]byte{"padding": ct, "length": ct[:len(ct)-1], "empty": nil} {
		if _, err := x.Decrypt(nil, iv, c); err != ErrVerification {
			t.Errorf("CBC Decrypt with bad %s = %v; want exactly ErrVerification", what, err)
		}
	}
	for _, padded := range []bool{false, true} {
		w, err := Default.NewKeyWrap(make([]byte, 32), padded)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, _ := w.Wrap(bytes.Repeat([]byte{3}, 32))
		wrapped[3] ^= 1
		for what, c := range map[string][]byte{"wrapped": wrapped, "length": wrapped[:len(wrapped)-1], "short": wrapped[:8], "empty": nil} {
			if _, err := w.Unwrap(c); err != ErrVerification {
				t.Errorf("Unwrap (padded %v) of a changed %s = %v; want exactly ErrVerification", padded, what, err)
			}
		}
		w.Close()
	}
}

// TestLengthOverMaxInt32Rejected checks R8: an input of math.MaxInt32+1 bytes (a sparse mapping that is never
// touched) is refused before any cgo call, as plaintext and as AAD of AEAD.Seal, as ciphertext and AAD of
// Open, and as input of Cipher and KeyWrap.
func TestLengthOverMaxInt32Rejected(t *testing.T) {
	big, err := syscall.Mmap(-1, 0, math.MaxInt32+1, syscall.PROT_READ, syscall.MAP_PRIVATE|syscall.MAP_ANON|syscall.MAP_NORESERVE)
	if err != nil {
		t.Fatalf("sparse mmap of %d bytes: %v", math.MaxInt32+1, err)
	}
	defer syscall.Munmap(big)
	a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	x, err := Default.NewCipher(AES256CTR, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	cbc, err := Default.NewCipher(AES256CBC, make([]byte, 32), WithPadding(PaddingNone))
	if err != nil {
		t.Fatal(err)
	}
	defer cbc.Close()
	w, err := Default.NewKeyWrap(make([]byte, 32), true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	nonce, iv := make([]byte, 12), make([]byte, 16)
	for name, call := range map[string]func() error{
		"AEAD.Seal plaintext": func() error { _, err := a.SealErr(nil, nonce, big, nil); return err },
		"AEAD.Seal aad":       func() error { _, err := a.SealErr(nil, nonce, []byte("x"), big); return err },
		"AEAD.Open":           func() error { _, err := a.Open(nil, nonce, big, nil); return err },
		"AEAD.Open aad":       func() error { _, err := a.Open(nil, nonce, make([]byte, 32), big); return err },
		"Cipher.Encrypt CTR":  func() error { _, err := x.Encrypt(nil, iv, big); return err },
		"Cipher.Decrypt CTR":  func() error { _, err := x.Decrypt(nil, iv, big); return err },
		"Cipher.Encrypt CBC":  func() error { _, err := cbc.Encrypt(nil, iv, big); return err },
		"Cipher.Decrypt CBC":  func() error { _, err := cbc.Decrypt(nil, iv, big); return err },
		"KeyWrap.Wrap":        func() error { _, err := w.Wrap(big); return err },
		"KeyWrap.Unwrap":      func() error { _, err := w.Unwrap(big); return err },
	} {
		before := runtime.NumCgoCall()
		err := call()
		if d := runtime.NumCgoCall() - before; err == nil || d != 0 {
			t.Errorf("%s of %d bytes: %v after %d cgo calls; want an error before any", name, len(big), err, d)
		}
	}
	if cLen(math.MaxInt32, 0) != nil || cLen(math.MaxInt32+1, 0) == nil || cLen(math.MaxInt32-16, 16) != nil ||
		cLen(math.MaxInt32-15, 16) == nil || cLen(-1, 0) == nil {
		t.Error("cLen edges")
	}
}

// closeDuringUse runs rounds of: a fresh object, two goroutines calling op(i) in a loop (worker w with
// i = w, w+1, ..., so op alternates operations without shared state and the two start on different ones),
// while a third calls Close. Every op returns a result or ErrClosed and nothing crashes (R9, F-30); after
// Close op is ErrClosed.
func closeDuringUse(t *testing.T, rounds int, fresh func() (op func(i int) error, closeFn func() error)) {
	for r := 0; r < rounds; r++ {
		op, closeFn := fresh()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 4; i++ {
					if err := op(w + i); err != nil && !errors.Is(err, ErrClosed) {
						t.Errorf("round %d: %v", r, err)
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() { defer wg.Done(); <-start; closeFn() }()
		close(start)
		wg.Wait()
		if err := op(0); !errors.Is(err, ErrClosed) {
			t.Fatalf("round %d: after Close: %v, want ErrClosed", r, err)
		}
		if t.Failed() {
			return
		}
	}
}

func TestAEADCloseIsSafeAgainstInFlightOperations(t *testing.T) {
	for _, name := range []CipherName{AES256GCM, AES256CCM} {
		closeDuringUse(t, 1500, func() (func(int) error, func() error) {
			a, err := Default.NewAEAD(name, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			nonce := make([]byte, 12)
			ct, _ := a.SealErr(nil, nonce, []byte("data"), nil)
			return func(n int) error {
				if n%2 == 0 {
					_, err := a.Open(nil, nonce, ct, nil)
					return err
				}
				_, err := a.SealErr(nil, nonce, []byte("data"), nil)
				return err
			}, a.Close
		})
	}
}

// TestAEADConcurrentSealOpen answers F-09: one EVP_AEAD_CTX (AES-256-GCM, ChaCha20-Poly1305) and one CCM
// template, shared by 8 goroutines that Seal and Open 300 times each, give every goroutine the ciphertext a
// single goroutine gets and the plaintext back, under -race.
func TestAEADConcurrentSealOpen(t *testing.T) {
	for _, name := range []CipherName{AES256GCM, ChaCha20Poly1305, AES256CCM} {
		if fipsRefusesAEAD(t, name, func() (*AEAD, error) { return Default.NewAEAD(name, bytes.Repeat([]byte{1}, 32)) }) {
			continue
		}
		a, err := Default.NewAEAD(name, bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		nonce, pt, aad := bytes.Repeat([]byte{2}, 12), bytes.Repeat([]byte("data"), 50), []byte("aad")
		want, err := a.SealErr(nil, nonce, pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 300; i++ {
					ct, err := a.SealErr(nil, nonce, pt, aad)
					if err != nil || !bytes.Equal(ct, want) {
						t.Errorf("%v: concurrent Seal = %x, %v", name, ct, err)
						return
					}
					if got, err := a.Open(nil, nonce, ct, aad); err != nil || !bytes.Equal(got, pt) {
						t.Errorf("%v: concurrent Open = %x, %v", name, got, err)
						return
					}
				}
			}()
		}
		wg.Wait()
		a.Close()
		if !t.Failed() {
			t.Logf("F-09: %v: 8 goroutines x 300 Seal+Open on one shared context: every ciphertext equals the single-goroutine one, every Open returns the plaintext: yes", name)
		}
	}
}

// TestAEADCtxInSecureBuffer answers F-05 (D-6): EVP_AEAD_CTX is a public struct, initialised in place by
// EVP_AEAD_CTX_init inside a SecureBuffer that holds exactly it, and the AEAD built on it computes the right
// answer (checked against crypto/cipher's AES-GCM).
func TestAEADCtxInSecureBuffer(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	a, err := Default.NewAEAD(AES256GCM, key)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	view := a.buf.Bytes()
	if len(view) != aeadCtxSize || unsafe.Pointer(a.ctx) != unsafe.Pointer(&view[0]) {
		t.Fatalf("ctx %p, SecureBuffer %p of %d bytes; want the ctx at the start of a %d-byte buffer", a.ctx, &view[0], len(view), aeadCtxSize)
	}
	nonce, pt := make([]byte, 12), []byte("in-place EVP_AEAD_CTX")
	got, err := a.SealErr(nil, nonce, pt, nil)
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	if want := g.Seal(nil, nonce, pt, nil); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Seal = %x, %v; crypto/cipher %x", got, err, want)
	}
	t.Logf("F-05: EVP_AEAD_CTX is a public struct of %d bytes; EVP_AEAD_CTX_init ran in place in a locked SecureBuffer and the AEAD matches crypto/cipher: yes", aeadCtxSize)
}

// TestAEADRejectsBadParams checks the Go-side validation (R13) and R7 for AEAD.
func TestAEADRejectsBadParams(t *testing.T) {
	for _, bad := range []struct {
		name CipherName
		key  int
		opts []AEADOption
	}{
		{AES128CBC, 16, nil}, {AES256Wrap, 32, nil}, {0, 16, nil}, {ChaCha20Poly1305 + 1, 32, nil},
		{AES128GCM, 32, nil}, {AES256GCM, 16, nil}, {ChaCha20Poly1305, 16, nil}, {AES128CCM, 15, nil},
		{AES128GCM, 16, []AEADOption{WithIVSize(0)}}, {AES128GCM, 16, []AEADOption{WithTagSize(11)}},
		{AES128GCM, 16, []AEADOption{WithTagSize(17)}}, {ChaCha20Poly1305, 32, []AEADOption{WithIVSize(8)}},
		{ChaCha20Poly1305, 32, []AEADOption{WithTagSize(8)}},
	} {
		if a, err := Default.NewAEAD(bad.name, make([]byte, bad.key), bad.opts...); err == nil || a != nil {
			t.Errorf("NewAEAD(%v, %d-byte key, %d options) = %v, %v; want an error", bad.name, bad.key, len(bad.opts), a, err)
		}
	}
	a, err := Default.NewAEAD(AES128GCM, make([]byte, 16), WithIVSize(16), WithTagSize(12))
	if err != nil {
		t.Fatal(err)
	}
	if a.NonceSize() != 16 || a.Overhead() != 12 || a.Name() != AES128GCM {
		t.Errorf("NonceSize %d, Overhead %d, Name %v", a.NonceSize(), a.Overhead(), a.Name())
	}
	if _, err := a.SealErr(nil, make([]byte, 12), nil, nil); err == nil {
		t.Error("Seal with a nonce of the wrong size: no error")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Seal with a nonce of the wrong size did not panic")
			}
		}()
		a.Seal(nil, make([]byte, 12), nil, nil)
	}()
	a.Close()
	a.Close()
	if _, err := a.SealErr(nil, make([]byte, 16), nil, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("SealErr after Close = %v", err)
	}
	if _, err := a.Open(nil, make([]byte, 16), make([]byte, 12), nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Open after Close = %v", err)
	}
	var nilAEAD *AEAD
	if _, err := nilAEAD.Open(nil, nil, nil, nil); !errors.Is(err, ErrClosed) || nilAEAD.Close() != nil {
		t.Errorf("nil AEAD Open = %v", err)
	}
	ctx, _ := NewContext(General)
	ctx.Close()
	if a, err := ctx.NewAEAD(AES128GCM, make([]byte, 16)); a != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewAEAD on a closed Context = %v, %v", a, err)
	}
}

// TestCCMModeLimit checks R8's "or the mode's limit" for AES-CCM: a nonce of n bytes leaves L = 15 - n bytes
// for the message length (NIST SP 800-38C §A.1, RFC 3610), so a payload is shorter than 2^(8·L) bytes. For
// every CCM key size, a payload at the limit is sealed and opened, and one byte over it is refused in Go,
// before any cgo call: Seal with an error, Open with exactly ErrVerification (no ciphertext that long can
// have come from Seal). The 13-byte nonce gives the limit 65535 and the 12-byte nonce 16 MiB - 1; from 11
// bytes on, the limit is 4 GiB or more and cLen's MaxInt32 bound is the lower one.
func TestCCMModeLimit(t *testing.T) {
	for _, name := range []CipherName{AES128CCM, AES192CCM, AES256CCM} {
		keyLen, _, _ := aeadKeyLen(name)
		for _, nlen := range []int{13, 12} {
			limit := 1<<(8*(15-nlen)) - 1
			t.Run(fmt.Sprintf("%v/nonce%d", name, nlen), func(t *testing.T) {
				a, err := Default.NewAEAD(name, make([]byte, keyLen), WithIVSize(nlen))
				if err != nil {
					t.Fatal(err)
				}
				defer a.Close()
				nonce := make([]byte, nlen)
				// At the limit: taken, both ways.
				pt := make([]byte, limit)
				ct, err := a.SealErr(nil, nonce, pt, nil)
				if err != nil {
					t.Fatalf("Seal of %d bytes (the limit): %v", limit, err)
				}
				if back, err := a.Open(nil, nonce, ct, nil); err != nil || len(back) != limit {
					t.Fatalf("Open of %d bytes (the limit): %d bytes, %v", limit, len(back), err)
				}
				// One over: refused in Go.
				over := make([]byte, limit+1)
				before := runtime.NumCgoCall()
				out, err := a.SealErr(nil, nonce, over, nil)
				if calls := runtime.NumCgoCall() - before; err == nil || out != nil || calls != 0 {
					t.Errorf("Seal of %d bytes (over the limit) = %d bytes, %v, %d cgo calls; want an error and 0 calls",
						limit+1, len(out), err, calls)
				}
				body := make([]byte, limit+1+a.Overhead())
				before = runtime.NumCgoCall()
				out, err = a.Open(nil, nonce, body, nil)
				if calls := runtime.NumCgoCall() - before; err != ErrVerification || out != nil || calls != 0 {
					t.Errorf("Open of a %d-byte body (over the limit) = %d bytes, %v, %d cgo calls; want exactly ErrVerification and 0 calls",
						limit+1, len(out), err, calls)
				}
			})
		}
	}
}
