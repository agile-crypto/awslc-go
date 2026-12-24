//go:build cgo

package awslc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"
	"unsafe"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// TestWycheproofAESCBCPKCS5 runs Wycheproof's AES-CBC-PKCS5 file: a valid case encrypts to ct and decrypts
// back; an invalid one (bad padding) must fail Decrypt with exactly ErrVerification.
func TestWycheproofAESCBCPKCS5(t *testing.T) {
	groups, n, err := testvectors.ReadWycheproof("v1/aes_cbc_pkcs5_test.json")
	if err != nil {
		t.Fatal(err)
	}
	var valid, invalid int
	for _, g := range groups {
		for _, tc := range g.Tests {
			key, iv, msg, ct := tc.Hex("key"), tc.Hex("iv"), tc.Hex("msg"), tc.Hex("ct")
			x, err := Default.NewCipher(aesName("CBC", len(key)), key)
			if err != nil {
				t.Fatalf("tcId %d: %v", tc.TcID, err)
			}
			pt, derr := x.Decrypt(nil, iv, ct)
			if tc.Result == "valid" {
				got, eerr := x.Encrypt(nil, iv, msg)
				if eerr != nil || !bytes.Equal(got, ct) {
					t.Errorf("tcId %d: Encrypt = %x, %v\nwant %x", tc.TcID, got, eerr, ct)
				}
				if derr != nil || !bytes.Equal(pt, msg) {
					t.Errorf("tcId %d: Decrypt = %x, %v", tc.TcID, pt, derr)
				}
				valid++
			} else {
				if derr != ErrVerification {
					t.Errorf("tcId %d (%s, %v): Decrypt = %x, %v; want ErrVerification", tc.TcID, tc.Comment, tc.Flags, pt, derr)
				}
				invalid++
			}
			x.Close()
		}
	}
	t.Logf("Wycheproof aes_cbc_pkcs5_test.json: %d cases: %d valid, %d invalid refused with ErrVerification", n, valid, invalid)
}

// TestCipherMatchesStdlib checks CBC (PKCS#7 and none) and CTR against crypto/cipher for every key size and a
// spread of lengths, including Decrypt into dst's spare capacity and in place.
func TestCipherMatchesStdlib(t *testing.T) {
	for _, keyLen := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{byte(keyLen)}, keyLen)
		block, _ := aes.NewCipher(key)
		iv := bytes.Repeat([]byte{0x11}, 16)
		for _, n := range []int{0, 1, 15, 16, 17, 64, 1000} {
			pt := bytes.Repeat([]byte{0x5a}, n)

			ctr, err := Default.NewCipher(aesName("CTR", keyLen), key)
			if err != nil {
				t.Fatal(err)
			}
			want := make([]byte, n)
			cipher.NewCTR(block, iv).XORKeyStream(want, pt)
			got, err := ctr.Encrypt(nil, iv, pt)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("CTR-%d n=%d: Encrypt %x, %v", keyLen*8, n, got, err)
			}
			back, err := ctr.Decrypt(got[:0], iv, got)
			if err != nil || !bytes.Equal(back, pt) {
				t.Errorf("CTR-%d n=%d: in-place Decrypt %x, %v", keyLen*8, n, back, err)
			}
			ctr.Close()

			// PKCS#7, as crypto/cipher with padding added by hand.
			p7 := append(bytes.Clone(pt), bytes.Repeat([]byte{byte(16 - n%16)}, 16-n%16)...)
			want = make([]byte, len(p7))
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(want, p7)
			cbc, err := Default.NewCipher(aesName("CBC", keyLen), key)
			if err != nil {
				t.Fatal(err)
			}
			got, err = cbc.Encrypt(nil, iv, pt)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("CBC-%d PKCS#7 n=%d: Encrypt %x, %v", keyLen*8, n, got, err)
			}
			dst := make([]byte, 2, 2+len(got))
			back, err = cbc.Decrypt(dst, iv, got)
			if err != nil || !bytes.Equal(back[2:], pt) || unsafe.SliceData(back) != unsafe.SliceData(dst) {
				t.Errorf("CBC-%d PKCS#7 n=%d: Decrypt into dst %x, %v", keyLen*8, n, back, err)
			}
			cbc.Close()

			if n%16 == 0 {
				none, err := Default.NewCipher(aesName("CBC", keyLen), key, WithPadding(PaddingNone))
				if err != nil {
					t.Fatal(err)
				}
				want = make([]byte, n)
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(want, pt)
				got, err = none.Encrypt(nil, iv, pt)
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("CBC-%d none n=%d: Encrypt %x, %v", keyLen*8, n, got, err)
				}
				if back, err := none.Decrypt(nil, iv, got); err != nil || !bytes.Equal(back, pt) {
					t.Errorf("CBC-%d none n=%d: Decrypt %x, %v", keyLen*8, n, back, err)
				}
				if _, err := none.Encrypt(nil, iv, append(pt, 1)); err == nil {
					t.Errorf("CBC none: Encrypt of %d bytes (not whole blocks): no error", n+1)
				}
				none.Close()
			}
		}
	}
}

// TestCipherFailedDecryptLeavesNoPlaintext checks that a CBC Decrypt with bad padding leaves zeros in dst's
// capacity, never the decrypted blocks (ossl-go's removePadding left them; R4).
func TestCipherFailedDecryptLeavesNoPlaintext(t *testing.T) {
	x, err := Default.NewCipher(AES256CBC, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	iv := make([]byte, 16)
	ct, _ := x.Encrypt(nil, iv, bytes.Repeat([]byte("p"), 40))
	ct[len(ct)-17] ^= 0x7f // corrupts the padding byte of the last block
	dst := make([]byte, 0, len(ct))
	full := dst[:cap(dst)]
	for i := range full {
		full[i] = 0xAA
	}
	if out, err := x.Decrypt(dst, iv, ct); err != ErrVerification || out != nil {
		t.Fatalf("Decrypt = %x, %v; want ErrVerification", out, err)
	}
	if !bytes.Equal(full, make([]byte, len(full))) {
		t.Fatalf("a failed Decrypt left %x in dst's capacity, want zeros", full)
	}
}

func TestCipherRejectsBadParams(t *testing.T) {
	for _, bad := range []struct {
		name CipherName
		key  int
		opts []CipherOption
	}{
		{AES128GCM, 16, nil}, {AES256CCM, 32, nil}, {ChaCha20Poly1305, 32, nil}, {AES128Wrap, 16, nil},
		{0, 16, nil}, {AES128CBC, 32, nil}, {AES256CTR, 16, nil},
		{AES128CBC, 16, []CipherOption{WithPadding(PaddingNone + 1)}},
		{AES128CTR, 16, []CipherOption{WithPadding(PaddingNone)}},
	} {
		if x, err := Default.NewCipher(bad.name, make([]byte, bad.key), bad.opts...); err == nil || x != nil {
			t.Errorf("NewCipher(%v, %d-byte key) = %v, %v; want an error", bad.name, bad.key, x, err)
		}
	}
	x, err := Default.NewCipher(AES128CBC, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	if x.IVSize() != 16 || x.BlockSize() != 16 || x.Name() != AES128CBC || x.Padding() != PaddingPKCS7 {
		t.Errorf("IVSize %d, BlockSize %d, Name %v, Padding %v", x.IVSize(), x.BlockSize(), x.Name(), x.Padding())
	}
	if _, err := x.Encrypt(nil, make([]byte, 15), nil); err == nil {
		t.Error("Encrypt with a 15-byte IV: no error")
	}
	x.Close()
	x.Close()
	if _, err := x.Encrypt(nil, make([]byte, 16), nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Encrypt after Close = %v", err)
	}
	if _, err := x.Decrypt(nil, make([]byte, 16), make([]byte, 16)); !errors.Is(err, ErrClosed) {
		t.Errorf("Decrypt after Close = %v", err)
	}
	ctx, _ := NewContext(General)
	ctx.Close()
	if x, err := ctx.NewCipher(AES128CBC, make([]byte, 16)); x != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewCipher on a closed Context = %v, %v", x, err)
	}
	if PaddingPKCS7.String() != "PKCS#7" || PaddingNone.String() != "none" {
		t.Errorf("Padding names %q %q", PaddingPKCS7, PaddingNone)
	}
}

func TestCipherCloseIsSafeAgainstInFlightOperations(t *testing.T) {
	for _, name := range []CipherName{AES256CBC, AES256CTR} {
		closeDuringUse(t, 1500, func() (func(int) error, func() error) {
			x, err := Default.NewCipher(name, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			iv := make([]byte, 16)
			ct, _ := x.Encrypt(nil, iv, []byte("data"))
			return func(n int) error {
				if n%2 == 0 {
					_, err := x.Decrypt(nil, iv, ct)
					return err
				}
				_, err := x.Encrypt(nil, iv, []byte("data"))
				return err
			}, x.Close
		})
	}
}
