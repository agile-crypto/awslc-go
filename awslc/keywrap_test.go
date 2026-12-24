//go:build cgo

package awslc

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// TestKeyWrapRFC3394 runs RFC 3394 section 4.1-4.6, Wrap and Unwrap, and Wycheproof's AES-WRAP file: valid
// cases wrap to ct and unwrap back; invalid ones are refused by Wrap (a key size KW cannot wrap) or fail
// Unwrap with exactly ErrVerification.
func TestKeyWrapRFC3394(t *testing.T) {
	runKeyWrapRFC(t, false)
	runWycheproofKeyWrap(t, "v1/aes_wrap_test.json", false)
}

// TestKeyWrapRFC5649 does the same for RFC 5649 section 6 and Wycheproof's AES-KWP file.
func TestKeyWrapRFC5649(t *testing.T) {
	runKeyWrapRFC(t, true)
	runWycheproofKeyWrap(t, "v1/aes_kwp_test.json", true)
}

func runKeyWrapRFC(t *testing.T, padded bool) {
	cases := readKV(t, "rfc/keywrap_rfc3394_rfc5649.txt")
	ran := 0
	for _, c := range cases {
		if (c.Fields["PADDED"] == "1") != padded {
			continue
		}
		w, err := Default.NewKeyWrap(c.Hex("KEK"), padded)
		if err != nil {
			t.Fatal(err)
		}
		key, want := c.Hex("KEY"), c.Hex("WRAP")
		if got, err := w.Wrap(key); err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: Wrap = %x, %v\nwant %x", c.Line, got, err, want)
		}
		if got, err := w.Unwrap(want); err != nil || !bytes.Equal(got, key) {
			t.Errorf("line %d: Unwrap = %x, %v", c.Line, got, err)
		}
		w.Close()
		ran++
	}
	t.Logf("RFC %s: %d cases", map[bool]string{false: "3394", true: "5649"}[padded], ran)
}

func runWycheproofKeyWrap(t *testing.T, file string, padded bool) {
	groups, n, err := testvectors.ReadWycheproof(file)
	if err != nil {
		t.Fatal(err)
	}
	var valid, wrapRefused, unwrapFailed int
	for _, g := range groups {
		for _, tc := range g.Tests {
			w, err := Default.NewKeyWrap(tc.Hex("key"), padded)
			if err != nil {
				t.Fatalf("tcId %d: %v", tc.TcID, err)
			}
			msg, ct := tc.Hex("msg"), tc.Hex("ct")
			got, werr := w.Wrap(msg)
			pt, uerr := w.Unwrap(ct)
			switch tc.Result {
			case "valid":
				if werr != nil || !bytes.Equal(got, ct) || uerr != nil || !bytes.Equal(pt, msg) {
					t.Errorf("tcId %d (%s): Wrap %x, %v; Unwrap %x, %v", tc.TcID, tc.Comment, got, werr, pt, uerr)
				}
				valid++
			default:
				// An invalid case either has a message KW must not wrap (Wrap refuses it; ct is then empty
				// or not a wrap of it) or a ciphertext that must not unwrap.
				if werr != nil {
					wrapRefused++
				}
				if uerr != ErrVerification {
					if len(ct) == 0 && werr != nil {
						continue
					}
					t.Errorf("tcId %d (%s, %v): Unwrap = %x, %v; want ErrVerification", tc.TcID, tc.Comment, tc.Flags, pt, uerr)
				}
				unwrapFailed++
			}
			w.Close()
		}
	}
	t.Logf("Wycheproof %s: %d cases: %d valid, %d invalid with Wrap refused, %d invalid failed Unwrap with ErrVerification",
		file, n, valid, wrapRefused, unwrapFailed)
}

func TestKeyWrapRejectsBadParams(t *testing.T) {
	for _, n := range []int{0, 8, 15, 17, 31, 33, 64} {
		if w, err := Default.NewKeyWrap(make([]byte, n), false); err == nil || w != nil {
			t.Errorf("NewKeyWrap with a %d-byte KEK = %v, %v", n, w, err)
		}
	}
	w, err := Default.NewKeyWrap(make([]byte, 16), false)
	if err != nil {
		t.Fatal(err)
	}
	if w.Name() != AES128Wrap {
		t.Errorf("Name = %v", w.Name())
	}
	for _, n := range []int{0, 8, 15, 17} {
		if out, err := w.Wrap(make([]byte, n)); err == nil {
			t.Errorf("KW Wrap of %d bytes = %x; want an error", n, out)
		}
	}
	w.Close()
	w.Close()
	if _, err := w.Wrap(make([]byte, 16)); !errors.Is(err, ErrClosed) {
		t.Errorf("Wrap after Close = %v", err)
	}
	if _, err := w.Unwrap(make([]byte, 24)); !errors.Is(err, ErrClosed) {
		t.Errorf("Unwrap after Close = %v", err)
	}
	p, err := Default.NewKeyWrap(make([]byte, 32), true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != AES256WrapPad {
		t.Errorf("Name = %v", p.Name())
	}
	if out, err := p.Wrap(nil); err == nil {
		t.Errorf("KWP Wrap of nothing = %x", out)
	}
	for _, n := range []int{1, 7, 8, 9, 100} {
		key := bytes.Repeat([]byte{byte(n)}, n)
		wr, err := p.Wrap(key)
		if err != nil {
			t.Fatalf("KWP Wrap of %d bytes: %v", n, err)
		}
		if back, err := p.Unwrap(wr); err != nil || !bytes.Equal(back, key) {
			t.Errorf("KWP %d bytes: Unwrap %x, %v", n, back, err)
		}
	}
	p.Close()
	ctx, _ := NewContext(General)
	ctx.Close()
	if w, err := ctx.NewKeyWrap(make([]byte, 16), false); w != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewKeyWrap on a closed Context = %v, %v", w, err)
	}
}

func TestKeyWrapCloseIsSafeAgainstInFlightOperations(t *testing.T) {
	for _, padded := range []bool{false, true} {
		t.Run("padded="+strconv.FormatBool(padded), func(t *testing.T) {
			closeDuringUse(t, 1500, func() (func(int) error, func() error) {
				w, err := Default.NewKeyWrap(make([]byte, 32), padded)
				if err != nil {
					t.Fatal(err)
				}
				key := bytes.Repeat([]byte{4}, 32)
				wr, _ := w.Wrap(key)
				return func(n int) error {
					if n%2 == 0 {
						_, err := w.Unwrap(wr)
						return err
					}
					_, err := w.Wrap(key)
					return err
				}, w.Close
			})
		})
	}
}

// TestKeyWrapPaddedMatchesAWSLC checks that KWP's Wrap, which pads in the shim and runs RFC 3394 wrap on the
// caller's buffer (so that AWS-LC allocates no copy of the payload), gives exactly what AWS-LC's own
// AES_wrap_key_padded gives, for every payload length from 1 to 300 bytes: every padding length, the
// one-block case (1 to 8 bytes) and the block boundaries. The RFC 5649 and Wycheproof KATs check a few
// lengths against independent values; this checks every length against the library's own RFC 5649 wrap,
// and that each wrap unwraps back.
func TestKeyWrapPaddedMatchesAWSLC(t *testing.T) {
	kek := bytes.Repeat([]byte{0x3c}, 32)
	w, err := Default.NewKeyWrap(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for n := 1; n <= 300; n++ {
		in := make([]byte, n)
		for i := range in {
			in[i] = byte(i*7 + n)
		}
		want := testKWPWrapAWSLC(kek, in)
		if want == nil {
			t.Fatalf("n %d: AES_wrap_key_padded failed", n)
		}
		got, err := w.Wrap(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("n %d: Wrap = %x, %v\nwant %x (AES_wrap_key_padded)", n, got, err, want)
		}
		if back, err := w.Unwrap(got); err != nil || !bytes.Equal(back, in) {
			t.Fatalf("n %d: Unwrap(Wrap) = %x, %v; want %x", n, back, err, in)
		}
	}
}
