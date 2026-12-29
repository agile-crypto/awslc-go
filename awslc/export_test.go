//go:build cgo && linux

package awslc

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// The tests of the secure export variants (DESIGN 6.4.5, R21): key bytes in a SecureBuffer, or wrapped with
// AES-KWP, and never as a plain Go slice. Linux only, as SecureBuffer is.

func newSB(t *testing.T, n int) *SecureBuffer {
	t.Helper()
	sb, err := NewSecureBuffer(n)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sb.Close() })
	return sb
}

func newKWP(t *testing.T, kek []byte) *KeyWrap {
	t.Helper()
	w, err := Default.NewKeyWrap(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

// fill sets every byte of sb to b, as a buffer that held another secret before would be.
func fill(sb *SecureBuffer, b byte) {
	p := sb.Bytes()
	for i := range p {
		p[i] = b
	}
}

// TestSecureExportRoundTrip checks the SecureBuffer paths against the plain []byte paths:
//
//   - AES-256: GenerateKeyInto fills a 32-byte SecureBuffer (not all zero, two calls differ);
//     NewAEADFromSecure on it seals what an AEAD from NewAEAD on the same bytes opens, and the other way.
//   - Ed25519 and ML-DSA-65: MarshalPrivateKeyInto writes exactly MarshalPKCS8's bytes at the start of the
//     buffer, the rest zero, and returns their length; ParsePrivateKeySecure of those bytes gives a key whose
//     signatures verify under the original's public key, and the other way.
func TestSecureExportRoundTrip(t *testing.T) {
	t.Run("AES-256", func(t *testing.T) {
		sb, sb2 := newSB(t, 32), newSB(t, 32)
		if err := Default.GenerateKeyInto(sb); err != nil {
			t.Fatal(err)
		}
		if err := Default.GenerateKeyInto(sb2); err != nil {
			t.Fatal(err)
		}
		if allZero(sb.Bytes()) || bytes.Equal(sb.Bytes(), sb2.Bytes()) {
			t.Fatalf("GenerateKeyInto: %x and %x", sb.Bytes(), sb2.Bytes())
		}
		sec, err := Default.NewAEADFromSecure(AES256GCM, sb)
		if err != nil {
			t.Fatal(err)
		}
		defer sec.Close()
		plain, err := Default.NewAEAD(AES256GCM, bytes.Clone(sb.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		defer plain.Close()
		nonce := make([]byte, 12)
		for _, p := range [][2]*AEAD{{sec, plain}, {plain, sec}} {
			ct, err := p[0].SealErr(nil, nonce, []byte("message"), []byte("aad"))
			if err != nil {
				t.Fatal(err)
			}
			if pt, err := p[1].Open(nil, nonce, ct, []byte("aad")); err != nil || string(pt) != "message" {
				t.Errorf("Open = %q, %v", pt, err)
			}
		}
		if n := sec.NonceSize(); n != 12 {
			t.Errorf("NonceSize = %d", n)
		}
	})
	for _, alg := range []KeyAlgorithm{Ed25519, MLDSA65} {
		t.Run(alg.String(), func(t *testing.T) {
			k := genKey(t, alg)
			der, err := k.MarshalPKCS8()
			if err != nil {
				t.Fatal(err)
			}
			sb := newSB(t, 8192)
			fill(sb, 0xAA) // a reused buffer: what it held before must not stay after the DER (D-17 item 3)
			n, err := k.MarshalPrivateKeyInto(sb)
			if err != nil || n != len(der) || !bytes.Equal(sb.Bytes()[:n], der) || !allZero(sb.Bytes()[n:]) {
				t.Fatalf("MarshalPrivateKeyInto = %d, %v; want %d, MarshalPKCS8's bytes then zeros", n, err, len(der))
			}
			k2, err := Default.ParsePrivateKeySecure(sb, n)
			if err != nil {
				t.Fatal(err)
			}
			defer k2.Close()
			if typ, _ := k2.Type(); typ != alg {
				t.Fatalf("parsed type %v", typ)
			}
			msg := []byte("secure export")
			for _, p := range [][2]*Key{{k, k2}, {k2, k}} {
				sig, err := p[0].Sign(msg, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := p[1].Verify(msg, sig, nil); err != nil {
					t.Errorf("Verify: %v", err)
				}
			}
			again, err := k2.MarshalPKCS8()
			if err != nil || !bytes.Equal(again, der) {
				t.Errorf("the parsed key marshals to other bytes: %v", err)
			}
		})
	}
}

// TestWrappedExportIsRFC5649 checks the wrapped variants against KeyWrap AES-KWP (whose RFC 5649 vectors
// TestKeyWrapRFC5649 runs) for an Ed25519, an EC P-256 and an RSA-2048 key under a 256-bit and a 128-bit
// KEK: MarshalPrivateKeyWrapped's blob unwraps with KeyWrap.Unwrap to exactly MarshalPKCS8's bytes, and
// KeyWrap.Wrap of those bytes is the same blob (KWP is deterministic). UnwrapKeyInto then ParsePrivateKeySecure
// with the length it returned give a key that signs as the original does. WrapKey of a SecureBuffer is
// KeyWrap.Wrap of its bytes, checked on RFC 5649 section 6's vectors.
func TestWrappedExportIsRFC5649(t *testing.T) {
	keks := [][]byte{bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x17}, 16)}
	for _, c := range []struct {
		alg  KeyAlgorithm
		opts []KeyOption
	}{{Ed25519, nil}, {EC, []KeyOption{WithGroup(P256)}}, {RSA, nil}} {
		k := genKey(t, c.alg, c.opts...)
		der, err := k.MarshalPKCS8()
		if err != nil {
			t.Fatal(err)
		}
		for _, kek := range keks {
			w := newKWP(t, kek)
			blob, err := k.MarshalPrivateKeyWrapped(w)
			if err != nil {
				t.Fatalf("%v: MarshalPrivateKeyWrapped: %v", c.alg, err)
			}
			if got, err := w.Unwrap(blob); err != nil || !bytes.Equal(got, der) {
				t.Errorf("%v: KeyWrap.Unwrap of the blob = %d bytes, %v; want MarshalPKCS8's %d", c.alg, len(got), err, len(der))
			}
			if want, err := w.Wrap(der); err != nil || !bytes.Equal(blob, want) {
				t.Errorf("%v: the blob is not KeyWrap.Wrap(MarshalPKCS8()): %v", c.alg, err)
			}
			sb := newSB(t, len(blob)-8)
			n, err := UnwrapKeyInto(w, blob, sb)
			if err != nil || n != len(der) || !bytes.Equal(sb.Bytes()[:n], der) || !allZero(sb.Bytes()[n:]) {
				t.Fatalf("%v: UnwrapKeyInto = %d, %v; want %d and the DER", c.alg, n, err, len(der))
			}
			// A larger buffer that held something before: the DER at its start, all the rest zero (D-17 item 3).
			big := newSB(t, len(blob)+64)
			fill(big, 0xAA)
			if n, err := UnwrapKeyInto(w, blob, big); err != nil || n != len(der) || !bytes.Equal(big.Bytes()[:n], der) || !allZero(big.Bytes()[n:]) {
				t.Errorf("%v: UnwrapKeyInto a reused %d-byte buffer = %d, %v; want the DER, then zeros", c.alg, big.Len(), n, err)
			}
			k2, err := Default.ParsePrivateKeySecure(sb, n)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("wrapped export")
			sig, err := k2.Sign(msg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := k.Verify(msg, sig, nil); err != nil {
				t.Errorf("%v: the unwrapped key's signature does not verify under the original: %v", c.alg, err)
			}
			k2.Close()
		}
	}
	cases, err := testvectors.ReadKV("rfc/keywrap_rfc3394_rfc5649.txt")
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range cases {
		if c.Fields["PADDED"] != "1" {
			continue
		}
		w := newKWP(t, c.Hex("KEK"))
		key := c.Hex("KEY")
		sb := newSB(t, len(key))
		copy(sb.Bytes(), key)
		if got, err := WrapKey(w, sb); err != nil || !bytes.Equal(got, c.Hex("WRAP")) {
			t.Errorf("line %d: WrapKey = %x, %v; want %x", c.Line, got, err, c.Hex("WRAP"))
		}
		out := newSB(t, len(c.Hex("WRAP"))-8)
		if n, err := UnwrapKeyInto(w, c.Hex("WRAP"), out); err != nil || !bytes.Equal(out.Bytes()[:n], key) {
			t.Errorf("line %d: UnwrapKeyInto = %d, %v", c.Line, n, err)
		}
		ran++
	}
	if ran != 2 {
		t.Fatalf("ran %d RFC 5649 vectors, want 2", ran)
	}
	sym := newSB(t, 32)
	if err := Default.GenerateKeyInto(sym); err != nil {
		t.Fatal(err)
	}
	w := newKWP(t, keks[0])
	blob, err := WrapKey(w, sym)
	if err != nil || len(blob) != 40 {
		t.Fatalf("WrapKey of a 32-byte key = %d bytes, %v; want 40", len(blob), err)
	}
	back := newSB(t, 32)
	if n, err := UnwrapKeyInto(w, blob, back); err != nil || n != 32 || !bytes.Equal(back.Bytes(), sym.Bytes()) {
		t.Fatalf("UnwrapKeyInto of an AES key = %d, %v", n, err)
	}
	a, err := Default.NewAEADFromSecure(AES256GCM, back)
	if err != nil {
		t.Fatalf("NewAEADFromSecure of the unwrapped key: %v", err)
	}
	a.Close()
}

// TestUnwrapKeyIntoRejectsTampered checks R15: a wrapped Ed25519 PKCS#8 with any one byte changed (each byte
// position, each bit of the first and last byte), a blob of a length AES-KWP cannot have, and a blob wrapped
// under another KEK, give exactly ErrVerification from UnwrapKeyInto, and the SecureBuffer (exactly sized,
// and a larger one, each filled beforehand) is all zero afterwards.
func TestUnwrapKeyIntoRejectsTampered(t *testing.T) {
	k := genKey(t, Ed25519)
	w := newKWP(t, bytes.Repeat([]byte{0x42}, 32))
	blob, err := k.MarshalPrivateKeyWrapped(w)
	if err != nil {
		t.Fatal(err)
	}
	sb := newSB(t, len(blob)-8)
	bigger := newSB(t, len(blob)+64)
	try := func(what string, bad []byte, kw *KeyWrap) {
		t.Helper()
		// Each buffer holds something before the call, as a reused one would: a failed unwrap leaves it all
		// zero, not only the part the blob would have filled (D-17 item 3).
		for _, b := range []*SecureBuffer{sb, bigger} {
			fill(b, 0xAA)
			n, err := UnwrapKeyInto(kw, bad, b)
			if err != ErrVerification || n != 0 {
				t.Errorf("%s: UnwrapKeyInto a %d-byte buffer = %d, %#v; want 0 and exactly ErrVerification", what, b.Len(), n, err)
			}
			if !allZero(b.Bytes()) {
				t.Fatalf("%s: the %d-byte SecureBuffer is not zero after a failed unwrap", what, b.Len())
			}
		}
	}
	// A blob of a length no AES-KWP wrap has does not unwrap either: exactly ErrVerification, as KeyWrap.Unwrap,
	// refused in Go before any cgo call.
	for _, n := range []int{0, 8, 15, 17, len(blob) - 1} {
		noCgo(t, itoa(n)+"-byte blob", func() { try(itoa(n)+"-byte blob", blob[:n], w) })
	}
	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		try("byte "+itoa(i)+" changed", bad, w)
	}
	for _, i := range []int{0, len(blob) - 1} {
		for bit := 1; bit < 256; bit <<= 1 {
			bad := bytes.Clone(blob)
			bad[i] ^= byte(bit)
			try("byte "+itoa(i)+" bit "+itoa(bit), bad, w)
		}
	}
	try("another KEK", blob, newKWP(t, bytes.Repeat([]byte{0x43}, 32)))
	if n, err := UnwrapKeyInto(w, blob, sb); err != nil || n == 0 {
		t.Fatalf("the unchanged blob: %d, %v", n, err)
	}
}

// TestSecureExportRejectsShortBuffer checks D-17 item 3's length rules, each in Go before any cgo call, each
// leaving the SecureBuffer zero: MarshalPrivateKeyInto into a buffer one byte shorter than the DER;
// UnwrapKeyInto into one shorter than len(blob)-8 (a blob of a length KWP cannot have is
// TestUnwrapKeyIntoRejectsTampered's: exactly ErrVerification); NewAEADFromSecure
// with a buffer that is not the key length; ParsePrivateKeySecure with n of 0, of -1 and of more than sb.Len();
// an unpadded KeyWrap for the three wrapped variants; a public key for the marshal variants; a nil or closed
// SecureBuffer (ErrClosed).
func TestSecureExportRejectsShortBuffer(t *testing.T) {
	k := genKey(t, Ed25519)
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	w := newKWP(t, bytes.Repeat([]byte{0x42}, 32))
	blob, err := k.MarshalPrivateKeyWrapped(w)
	if err != nil {
		t.Fatal(err)
	}
	kw, err := Default.NewKeyWrap(bytes.Repeat([]byte{0x42}, 32), false)
	if err != nil {
		t.Fatal(err)
	}
	defer kw.Close()
	pub, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	closed := newSB(t, 64)
	closed.Close()

	short := newSB(t, len(der)-1)
	shortUnwrap := newSB(t, len(blob)-9)
	aes := newSB(t, 31)
	full := newSB(t, len(der))
	for _, c := range []struct {
		name   string
		sb     *SecureBuffer
		f      func() error
		closed bool
	}{
		{"MarshalPrivateKeyInto one byte short", short, func() error { _, err := k.MarshalPrivateKeyInto(short); return err }, false},
		{"UnwrapKeyInto one byte short", shortUnwrap, func() error { _, err := UnwrapKeyInto(w, blob, shortUnwrap); return err }, false},
		{"NewAEADFromSecure(AES-256-GCM) with 31 bytes", aes, func() error { _, err := Default.NewAEADFromSecure(AES256GCM, aes); return err }, false},
		{"NewAEADFromSecure(AES-128-GCM) with 31 bytes", aes, func() error { _, err := Default.NewAEADFromSecure(AES128GCM, aes); return err }, false},
		{"NewAEADFromSecure of a key wrap", aes, func() error { _, err := Default.NewAEADFromSecure(AES256WrapPad, aes); return err }, false},
		{"ParsePrivateKeySecure n = 0", full, func() error { _, err := Default.ParsePrivateKeySecure(full, 0); return err }, false},
		{"ParsePrivateKeySecure n = -1", full, func() error { _, err := Default.ParsePrivateKeySecure(full, -1); return err }, false},
		{"ParsePrivateKeySecure n > Len", full, func() error { _, err := Default.ParsePrivateKeySecure(full, len(der)+1); return err }, false},
		{"WrapKey with an unpadded KeyWrap", full, func() error { _, err := WrapKey(kw, full); return err }, false},
		{"MarshalPrivateKeyWrapped with an unpadded KeyWrap", nil, func() error { _, err := k.MarshalPrivateKeyWrapped(kw); return err }, false},
		{"UnwrapKeyInto with an unpadded KeyWrap", full, func() error { _, err := UnwrapKeyInto(kw, blob, full); return err }, false},
		{"MarshalPrivateKeyInto of a public key", full, func() error { _, err := pub.MarshalPrivateKeyInto(full); return err }, false},
		{"MarshalPrivateKeyWrapped of a public key", nil, func() error { _, err := pub.MarshalPrivateKeyWrapped(w); return err }, false},
		{"MarshalPrivateKeyInto a nil buffer", nil, func() error { _, err := k.MarshalPrivateKeyInto(nil); return err }, true},
		{"MarshalPrivateKeyInto a closed buffer", nil, func() error { _, err := k.MarshalPrivateKeyInto(closed); return err }, true},
		{"GenerateKeyInto a closed buffer", nil, func() error { return Default.GenerateKeyInto(closed) }, true},
		{"NewAEADFromSecure of a closed buffer", nil, func() error { _, err := Default.NewAEADFromSecure(AES256GCM, closed); return err }, true},
		{"ParsePrivateKeySecure of a closed buffer", nil, func() error { _, err := Default.ParsePrivateKeySecure(closed, 1); return err }, true},
		{"WrapKey of a closed buffer", nil, func() error { _, err := WrapKey(w, closed); return err }, true},
		{"UnwrapKeyInto a closed buffer", nil, func() error { _, err := UnwrapKeyInto(w, blob, closed); return err }, true},
		{"WrapKey with a nil KeyWrap", nil, func() error { _, err := WrapKey(nil, full); return err }, true},
		{"UnwrapKeyInto with a nil KeyWrap", nil, func() error { _, err := UnwrapKeyInto(nil, blob, full); return err }, true},
	} {
		before := runtime.NumCgoCall()
		err := c.f()
		if d := runtime.NumCgoCall() - before; d != 0 {
			t.Errorf("%s: %d cgo calls; want an error before any", c.name, d)
		}
		if err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("%s: %v; want an error that is not ErrVerification", c.name, err)
		}
		if c.closed != errors.Is(err, ErrClosed) {
			t.Errorf("%s: %v; errors.Is(ErrClosed) = %v, want %v", c.name, err, !c.closed, c.closed)
		}
		if c.sb != nil && !allZero(c.sb.Bytes()) {
			t.Errorf("%s: wrote into the SecureBuffer", c.name)
		}
	}
	// Exactly long enough is accepted: the DER's length for the marshal, len(blob)-8 for the unwrap.
	if n, err := k.MarshalPrivateKeyInto(full); err != nil || n != len(der) {
		t.Errorf("MarshalPrivateKeyInto a buffer of exactly the DER's length = %d, %v", n, err)
	}
	// n = 1 is inside 1..sb.Len(): it reaches AWS-LC, which refuses one byte as DER.
	before := runtime.NumCgoCall()
	if _, err := Default.ParsePrivateKeySecure(full, 1); err == nil {
		t.Error("ParsePrivateKeySecure of one byte succeeded")
	}
	if d := runtime.NumCgoCall() - before; d != 1 {
		t.Errorf("ParsePrivateKeySecure with n = 1 made %d cgo calls; want 1 (n = 1 is in range, the parser refuses it)", d)
	}
	exact := newSB(t, len(blob)-8)
	if n, err := UnwrapKeyInto(w, blob, exact); err != nil || n != len(der) {
		t.Errorf("UnwrapKeyInto a buffer of exactly len(blob)-8 = %d, %v", n, err)
	}
	// Trailing bytes after the DER, within n, are refused (doc.go's rule); n = the DER's length parses.
	padded := newSB(t, len(der)+1)
	copy(padded.Bytes(), der)
	if _, err := Default.ParsePrivateKeySecure(padded, len(der)+1); err == nil {
		t.Error("ParsePrivateKeySecure accepted a byte after the DER")
	}
	if k2, err := Default.ParsePrivateKeySecure(padded, len(der)); err != nil {
		t.Errorf("ParsePrivateKeySecure of exactly the DER: %v", err)
	} else {
		k2.Close()
	}
}

// TestSecureExportCgoCalls is the cgo budget of the export variants (R1): each is one cgo call, except
// NewAEADFromSecure, which has NewAEAD's budget: one for AES-CCM (the keyed template), two for AES-GCM and
// ChaCha20-Poly1305 (the locked memory of the key schedule, then its init).
func TestSecureExportCgoCalls(t *testing.T) {
	k := genKey(t, Ed25519)
	w := newKWP(t, bytes.Repeat([]byte{0x42}, 32))
	blob, err := k.MarshalPrivateKeyWrapped(w)
	if err != nil {
		t.Fatal(err)
	}
	sb, sym, out := newSB(t, 64), newSB(t, 32), newSB(t, 64)
	n, err := k.MarshalPrivateKeyInto(sb)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []*Key
	var aeads []*AEAD
	defer func() {
		for _, k := range parsed {
			k.Close()
		}
		for _, a := range aeads {
			a.Close()
		}
	}()
	newAEADFrom := func(name CipherName) func() error {
		return func() error {
			a, err := Default.NewAEADFromSecure(name, sym)
			if a != nil {
				aeads = append(aeads, a)
			}
			return err
		}
	}
	for _, c := range []struct {
		name  string
		calls int64
		f     func() error
	}{
		{"GenerateKeyInto", 1, func() error { return Default.GenerateKeyInto(sym) }},
		{"MarshalPrivateKeyInto", 1, func() error { _, err := k.MarshalPrivateKeyInto(sb); return err }},
		{"ParsePrivateKeySecure", 1, func() error {
			k2, err := Default.ParsePrivateKeySecure(sb, n)
			parsed = append(parsed, k2)
			return err
		}},
		{"WrapKey", 1, func() error { _, err := WrapKey(w, sym); return err }},
		{"MarshalPrivateKeyWrapped", 1, func() error { _, err := k.MarshalPrivateKeyWrapped(w); return err }},
		{"UnwrapKeyInto", 1, func() error { _, err := UnwrapKeyInto(w, blob, out); return err }},
		{"NewAEADFromSecure(AES-256-CCM)", 1, newAEADFrom(AES256CCM)},
		{"NewAEADFromSecure(AES-256-GCM)", 2, newAEADFrom(AES256GCM)},
		{"NewAEADFromSecure(ChaCha20-Poly1305)", 2, newAEADFrom(ChaCha20Poly1305)},
	} {
		if c.name == "NewAEADFromSecure(ChaCha20-Poly1305)" &&
			fipsRefusesAEAD(t, ChaCha20Poly1305, func() (*AEAD, error) { return Default.NewAEADFromSecure(ChaCha20Poly1305, sym) }) {
			continue // D-18 item 7: refused before any cgo call in the FIPS flavour
		}
		before := runtime.NumCgoCall()
		if err := c.f(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if d := runtime.NumCgoCall() - before; d != c.calls {
			t.Errorf("%s made %d cgo calls, want %d", c.name, d, c.calls)
		}
	}
}
