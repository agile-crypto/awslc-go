//go:build cgo

package awslc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"strconv"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// rspMsg returns a ShortMsg case's message: Len is in bits, and the empty message is written "Msg = 00".
func rspMsg(t *testing.T, c testvectors.RSPCase) []byte {
	t.Helper()
	bits, err := strconv.Atoi(c.Fields["Len"])
	if err != nil {
		t.Fatalf("line %d: Len %q: %v", c.Line, c.Fields["Len"], err)
	}
	if bits%8 != 0 {
		t.Fatalf("line %d: Len %d is not whole bytes (byte-oriented files only)", c.Line, bits)
	}
	return c.Hex("Msg")[:bits/8]
}

// runShortMsg checks every case of a CAVP ShortMsg file through the one-shot Digest and through a Hash fed
// the message in two writes.
func runShortMsg(t *testing.T, name DigestName, file string) {
	cases, err := testvectors.ReadRSP(file)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Default.NewHash(name)
	if err != nil {
		t.Fatalf("NewHash(%s): %v", name, err)
	}
	defer h.Close()
	for _, c := range cases {
		msg, want := rspMsg(t, c), c.Hex("MD")
		got, err := Digest(name, msg)
		if err != nil {
			t.Fatalf("line %d: Digest: %v", c.Line, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("line %d: Digest(%s, %d bytes) = %x\nwant %x", c.Line, name, len(msg), got, want)
		}
		h.Reset()
		h.Write(msg[:len(msg)/2])
		h.Write(msg[len(msg)/2:])
		if got := h.Sum(nil); !bytes.Equal(got, want) || h.Err() != nil {
			t.Fatalf("line %d: Hash.Sum = %x (err %v)\nwant %x", c.Line, got, h.Err(), want)
		}
	}
	t.Logf("%s: %d CAVP cases from %s", name, len(cases), file)
}

// TestDigestKAT runs the FIPS 180-4 CAVP ShortMsg vectors (SHA-1 and SHA-2).
func TestDigestKAT(t *testing.T) {
	for _, tc := range []struct {
		name DigestName
		file string
	}{
		{SHA1, "SHA1ShortMsg.rsp"},
		{SHA224, "SHA224ShortMsg.rsp"},
		{SHA256, "SHA256ShortMsg.rsp"},
		{SHA384, "SHA384ShortMsg.rsp"},
		{SHA512, "SHA512ShortMsg.rsp"},
		{SHA512_224, "SHA512_224ShortMsg.rsp"},
		{SHA512_256, "SHA512_256ShortMsg.rsp"},
	} {
		t.Run(tc.name.String(), func(t *testing.T) { runShortMsg(t, tc.name, tc.file) })
	}
}

// TestSHA3KAT runs the FIPS 202 CAVP ShortMsg vectors for SHA3-224/256/384/512.
func TestSHA3KAT(t *testing.T) {
	for _, tc := range []struct {
		name DigestName
		file string
	}{
		{SHA3_224, "SHA3_224ShortMsg.rsp"},
		{SHA3_256, "SHA3_256ShortMsg.rsp"},
		{SHA3_384, "SHA3_384ShortMsg.rsp"},
		{SHA3_512, "SHA3_512ShortMsg.rsp"},
	} {
		t.Run(tc.name.String(), func(t *testing.T) { runShortMsg(t, tc.name, tc.file) })
	}
}

// TestSHAKEKAT runs the FIPS 202 CAVP vectors for SHAKE128 and SHAKE256: ShortMsg (fixed output length, the
// [Outputlen] section) and VariableOut (every output length the CAVP tests, its own Outputlen per case), each
// through DigestXOF and through a Hash's SumXOF.
func TestSHAKEKAT(t *testing.T) {
	for _, tc := range []struct {
		name DigestName
		file string
	}{
		{SHAKE128, "SHAKE128ShortMsg.rsp"},
		{SHAKE128, "SHAKE128VariableOut.rsp"},
		{SHAKE256, "SHAKE256ShortMsg.rsp"},
		{SHAKE256, "SHAKE256VariableOut.rsp"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			cases, err := testvectors.ReadRSP(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			h, err := Default.NewHash(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			for _, c := range cases {
				var msg []byte
				var outBits string
				if _, ok := c.Fields["Len"]; ok {
					msg, outBits = rspMsg(t, c), c.Section["Outputlen"]
				} else {
					msg, outBits = c.Hex("Msg"), c.Fields["Outputlen"]
				}
				bits, err := strconv.Atoi(outBits)
				if err != nil || bits%8 != 0 {
					t.Fatalf("line %d: output length %q", c.Line, outBits)
				}
				want := c.Hex("Output")
				got, err := DigestXOF(tc.name, msg, bits/8)
				if err != nil {
					t.Fatalf("line %d: DigestXOF: %v", c.Line, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("line %d: DigestXOF(%s, %d bytes, %d) = %x\nwant %x", c.Line, tc.name, len(msg), bits/8, got, want)
				}
				h.Reset()
				h.Write(msg)
				if got, err := h.SumXOF(bits / 8); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("line %d: SumXOF = %x, %v\nwant %x", c.Line, got, err, want)
				}
			}
			t.Logf("%s: %d CAVP cases from %s", tc.name, len(cases), tc.file)
		})
	}
}

// TestSumDoesNotChangeState checks hash.Hash's rule that Sum leaves the state as it was: two Sums agree, a
// Write after a Sum continues the same message, and the result equals the standard library's. SumXOF follows
// the same rule.
func TestSumDoesNotChangeState(t *testing.T) {
	h, err := Default.NewHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	var _ hash.Hash = h

	h.Write([]byte("hello, "))
	first := h.Sum(nil)
	second := h.Sum([]byte("prefix"))
	if want := sha256.Sum256([]byte("hello, ")); !bytes.Equal(first, want[:]) {
		t.Fatalf("Sum = %x, want %x", first, want)
	}
	if !bytes.Equal(second, append([]byte("prefix"), first...)) {
		t.Fatalf("second Sum = %x, want prefix || %x", second, first)
	}
	h.Write([]byte("world"))
	if got, want := h.Sum(nil), sha256.Sum256([]byte("hello, world")); !bytes.Equal(got, want[:]) {
		t.Fatalf("Sum after a further Write = %x, want %x", got, want)
	}
	if err := h.Err(); err != nil {
		t.Fatal(err)
	}

	x, err := Default.NewHash(SHAKE256)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	x.Write([]byte("hello, "))
	a, err1 := x.SumXOF(40)
	b, err2 := x.SumXOF(40)
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatalf("two SumXOF calls: %x, %v; %x, %v", a, err1, b, err2)
	}
	x.Write([]byte("world"))
	got, err := x.SumXOF(40)
	want, _ := DigestXOF(SHAKE256, []byte("hello, world"), 40)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("SumXOF after a further Write = %x, %v; want %x", got, err, want)
	}
}

// TestXOFNotEmpty checks that an extendable-output function never yields an empty or default-length digest:
// Sum and Digest on SHAKE are errors, SumXOF and DigestXOF need a length of at least one byte and return
// exactly that many bytes, and a fixed-length digest refuses the XOF calls.
func TestXOFNotEmpty(t *testing.T) {
	for _, name := range []DigestName{SHAKE128, SHAKE256} {
		t.Run(name.String(), func(t *testing.T) {
			if out, err := Digest(name, []byte("abc")); err == nil || out != nil {
				t.Errorf("Digest(%s) = %x, %v; want an error and no output", name, out, err)
			}
			h, err := Default.NewHash(name)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if !h.IsXOF() {
				t.Errorf("IsXOF() = false")
			}
			h.Write([]byte("abc"))
			if out := h.Sum([]byte("p")); !bytes.Equal(out, []byte("p")) || h.Err() == nil {
				t.Errorf("Sum = %x, Err %v; want the input unchanged and an error", out, h.Err())
			}
			for _, n := range []int{0, -1} {
				if out, err := h.SumXOF(n); err == nil || out != nil {
					t.Errorf("SumXOF(%d) = %x, %v; want an error", n, out, err)
				}
				if out, err := DigestXOF(name, []byte("abc"), n); err == nil || out != nil {
					t.Errorf("DigestXOF(%d) = %x, %v; want an error", n, out, err)
				}
			}
			if out, err := DigestXOF(name, []byte("abc"), maxXOFLen+1); err == nil || out != nil {
				t.Errorf("DigestXOF(maxXOFLen+1) = %d bytes, %v; want an error", len(out), err)
			}
			if out, err := h.SumXOF(maxXOFLen + 1); err == nil || out != nil {
				t.Errorf("SumXOF(maxXOFLen+1) = %d bytes, %v; want an error", len(out), err)
			}
			// The bound's exact edge: exactly 64 MiB is taken, and the first bytes are those of a short call.
			full, err := DigestXOF(name, []byte("abc"), maxXOFLen)
			if err != nil || len(full) != maxXOFLen {
				t.Errorf("DigestXOF(maxXOFLen) = %d bytes, %v; want %d", len(full), err, maxXOFLen)
			} else if head, _ := DigestXOF(name, []byte("abc"), 64); !bytes.Equal(full[:64], head) {
				t.Errorf("DigestXOF(maxXOFLen) starts %x; want %x", full[:64], head)
			}
			if out, err := h.SumXOF(maxXOFLen); err != nil || !bytes.Equal(out, full) {
				t.Errorf("SumXOF(maxXOFLen) = %d bytes, %v; want DigestXOF's", len(out), err)
			}
			for _, n := range []int{1, 17, 200, 4096} {
				out, err := DigestXOF(name, []byte("abc"), n)
				if err != nil || len(out) != n || bytes.Equal(out, make([]byte, n)) {
					t.Errorf("DigestXOF(%d) = %d bytes, %v", n, len(out), err)
				}
				if out2, err := h.SumXOF(n); err != nil || !bytes.Equal(out2, out) {
					t.Errorf("SumXOF(%d) = %x, %v; want %x", n, out2, err, out)
				}
			}
		})
	}
	if out, err := DigestXOF(SHA256, []byte("abc"), 32); err == nil || out != nil {
		t.Errorf("DigestXOF(SHA256) = %x, %v; want an error", out, err)
	}
	h, err := Default.NewHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.IsXOF() {
		t.Error("SHA256 IsXOF() = true")
	}
	if out, err := h.SumXOF(32); err == nil || out != nil {
		t.Errorf("SHA256 SumXOF = %x, %v; want an error", out, err)
	}
}

// TestHashAfterCloseIsErrClosed checks R7 for Hash and its constructors: after Close, Write and SumXOF
// return ErrClosed and Sum and Reset latch it for Err, Close is idempotent, and a closed or nil Context and
// an unknown name build nothing.
func TestHashAfterCloseIsErrClosed(t *testing.T) {
	h, err := Default.NewHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if h.Name() != SHA256 || h.Size() != 32 || h.BlockSize() != 64 {
		t.Fatalf("Name %v, Size %d, BlockSize %d", h.Name(), h.Size(), h.BlockSize())
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Err reports only what Sum or Reset latched (the Hash doc): nothing yet, and Write and SumXOF after
	// Close return ErrClosed without latching it.
	if err := h.Err(); err != nil {
		t.Errorf("Err right after Close = %v; want nil until Sum or Reset runs", err)
	}
	if n, err := h.Write([]byte("x")); n != 0 || !errors.Is(err, ErrClosed) {
		t.Errorf("Write after Close = %d, %v", n, err)
	}
	if err := h.Err(); err != nil {
		t.Errorf("Err after Write after Close = %v; want nil (Write does not latch)", err)
	}
	if out := h.Sum([]byte("p")); !bytes.Equal(out, []byte("p")) || !errors.Is(h.Err(), ErrClosed) {
		t.Errorf("Sum after Close = %x, Err %v", out, h.Err())
	}
	if out, err := h.SumXOF(8); out != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("SumXOF after Close = %x, %v", out, err)
	}
	h.Reset()
	if !errors.Is(h.Err(), ErrClosed) {
		t.Errorf("Err after Reset after Close = %v", h.Err())
	}
	var nilHash *Hash
	if _, err := nilHash.Write([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Errorf("nil Hash Write = %v", err)
	}
	if err := nilHash.Close(); err != nil {
		t.Errorf("nil Hash Close = %v", err)
	}

	ctx, err := NewContext(General)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := ctx.NewHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	ctx.Close()
	if h, err := ctx.NewHash(SHA256); h != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewHash on a closed Context = %v, %v", h, err)
	}
	var nilCtx *Context
	if h, err := nilCtx.NewHash(SHA256); h != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewHash on a nil Context = %v, %v", h, err)
	}
	// An object keeps working after its Context closes: it copied the policy when it was built (R7).
	kept.Write([]byte("abc"))
	if want := sha256.Sum256([]byte("abc")); !bytes.Equal(kept.Sum(nil), want[:]) {
		t.Errorf("Hash built before its Context closed: Sum = %x, Err %v", kept.Sum(nil), kept.Err())
	}
	for _, bad := range []DigestName{0, -1, MD5 + 1} {
		if h, err := Default.NewHash(bad); h != nil || err == nil {
			t.Errorf("NewHash(%v) = %v, %v; want an error", bad, h, err)
		}
		if out, err := Digest(bad, nil); out != nil || err == nil {
			t.Errorf("Digest(%v) = %x, %v; want an error", bad, out, err)
		}
	}
}
