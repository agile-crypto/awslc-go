//go:build cgo

package awslc

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// TestHKDFKAT runs RFC 5869 appendix A.1-A.3 through HKDF (extract and expand) and HKDFExpand (from the
// RFC's PRK), then Wycheproof's HKDF-SHA256 file.
func TestHKDFKAT(t *testing.T) {
	cases := readKV(t, "rfc/hkdf_rfc5869.txt")
	for _, c := range cases {
		d := vecDigest(t, c.Fields["DIGEST"])
		want := c.Hex("OKM")
		got, err := Default.HKDF(d, c.Hex("IKM"), c.Hex("SALT"), c.Hex("INFO"), len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: HKDF = %x, %v\nwant %x", c.Line, got, err, want)
		}
		got, err = Default.HKDFExpand(d, c.Hex("PRK"), c.Hex("INFO"), len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: HKDFExpand = %x, %v\nwant %x", c.Line, got, err, want)
		}
	}
	t.Logf("RFC 5869: %d cases", len(cases))

	groups, n, err := testvectors.ReadWycheproof("hkdf_sha256_test.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		for _, tc := range g.Tests {
			size := tc.Ints["size"]
			got, err := Default.HKDF(SHA256, tc.Hex("ikm"), tc.Hex("salt"), tc.Hex("info"), size)
			switch tc.Result {
			case "valid":
				if err != nil || !bytes.Equal(got, tc.Hex("okm")) {
					t.Errorf("Wycheproof HKDF tcId %d (%s): %x, %v", tc.TcID, tc.Comment, got, err)
				}
			default: // invalid: an output longer than 255 hash lengths
				if err == nil {
					t.Errorf("Wycheproof HKDF tcId %d (%s): want an error, got %d bytes", tc.TcID, tc.Comment, len(got))
				}
			}
		}
	}
	t.Logf("Wycheproof hkdf_sha256_test.json: %d cases", n)
}

// TestPBKDF2KAT runs RFC 6070 (PBKDF2-HMAC-SHA1) and RFC 7914 section 11 (PBKDF2-HMAC-SHA256).
func TestPBKDF2KAT(t *testing.T) {
	cases := readKV(t, "rfc/pbkdf2_rfc6070_rfc7914.txt")
	for _, c := range cases {
		iter, _ := strconv.Atoi(c.Fields["ITERATIONS"])
		want := c.Hex("DK")
		got, err := Default.PBKDF2(vecDigest(t, c.Fields["DIGEST"]), c.Hex("PASSWORD"), c.Hex("SALT"), iter, len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: PBKDF2 = %x, %v\nwant %x", c.Line, got, err, want)
		}
	}
	t.Logf("RFC 6070, RFC 7914 §11: %d cases", len(cases))
}

// TestScryptKAT runs RFC 7914 section 12.
func TestScryptKAT(t *testing.T) {
	cases := readKV(t, "rfc/scrypt_rfc7914.txt")
	for _, c := range cases {
		N, _ := strconv.Atoi(c.Fields["N"])
		r, _ := strconv.Atoi(c.Fields["R"])
		p, _ := strconv.Atoi(c.Fields["P"])
		want := c.Hex("DK")
		got, err := Default.Scrypt(c.Hex("PASSWORD"), c.Hex("SALT"), N, r, p, len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: scrypt(N=%d, r=%d, p=%d) = %x, %v\nwant %x", c.Line, N, r, p, got, err, want)
		}
	}
	t.Logf("RFC 7914 §12: %d cases", len(cases))
}

// TestSSKDFKAT runs AWS-LC v5.18.0's SSKDF vectors (crypto/fipsmodule/kdf/test/sskdf.txt: NIST ACVP
// SP 800-56C rev 2 vectors and OpenSSL's), both variants, with and without salt.
func TestSSKDFKAT(t *testing.T) {
	cases := readKV(t, "awslc/sskdf.txt")
	var digest, hmacN int
	for _, c := range cases {
		d := vecDigest(t, c.Fields["HASH"])
		want := c.Hex("EXPECT")
		var info, salt []byte
		if c.Has("INFO") {
			info = c.Hex("INFO")
		}
		if c.Has("SALT") {
			salt = c.Hex("SALT")
		}
		var got []byte
		var err error
		switch c.Fields["VARIANT"] {
		case "DIGEST":
			got, err = Default.SSKDFDigest(d, c.Hex("SECRET"), info, len(want))
			digest++
		case "HMAC":
			got, err = Default.SSKDFHMAC(d, c.Hex("SECRET"), info, salt, len(want))
			hmacN++
		default:
			t.Fatalf("line %d: VARIANT %q", c.Line, c.Fields["VARIANT"])
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: SSKDF %s %v = %x, %v\nwant %x", c.Line, c.Fields["VARIANT"], d, got, err, want)
		}
	}
	t.Logf("AWS-LC sskdf.txt: %d cases (%d digest, %d HMAC)", len(cases), digest, hmacN)
}

// TestKBKDFKAT runs AWS-LC v5.18.0's KBKDF counter-mode vectors (crypto/fipsmodule/kdf/test/kbkdf_counter.txt,
// NIST CAVP SP 800-108 counter mode, counter before the fixed data, 32-bit).
func TestKBKDFKAT(t *testing.T) {
	cases := readKV(t, "awslc/kbkdf_counter.txt")
	for _, c := range cases {
		want := c.Hex("EXPECT")
		got, err := Default.KBKDF(vecDigest(t, c.Fields["HASH"]), c.Hex("SECRET"), c.Hex("INFO"), len(want))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("line %d: KBKDF = %x, %v\nwant %x", c.Line, got, err, want)
		}
	}
	t.Logf("AWS-LC kbkdf_counter.txt: %d cases", len(cases))
}

// TestKDFCostBounds checks that every cost and size parameter out of bounds is refused in Go, before any cgo
// call (runtime.NumCgoCall does not move), and that the edge values just inside are taken.
func TestKDFCostBounds(t *testing.T) {
	pw, salt := []byte("password"), []byte("salt")
	bigInput := make([]byte, 8<<20) // 8 MiB: with 255 or more output blocks, over 2^30 bytes hashed
	refused := []struct {
		name string
		call func() ([]byte, error)
	}{
		{"PBKDF2 iterations 0", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, 0, 32) }},
		{"PBKDF2 iterations -1", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, -1, 32) }},
		{"PBKDF2 iterations max+1", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, maxPBKDF2Iterations+1, 32) }},
		{"PBKDF2 iterations MaxInt", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, math.MaxInt, 32) }},
		{"PBKDF2 output 0", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, 1, 0) }},
		{"PBKDF2 output -1", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, 1, -1) }},
		{"PBKDF2 output max+1", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, salt, 1, maxKDFOutput+1) }},
		{"PBKDF2 XOF digest", func() ([]byte, error) { return Default.PBKDF2(SHAKE128, pw, salt, 1, 32) }},
		{"PBKDF2 unknown digest", func() ([]byte, error) { return Default.PBKDF2(0, pw, salt, 1, 32) }},
		{"scrypt N 0", func() ([]byte, error) { return Default.Scrypt(pw, salt, 0, 8, 1, 32) }},
		{"scrypt N 1", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1, 8, 1, 32) }},
		{"scrypt N not a power of two", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1000, 8, 1, 32) }},
		{"scrypt N negative", func() ([]byte, error) { return Default.Scrypt(pw, salt, -1024, 8, 1, 32) }},
		{"scrypt r 0", func() ([]byte, error) { return Default.Scrypt(pw, salt, 16, 0, 1, 32) }},
		{"scrypt p 0", func() ([]byte, error) { return Default.Scrypt(pw, salt, 16, 1, 0, 32) }},
		{"scrypt r·p >= 2^30", func() ([]byte, error) { return Default.Scrypt(pw, salt, 16, 1<<15, 1<<15, 32) }},
		{"scrypt N >= 2^(16r)", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1<<16, 1, 1, 32) }},
		{"scrypt memory > 256 MiB", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1<<20, 8, 1, 32) }},
		{"scrypt memory p > 256 MiB", func() ([]byte, error) { return Default.Scrypt(pw, salt, 16, 8, 1<<18, 32) }},
		{"scrypt N MaxInt power of two", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1<<62, 8, 1, 32) }},
		{"scrypt output 0", func() ([]byte, error) { return Default.Scrypt(pw, salt, 16, 1, 1, 0) }},
		{"HKDF output 0", func() ([]byte, error) { return Default.HKDF(SHA256, pw, salt, nil, 0) }},
		{"HKDF output max+1", func() ([]byte, error) { return Default.HKDF(SHA256, pw, salt, nil, maxKDFOutput+1) }},
		{"HKDFExpand output -1", func() ([]byte, error) { return Default.HKDFExpand(SHA256, pw, nil, -1) }},
		{"SSKDF empty secret", func() ([]byte, error) { return Default.SSKDFDigest(SHA256, nil, nil, 32) }},
		{"SSKDFHMAC empty secret", func() ([]byte, error) { return Default.SSKDFHMAC(SHA256, nil, nil, nil, 32) }},
		{"KBKDF empty secret", func() ([]byte, error) { return Default.KBKDF(SHA256, nil, nil, 32) }},
		{"KBKDF XOF digest", func() ([]byte, error) { return Default.KBKDF(SHAKE256, pw, nil, 32) }},
		// Whole-call work, not only each parameter: every one of these passes each single bound.
		{"PBKDF2 max iterations × 2 blocks", func() ([]byte, error) {
			return Default.PBKDF2(SHA256, pw, salt, maxPBKDF2Iterations, 33)
		}},
		{"PBKDF2 max iterations × max output", func() ([]byte, error) {
			return Default.PBKDF2(SHA256, pw, salt, maxPBKDF2Iterations, maxKDFOutput)
		}},
		{"PBKDF2 3 iterations × max output, SHA1", func() ([]byte, error) {
			return Default.PBKDF2(SHA1, pw, salt, 3, maxKDFOutput)
		}},
		{"scrypt N 2^19, r 2, p 2^19-1 (memory exactly 256 MiB)", func() ([]byte, error) {
			return Default.Scrypt(pw, salt, 1<<19, 2, 1<<19-1, 32)
		}},
		{"scrypt N 2^14, r 8, p 2^12", func() ([]byte, error) { return Default.Scrypt(pw, salt, 1<<14, 8, 1<<12, 32) }},
		// Limits AWS-LC enforces itself, now checked in Go first.
		{"HKDF output 255 blocks + 1", func() ([]byte, error) { return Default.HKDF(SHA256, pw, salt, nil, 255*32+1) }},
		{"HKDFExpand output 255 blocks + 1", func() ([]byte, error) {
			return Default.HKDFExpand(SHA256, bytes.Repeat([]byte{1}, 32), nil, 255*32+1)
		}},
		{"HKDF SHA512 output 255 blocks + 1", func() ([]byte, error) { return Default.HKDF(SHA512, pw, salt, nil, 255*64+1) }},
		{"SSKDFHMAC salt SHRT_MAX + 1", func() ([]byte, error) {
			return Default.SSKDFHMAC(SHA256, pw, nil, make([]byte, maxSSKDFSalt+1), 32)
		}},
		// Bytes hashed per output block × output blocks, for every KDF whose loop re-hashes an input per
		// block, bounded at 2^30 bytes hashed per call (maxKDFHashed): each case below hashes 2 GiB or more.
		{"HKDFExpand info × 255 blocks", func() ([]byte, error) {
			return Default.HKDFExpand(SHA256, bytes.Repeat([]byte{1}, 32), bigInput, 255*32)
		}},
		{"HKDF info × 255 blocks", func() ([]byte, error) { return Default.HKDF(SHA256, pw, salt, bigInput, 255*32) }},
		{"SSKDFDigest secret × blocks", func() ([]byte, error) { return Default.SSKDFDigest(SHA256, bigInput, nil, 1<<20) }},
		{"SSKDFDigest info × blocks", func() ([]byte, error) { return Default.SSKDFDigest(SHA256, pw, bigInput, 1<<20) }},
		{"SSKDFHMAC secret × blocks", func() ([]byte, error) { return Default.SSKDFHMAC(SHA256, bigInput, nil, nil, 1<<20) }},
		{"KBKDF info × blocks", func() ([]byte, error) { return Default.KBKDF(SHA256, pw, bigInput, 1<<20) }},
		{"PBKDF2 salt × blocks", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, bigInput, 1, 1<<20) }},
		{"scrypt salt × lanes", func() ([]byte, error) { return Default.Scrypt(pw, bigInput, 2, 1, 1<<13, 32) }},
		{"scrypt lanes × output", func() ([]byte, error) { return Default.Scrypt(pw, salt, 2, 1, 1<<14, maxKDFOutput) }},
	}
	for _, tc := range refused {
		before := runtime.NumCgoCall()
		out, err := tc.call()
		after := runtime.NumCgoCall()
		if err == nil || out != nil {
			t.Errorf("%s: = %d bytes, %v; want an error", tc.name, len(out), err)
		}
		if after != before {
			t.Errorf("%s: %d cgo calls before the refusal; want 0 (checked in Go)", tc.name, after-before)
		}
	}
	// Just inside the bounds: taken.
	if _, err := Default.Scrypt(pw, salt, 1<<17, 8, 1, 32); err != nil {
		t.Errorf("scrypt N 2^17, r 8, p 1 (128 MiB): %v", err)
	}
	if _, err := Default.PBKDF2(SHA256, pw, salt, 1, maxKDFOutput/1024); err != nil {
		t.Errorf("PBKDF2 64 KiB output: %v", err)
	}
	if _, err := Default.HKDF(SHA256, pw, salt, nil, 255*32); err != nil {
		t.Errorf("HKDF 255 blocks: %v", err)
	}
	if _, err := Default.SSKDFHMAC(SHA256, pw, nil, make([]byte, maxSSKDFSalt), 32); err != nil {
		t.Errorf("SSKDFHMAC salt SHRT_MAX: %v", err)
	}
	// The work bounds' exact edges, checked without running the work: iterations × blocks <= 10^7 for
	// PBKDF2, N·r·p <= 2^21 for scrypt.
	for _, e := range []struct {
		d     DigestName
		iter  int
		n     int
		ok    bool
		label string
	}{
		{SHA256, maxPBKDF2Iterations, 32, true, "max iterations, 1 block"},
		{SHA256, maxPBKDF2Iterations, 33, false, "max iterations, 2 blocks"},
		{SHA256, maxPBKDF2Iterations / 2, 64, true, "half, 2 blocks"},
		{SHA256, maxPBKDF2Iterations/2 + 1, 64, false, "half + 1, 2 blocks"},
		{SHA256, 1, maxKDFOutput, true, "1 iteration, 2^21 SHA-256 blocks"},
		{MD5, 2, maxKDFOutput, true, "2 iterations, 2^22 MD5 blocks"},
		{MD5, 3, maxKDFOutput, false, "3 iterations, 2^22 MD5 blocks"},
		{SHA1, 2, maxKDFOutput, true, "2 iterations, 3355444 SHA-1 blocks"},
		{SHA1, 3, maxKDFOutput, false, "3 iterations, 3355444 SHA-1 blocks"},
	} {
		if err := checkPBKDF2(e.d, e.iter, e.n); (err == nil) != e.ok {
			t.Errorf("checkPBKDF2(%v, %d, %d) (%s) = %v; want ok %v", e.d, e.iter, e.n, e.label, err, e.ok)
		}
	}
	for _, e := range []struct {
		N, r, p int
		ok      bool
	}{
		{1 << 19, 2, 2, true},   // N·r·p = 2^21, memory 128 MiB
		{1 << 19, 2, 3, false},  // one lane over
		{1 << 14, 8, 16, true},  // 2^21: RFC 7914 §2's interactive parameters, 16 lanes
		{1 << 14, 8, 17, false}, // one lane over
		{1 << 16, 8, 4, true},   // 2^21: TestKDFRunsOnCallingThread's call
		{1 << 21, 1, 1, false},  // work 2^21, but memory 256 MiB + 256 bytes: the memory bound refuses it
	} {
		if err := checkScrypt(e.N, e.r, e.p); (err == nil) != e.ok {
			t.Errorf("checkScrypt(N %d, r %d, p %d) = %v; want ok %v", e.N, e.r, e.p, err, e.ok)
		}
	}
	// The memory bound's exact edges, 128·r·(N+p+1) <= 256 MiB, checked without allocating. N 2, r 2^19, p 1
	// needs exactly 256 MiB and little work (N·r·p 2^20): taken; one more r is over. r 2, N 2^19, p 2^19 - 1
	// also needs exactly 256 MiB, but its work is N·r·p = 2^39, so the work bound refuses it; it was taken
	// before the work bound existed. N 2^20 is 512 bytes over.
	for _, e := range []struct {
		N, r, p int
		ok      bool
	}{
		{2, 1 << 19, 1, true},
		{2, 1<<19 + 1, 1, false},
		{1 << 19, 2, 1<<19 - 1, false},
		{1 << 19, 2, 1 << 19, false},
		{1 << 20, 2, 1, false},
		{1 << 15, 1, 1, true},  // N < 2^(16·r) for r 1
		{1 << 16, 1, 1, false}, // N = 2^(16·r)
	} {
		if err := checkScrypt(e.N, e.r, e.p); (err == nil) != e.ok {
			t.Errorf("checkScrypt(N %d, r %d, p %d) = %v; want ok %v", e.N, e.r, e.p, err, e.ok)
		}
	}
}

// TestKDFHashedBudgetEdges pins the shared hashed-input bound, blocks × perBlock <= maxKDFHashed (1 GiB),
// at its exact edge: a product of exactly 1 GiB is taken and one byte more is refused, for single-block and
// many-block calls, and the check never overflows. It checks checkHashed against a uint64 product on random
// inputs, and HKDF's and SSKDF's checks, which feed it, at the same edge with real slices; the over-budget
// calls of every KDF are in TestKDFCostBounds. Nothing here hashes a byte.
func TestKDFHashedBudgetEdges(t *testing.T) {
	for _, e := range []struct {
		blocks, perBlock int
		ok               bool
	}{
		{1, maxKDFHashed, true},
		{1, maxKDFHashed + 1, false},
		{2, maxKDFHashed / 2, true},
		{2, maxKDFHashed/2 + 1, false},
		{1024, 1 << 20, true},
		{1024, 1<<20 + 1, false},
		{3, maxKDFHashed / 3, true}, // 3 × 357913941 = 2^30 - 1
		{3, maxKDFHashed/3 + 1, false},
		{maxKDFOutput, 16, true}, // 2^26 blocks of 16 bytes: exactly 2^30
		{maxKDFOutput, 17, false},
		{1, 0, true},
		{maxKDFOutput, 0, true},
		{2, math.MaxInt, false},
		{math.MaxInt, 1, false},
	} {
		if err := checkHashed("test", e.blocks, e.perBlock); (err == nil) != e.ok {
			t.Errorf("checkHashed(%d blocks, %d bytes) = %v; want ok %v", e.blocks, e.perBlock, err, e.ok)
		}
	}
	// The same bound against an independent oracle: the product computed in uint64, on random inputs around
	// the edge (b × ⌊2^30/b⌋ + d for small d) and anywhere.
	rnd := uint64(0x9e3779b97f4a7c15)
	next := func() uint64 { rnd ^= rnd << 13; rnd ^= rnd >> 7; rnd ^= rnd << 17; return rnd }
	for i := 0; i < 10000; i++ {
		b := int(next()%uint64(maxKDFOutput)) + 1
		var p int
		if i%2 == 0 {
			p = maxKDFHashed/b + int(next()%5) - 2
			if p < 0 {
				p = 0
			}
		} else {
			p = int(next() % (2 * maxKDFHashed))
		}
		want := uint64(b)*uint64(p) <= maxKDFHashed
		if err := checkHashed("test", b, p); (err == nil) != want {
			t.Fatalf("checkHashed(%d blocks, %d bytes) = %v; want ok %v (product %d)", b, p, err, want,
				uint64(b)*uint64(p))
		}
	}
	// Through the KDFs' own checks, with real inputs of the edge lengths: 1024 SHA-256 blocks of output
	// (32768 bytes) and 1 MiB of SSKDF secret or info, or 128 blocks and 8 MiB of HKDF info (HKDF stops at
	// 255 blocks), is exactly 1 GiB hashed; one byte more is over.
	at, over := make([]byte, 1<<20), make([]byte, 1<<20+1)
	hat, hover := make([]byte, 8<<20), make([]byte, 8<<20+1)
	const n = 1024 * 32
	if err := checkHKDF("HKDF", SHA256, hat, 128*32)(); err != nil {
		t.Errorf("HKDF info 8 MiB × 128 blocks (exactly 1 GiB): %v", err)
	}
	if err := checkHKDF("HKDF", SHA256, hover, 128*32)(); err == nil {
		t.Error("HKDF info 8 MiB + 1 × 128 blocks: taken; want refused")
	}
	if err := checkSSKDF("SSKDFDigest", SHA256, at, at, n); err != nil {
		t.Errorf("SSKDF secret and info 1 MiB × 1024 blocks (exactly 1 GiB each): %v", err)
	}
	if err := checkSSKDF("SSKDFDigest", SHA256, over, at, n); err == nil {
		t.Error("SSKDF secret 1 MiB + 1 × 1024 blocks: taken; want refused")
	}
	if err := checkSSKDF("SSKDFDigest", SHA256, at, over, n); err == nil {
		t.Error("SSKDF info 1 MiB + 1 × 1024 blocks: taken; want refused")
	}
	// And one byte over through the public API: refused in Go, with no cgo call.
	pw := []byte("password")
	for _, c := range []struct {
		name string
		call func() ([]byte, error)
	}{
		{"KBKDF info 1 MiB + 1 × 1024 blocks", func() ([]byte, error) { return Default.KBKDF(SHA256, pw, over, n) }},
		{"PBKDF2 salt 1 MiB + 1 × 1024 blocks", func() ([]byte, error) { return Default.PBKDF2(SHA256, pw, over, 1, n) }},
		{"HKDFExpand info 8 MiB + 1 × 128 blocks", func() ([]byte, error) {
			return Default.HKDFExpand(SHA256, bytes.Repeat([]byte{1}, 32), hover, 128*32)
		}},
	} {
		before := runtime.NumCgoCall()
		out, err := c.call()
		if err == nil || out != nil || runtime.NumCgoCall() != before {
			t.Errorf("%s: %d bytes, %v, %d cgo calls; want refused in Go", c.name, len(out), err,
				runtime.NumCgoCall()-before)
		}
	}
}

// TestKDFSecretsCrossInOneCall checks R1 for the KDFs: after one warm-up call, one call of HKDF, PBKDF2,
// Scrypt, SSKDF (both variants) and KBKDF makes exactly one cgo call, the shim that receives every input,
// secrets included, as pointers to Go memory.
func TestKDFSecretsCrossInOneCall(t *testing.T) {
	secret, salt, info := bytes.Repeat([]byte{0x5a}, 32), []byte("salt"), []byte("info")
	for _, tc := range []struct {
		name string
		call func() ([]byte, error)
	}{
		{"HKDF", func() ([]byte, error) { return Default.HKDF(SHA256, secret, salt, info, 32) }},
		{"HKDFExpand", func() ([]byte, error) { return Default.HKDFExpand(SHA256, secret, info, 32) }},
		{"PBKDF2", func() ([]byte, error) { return Default.PBKDF2(SHA256, secret, salt, 2, 32) }},
		{"Scrypt", func() ([]byte, error) { return Default.Scrypt(secret, salt, 16, 1, 1, 32) }},
		{"SSKDFDigest", func() ([]byte, error) { return Default.SSKDFDigest(SHA256, secret, info, 32) }},
		{"SSKDFHMAC", func() ([]byte, error) { return Default.SSKDFHMAC(SHA256, secret, info, salt, 32) }},
		{"KBKDF", func() ([]byte, error) { return Default.KBKDF(SHA256, secret, info, 32) }},
	} {
		if _, err := tc.call(); err != nil {
			t.Fatalf("%s warm-up: %v", tc.name, err)
		}
		before := runtime.NumCgoCall()
		_, err := tc.call()
		after := runtime.NumCgoCall()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if d := after - before; d != 1 {
			t.Errorf("%s: %d cgo calls, want 1", tc.name, d)
		} else {
			t.Logf("%s: 1 cgo call", tc.name)
		}
	}
}

// TestKDFRunsOnCallingThread answers F-02: AWS-LC's KDFs run on the calling thread and start no thread.
// Two observations: the linked archive references no function that starts a thread or a process
// (pthread_create, clone, clone3, fork, thrd_create, posix_spawn), so nothing in AWS-LC can; and the
// process's thread count (/proc/self/task), sampled every millisecond while a long PBKDF2 and a long
// scrypt run, does not grow past what the Go runtime itself may add for the blocked cgo call.
func TestKDFRunsOnCallingThread(t *testing.T) {
	lib, err := exec.Command("pkg-config", "--variable=libdir", "awslc-go").Output()
	if err != nil {
		t.Fatalf("pkg-config --variable=libdir awslc-go: %v", err)
	}
	archive := filepath.Join(strings.TrimSpace(string(lib)), "libcrypto.a")
	out, err := exec.Command("nm", "-u", archive).Output()
	if err != nil {
		t.Fatalf("nm -u %s: %v", archive, err)
	}
	spawners := map[string]bool{"pthread_create": true, "clone": true, "clone3": true, "fork": true,
		"vfork": true, "thrd_create": true, "posix_spawn": true, "posix_spawnp": true}
	undefined := 0
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "U" {
			undefined++
			if spawners[f[1]] {
				t.Errorf("F-02: %s references %s", archive, f[1])
			}
		}
	}
	if undefined == 0 {
		t.Fatalf("nm -u %s listed no undefined symbols: the check would prove nothing", archive)
	}
	t.Logf("F-02: libcrypto.a: %d undefined references, none to pthread_create, clone, clone3, fork, vfork, thrd_create or posix_spawn", undefined)

	tasks := func() int {
		d, err := os.ReadDir("/proc/self/task")
		if err != nil {
			t.Fatalf("/proc/self/task: %v", err)
		}
		return len(d)
	}
	runtime.GC()
	base := tasks()
	maxSeen := base
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		if _, err := Default.PBKDF2(SHA256, []byte("p"), []byte("s"), 2_000_000, 32); err != nil {
			t.Error(err)
		}
		if _, err := Default.Scrypt([]byte("p"), []byte("s"), 1<<16, 8, 4, 32); err != nil {
			t.Error(err)
		}
	}()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	samples := 0
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-tick.C:
			maxSeen = max(maxSeen, tasks())
			samples++
		}
	}
	// The cgo call blocks its OS thread, so the Go runtime may start one more to keep running goroutines
	// (this one, sampling). A KDF that started p worker threads, or one per block, would show more.
	if maxSeen > base+1 {
		t.Errorf("F-02: threads grew from %d to %d while PBKDF2 and scrypt ran", base, maxSeen)
	}
	t.Logf("F-02: threads %d before, at most %d in %d samples over %v while a 2,000,000-iteration PBKDF2 and an N=2^16, r=8, p=4 scrypt ran: the KDFs start no thread",
		base, maxSeen, samples, time.Since(start).Round(time.Millisecond))
}

// TestKDFMatchesStdlib cross-checks HKDF against crypto/hkdf for every output length up to 255 blocks'
// worth at a few points, and the error on a closed Context.
func TestKDFMatchesStdlib(t *testing.T) {
	secret, salt, info := []byte("input key material"), []byte("salt"), "info"
	for _, n := range []int{1, 31, 32, 33, 64, 1000, 255 * 32} {
		want, err := hkdf.Key(sha256.New, secret, salt, info, n)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Default.HKDF(SHA256, secret, salt, []byte(info), n)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("HKDF n=%d: %v, differs from crypto/hkdf", n, err)
		}
	}
	if _, err := Default.HKDF(SHA256, secret, salt, nil, 255*32+1); err == nil {
		t.Error("HKDF longer than 255 blocks: no error")
	}
	ctx, _ := NewContext(General)
	ctx.Close()
	if out, err := ctx.HKDF(SHA256, secret, salt, nil, 32); out != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("HKDF on a closed Context = %x, %v", out, err)
	}
}

// TestDigestSizeMatchesC checks the Go table the KDF bounds use (digestSize) against AWS-LC's EVP_MD_size for
// every digest, so that a bound computed in Go counts the blocks the C call will make.
func TestDigestSizeMatchesC(t *testing.T) {
	for d := SHA1; d <= MD5; d++ {
		_, size, _, ok := testNameInfo(nameKindDigest, int(d))
		if !ok {
			t.Fatalf("%v: no C name info", d)
		}
		if got := digestSize(d); got != size {
			t.Errorf("digestSize(%v) = %d; EVP_MD_size = %d", d, got, size)
		}
	}
}
