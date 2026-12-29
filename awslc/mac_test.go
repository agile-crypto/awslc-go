//go:build cgo

package awslc

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/testvectors"
)

// vecDigest maps a vector file's digest name (AWS-LC's FileTest and the RFC files here) to a DigestName.
func vecDigest(t *testing.T, s string) DigestName {
	t.Helper()
	d, ok := map[string]DigestName{
		"SHA1": SHA1, "SHA-1": SHA1, "SHA-224": SHA224, "SHA-256": SHA256, "SHA-384": SHA384, "SHA-512": SHA512,
	}[s]
	if !ok {
		t.Fatalf("unknown digest %q in a vector file", s)
	}
	return d
}

func readKV(t *testing.T, path string) []testvectors.KV {
	t.Helper()
	cases, err := testvectors.ReadKV(path)
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

// macOnce keys a MAC, writes msg in two pieces and returns Sum.
func macOnce(t *testing.T, alg MACName, p MACParams, key, msg []byte) []byte {
	t.Helper()
	m, err := Default.NewMAC(alg, key, p)
	if err != nil {
		t.Fatalf("NewMAC(%v, %+v, %d-byte key): %v", alg, p, len(key), err)
	}
	defer m.Close()
	m.Write(msg[:len(msg)/2])
	m.Write(msg[len(msg)/2:])
	out := m.Sum(nil)
	if err := m.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestHMACKAT runs RFC 4231's test cases 1-7 for HMAC-SHA-224/256/384/512 (test case 5 truncated to 128
// bits, as the RFC gives it), then Wycheproof's HMAC-SHA256 file.
func TestHMACKAT(t *testing.T) {
	cases := readKV(t, "rfc/hmac_rfc4231.txt")
	for _, c := range cases {
		d := vecDigest(t, c.Fields["DIGEST"])
		got := macOnce(t, HMAC, MACParams{Digest: d}, c.Hex("KEY"), c.Hex("DATA"))
		if c.Has("TRUNCATE") {
			n, _ := strconv.Atoi(c.Fields["TRUNCATE"])
			got = got[:n]
		}
		if want := c.Hex("MAC"); !bytes.Equal(got, want) {
			t.Errorf("line %d: HMAC-%v = %x\nwant %x", c.Line, d, got, want)
		}
	}
	t.Logf("RFC 4231: %d cases", len(cases))

	groups, n, err := testvectors.ReadWycheproof("hmac_sha256_test.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		tagBytes := g.Ints["tagSize"] / 8
		for _, tc := range g.Tests {
			got := macOnce(t, HMAC, MACParams{Digest: SHA256}, tc.Hex("key"), tc.Hex("msg"))[:tagBytes]
			if eq := bytes.Equal(got, tc.Hex("tag")); eq != (tc.Result == "valid") {
				t.Errorf("Wycheproof HMAC-SHA256 tcId %d (%s, %s): tag match %v", tc.TcID, tc.Result, tc.Comment, eq)
			}
		}
	}
	t.Logf("Wycheproof hmac_sha256_test.json: %d cases", n)
}

// TestCMACKAT runs RFC 4493's examples 1-4 (AES-128), then Wycheproof's AES-CMAC file: its 128-, 192- and
// 256-bit key groups must match, and every other key size must be refused by NewMAC.
func TestCMACKAT(t *testing.T) {
	cases := readKV(t, "rfc/cmac_rfc4493.txt")
	for _, c := range cases {
		got := macOnce(t, CMAC, MACParams{Cipher: AES128CBC}, c.Hex("KEY"), c.Hex("MSG"))
		if want := c.Hex("MAC"); !bytes.Equal(got, want) {
			t.Errorf("line %d: AES-CMAC = %x\nwant %x", c.Line, got, want)
		}
	}
	t.Logf("RFC 4493: %d cases", len(cases))

	groups, n, err := testvectors.ReadWycheproof("aes_cmac_test.json")
	if err != nil {
		t.Fatal(err)
	}
	cipherFor := map[int]CipherName{128: AES128CBC, 192: AES192CBC, 256: AES256CBC}
	run, refused := 0, 0
	for _, g := range groups {
		cipher, ok := cipherFor[g.Ints["keySize"]]
		for _, tc := range g.Tests {
			if !ok {
				// No such AES key size: NewMAC must refuse the key under each of the three ciphers.
				for _, c := range []CipherName{AES128CBC, AES192CBC, AES256CBC} {
					if m, err := Default.NewMAC(CMAC, tc.Hex("key"), MACParams{Cipher: c}); err == nil {
						m.Close()
						t.Errorf("tcId %d: NewMAC(CMAC/%v) took a %d-bit key", tc.TcID, c, g.Ints["keySize"])
					}
				}
				refused++
				continue
			}
			got := macOnce(t, CMAC, MACParams{Cipher: cipher}, tc.Hex("key"), tc.Hex("msg"))[:g.Ints["tagSize"]/8]
			if eq := bytes.Equal(got, tc.Hex("tag")); eq != (tc.Result == "valid") {
				t.Errorf("Wycheproof AES-CMAC tcId %d (%s, %s): tag match %v", tc.TcID, tc.Result, tc.Comment, eq)
			}
			run++
		}
	}
	t.Logf("Wycheproof aes_cmac_test.json: %d cases: %d run, %d key sizes refused", n, run, refused)
}

// TestMACResetKeepsKey answers F-04: after Reset (HMAC_Init_ex with a NULL key; CMAC_Reset) the MAC still
// uses the key it was built with, which the binding keeps nowhere else. Checked against RFC 4231 test case
// 2 (key "Jefe") and RFC 4493 example 2, after a first message under the same MAC.
func TestMACResetKeepsKey(t *testing.T) {
	for _, tc := range []struct {
		name     string
		alg      MACName
		p        MACParams
		key, msg string
		want     string
		other    string
	}{
		{"HMAC-SHA256", HMAC, MACParams{Digest: SHA256}, "4a656665",
			"7768617420646f2079612077616e7420666f72206e6f7468696e673f",
			"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "first message"},
		{"CMAC-AES128", CMAC, MACParams{Cipher: AES128CBC}, "2b7e151628aed2a6abf7158809cf4f3c",
			"6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c", "first message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, msg, want := mustHex(t, tc.key), mustHex(t, tc.msg), mustHex(t, tc.want)
			m, err := Default.NewMAC(tc.alg, key, tc.p)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			Zero(key) // the MAC must not depend on the caller's slice after NewMAC
			m.Write([]byte(tc.other))
			first := m.Sum(nil)
			m.Reset()
			m.Write(msg)
			got := m.Sum(nil)
			if err := m.Err(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("after Reset: %x\nwant %x (the RFC's value under the original key)", got, want)
			}
			m.Reset()
			m.Write([]byte(tc.other))
			if again := m.Sum(nil); !bytes.Equal(again, first) {
				t.Fatalf("second Reset: %x, want %x", again, first)
			}
			t.Logf("F-04: %s Reset keeps the installed key: yes (RFC value after Reset with the caller's key wiped)", tc.name)
		})
	}
}

// TestMACSumDoesNotChangeState checks hash.Hash's Sum rule for MAC, against crypto/hmac.
func TestMACSumDoesNotChangeState(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	m, err := Default.NewMAC(HMAC, key, MACParams{Digest: SHA256})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ref := hmac.New(sha256.New, key)
	for _, part := range []string{"a", "bc", strings.Repeat("d", 200)} {
		m.Write([]byte(part))
		ref.Write([]byte(part))
		if a, b := m.Sum(nil), m.Sum(nil); !bytes.Equal(a, b) || !bytes.Equal(a, ref.Sum(nil)) {
			t.Fatalf("Sum = %x, again %x, crypto/hmac %x", a, b, ref.Sum(nil))
		}
	}
	if m.Size() != 32 || m.BlockSize() != 64 || m.Name() != HMAC {
		t.Errorf("Size %d, BlockSize %d, Name %v", m.Size(), m.BlockSize(), m.Name())
	}
}

// TestMACRejectsBadParams checks that NewMAC validates in Go: the wrong field for the algorithm, an XOF or
// unknown digest, a non-CBC or unknown cipher, a CMAC key of the wrong size, an unknown MAC (no KMAC or GMAC
// exists in AWS-LC), an HMAC key over 64 MiB (maxMACKeyLen) with exactly 64 MiB taken; and, after Close,
// Write returning ErrClosed and Sum and Reset latching it for Err, and NewMAC on a closed Context.
func TestMACRejectsBadParams(t *testing.T) {
	k16 := make([]byte, 16)
	for _, bad := range []struct {
		alg MACName
		key []byte
		p   MACParams
	}{
		{HMAC, k16, MACParams{}},
		{HMAC, k16, MACParams{Digest: SHAKE256}},
		{HMAC, k16, MACParams{Digest: SHA256, Cipher: AES128CBC}},
		{HMAC, k16, MACParams{Digest: 99}},
		{CMAC, k16, MACParams{Cipher: AES128GCM}},
		{CMAC, k16, MACParams{Cipher: AES256CBC}},
		{CMAC, k16, MACParams{Cipher: AES128CBC, Digest: SHA256}},
		{CMAC, nil, MACParams{Cipher: AES128CBC}},
		{0, k16, MACParams{Digest: SHA256}},
		{CMAC + 1, k16, MACParams{Digest: SHA256}},
	} {
		if m, err := Default.NewMAC(bad.alg, bad.key, bad.p); m != nil || err == nil {
			t.Errorf("NewMAC(%v, %d-byte key, %+v) = %v, %v; want an error", bad.alg, len(bad.key), bad.p, m, err)
		}
	}
	m, err := Default.NewMAC(HMAC, nil, MACParams{Digest: SHA256})
	if err != nil {
		t.Fatalf("HMAC with an empty key: %v", err)
	}
	if want := hmac.New(sha256.New, nil); !bytes.Equal(m.Sum(nil), want.Sum(nil)) {
		t.Errorf("HMAC with an empty key = %x, crypto/hmac %x", m.Sum(nil), want.Sum(nil))
	}
	m.Close()
	m.Close()
	// Err reports only what Sum or Reset latched, as for Hash: nothing yet, and Write after Close returns
	// ErrClosed without latching it.
	if err := m.Err(); err != nil {
		t.Errorf("Err right after Close = %v; want nil until Sum or Reset runs", err)
	}
	if n, err := m.Write([]byte("x")); n != 0 || !errors.Is(err, ErrClosed) {
		t.Errorf("Write after Close = %d, %v", n, err)
	}
	if err := m.Err(); err != nil {
		t.Errorf("Err after Write after Close = %v; want nil (Write does not latch)", err)
	}
	if out := m.Sum([]byte("p")); !bytes.Equal(out, []byte("p")) || !errors.Is(m.Err(), ErrClosed) {
		t.Errorf("Sum after Close = %x, Err %v", out, m.Err())
	}
	m.Reset()
	// The HMAC key bound (maxMACKeyLen, 64 MiB) at its exact edge: a key of exactly 64 MiB is taken and
	// matches crypto/hmac; one byte more is refused in Go, with no cgo call.
	big := make([]byte, maxMACKeyLen+1)
	for i := range big {
		big[i] = byte(i)
	}
	before := runtime.NumCgoCall()
	if m, err := Default.NewMAC(HMAC, big, MACParams{Digest: SHA256}); m != nil || err == nil {
		t.Errorf("NewMAC(HMAC, 64 MiB + 1 key) = %v, %v; want an error", m, err)
	}
	if n := runtime.NumCgoCall() - before; n != 0 {
		t.Errorf("NewMAC(HMAC, 64 MiB + 1 key): %d cgo calls before the refusal; want 0", n)
	}
	edge, err := Default.NewMAC(HMAC, big[:maxMACKeyLen], MACParams{Digest: SHA256})
	if err != nil {
		t.Fatalf("NewMAC(HMAC, exactly 64 MiB key): %v", err)
	}
	edge.Write([]byte("m"))
	want := hmac.New(sha256.New, big[:maxMACKeyLen])
	want.Write([]byte("m"))
	if got := edge.Sum(nil); !bytes.Equal(got, want.Sum(nil)) {
		t.Errorf("HMAC with a 64 MiB key = %x, crypto/hmac %x", got, want.Sum(nil))
	}
	edge.Close()
	ctx, _ := NewContext(General)
	ctx.Close()
	if m, err := ctx.NewMAC(HMAC, k16, MACParams{Digest: SHA256}); m != nil || !errors.Is(err, ErrClosed) {
		t.Errorf("NewMAC on a closed Context = %v, %v", m, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
