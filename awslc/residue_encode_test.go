//go:build cgo && linux

package awslc

import (
	"crypto/rand"
	"encoding/base64"
	"runtime"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// Residue tests for private-key DER in and out (R4; ossl-go#7 found the DER of ParsePKCS8PrivateKey and
// MarshalPKCS8 left in freed memory). Each runs in its own child process, with AWS-LC's default allocator
// (the one deployments use): the caller's slice is wiped, every object closed, the GC run, and the scanner
// of internal/residue must find no copy of the secret anywhere in the process. Right after the operation
// the thread signals itself, so that anything the C call left in a register lands in scanned memory (the
// signal frame) on every run.

// Prefixes of the DER the tests build around a secret.
var (
	// PKCS#8 v1 of an Ed25519 key, up to the 32-byte seed (RFC 8410).
	ed25519PKCS8Prefix = []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}
	// SEC1 of a P-256 key without publicKey, before and after the 32-byte scalar (OpenSSL's -no_public form).
	sec1NoPubPrefix = []byte{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20}
	sec1NoPubSuffix = []byte{0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
)

func maskedRandom(t *testing.T, n int) []byte {
	t.Helper()
	m := make([]byte, n)
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	return m
}

// scalarProbe returns a probe whose searched part (everything after the scanner's 32 skipped bytes) is the
// 32-byte secret s, masked; the first 32 bytes are random filler that is never searched.
func scalarProbe(t *testing.T, s []byte) *residue.Probe {
	t.Helper()
	m := maskedRandom(t, 64)
	for i, b := range s {
		m[32+i] = b ^ 0xA5
	}
	return residue.New(t, m)
}

func reportResidue(t *testing.T, what string, hits []residue.Hit) {
	t.Helper()
	if len(hits) != 0 {
		t.Fatalf("%s: %d copies left in process memory after the caller wiped its slice and closed every object: %v",
			what, len(hits), hits)
	}
	t.Logf("%s: 0 copies left", what)
}

// TestResidueParsePKCS8 parses an Ed25519 PKCS#8 whose seed is a random pattern, then wipes the DER and
// closes the key (ported from ossl-go#7's TestReproResidueParsePKCS8).
func TestResidueParsePKCS8(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m := maskedRandom(t, 48)
	for i, b := range ed25519PKCS8Prefix {
		m[i] = b ^ 0xA5
	}
	p := residue.New(t, m)
	der := make([]byte, 48)
	p.Plain(der)
	k, err := Default.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	testSignalSelf()
	Zero(der)
	k.Close()
	runtime.GC()
	reportResidue(t, "private key DER passed to ParsePKCS8PrivateKey", p.Count(t))
}

// TestResidueMarshalPKCS8 marshals a generated Ed25519 key, then wipes the DER and closes the key (ported
// from ossl-go#7's TestReproResidueMarshalPKCS8).
func TestResidueMarshalPKCS8(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	k, err := Default.GenerateKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	testSignalSelf()
	k.Close()
	m := make([]byte, len(der))
	for i := range der {
		m[i] = der[i] ^ 0xA5
	}
	Zero(der)
	p := residue.New(t, m)
	runtime.GC()
	reportResidue(t, "private key DER returned by MarshalPKCS8", p.Count(t))
}

// TestResidueParseSEC1 parses a P-256 SEC1 (the form without publicKey, which OpenSSL emits) whose private
// scalar is a random pattern, then wipes the DER and closes the key. The scalar is the pattern.
func TestResidueParseSEC1(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	scalar := maskedRandom(t, 32)
	scalar[0] &= 0x7f // below the P-256 order
	p := scalarProbe(t, scalar)
	Zero(scalar)
	der := make([]byte, 0, len(sec1NoPubPrefix)+32+len(sec1NoPubSuffix))
	der = append(der, sec1NoPubPrefix...)
	der = der[:len(der)+32]
	tmp := make([]byte, 64)
	p.Plain(tmp)
	copy(der[len(sec1NoPubPrefix):], tmp[32:])
	Zero(tmp)
	der = append(der, sec1NoPubSuffix...)
	k, err := Default.ParseSEC1PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	testSignalSelf()
	Zero(der)
	k.Close()
	runtime.GC()
	reportResidue(t, "private scalar of the SEC1 DER passed to ParseSEC1PrivateKey", p.Count(t))
}

// TestResidueMarshalSEC1 marshals a generated P-256 key as SEC1, then wipes the DER and closes the key. The
// private scalar is the pattern.
func TestResidueMarshalSEC1(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	k, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		t.Fatal(err)
	}
	der, err := k.MarshalSEC1()
	if err != nil {
		t.Fatal(err)
	}
	testSignalSelf()
	k.Close()
	p := scalarProbe(t, der[7:39])
	Zero(der)
	runtime.GC()
	reportResidue(t, "private scalar of the SEC1 DER returned by MarshalSEC1", p.Count(t))
}

// TestResidueOpenSSLFreeWipes answers F-06: with AWS-LC's default allocator, OPENSSL_free wipes the buffer
// (it reads the size from the allocation's prefix), so a C buffer of the library freed without our own wipe
// leaves no copy. The control frees the same bytes with plain free(), which the scanner must see.
func TestResidueOpenSSLFreeWipes(t *testing.T) {
	newProbe := func(t *testing.T) (*residue.Probe, []byte) {
		p := residue.New(t, maskedRandom(t, 64))
		secret := make([]byte, 64)
		p.Plain(secret)
		return p, secret
	}
	t.Run("OPENSSL_free", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		p, secret := newProbe(t)
		testPlantOpenSSLFree(secret)
		testSignalSelf()
		Zero(secret)
		runtime.GC()
		hits := p.Count(t)
		if len(hits) != 0 {
			t.Fatalf("F-06: OPENSSL_free left %d copies: it does not wipe: %v", len(hits), hits)
		}
		t.Log("F-06: AWS-LC's OPENSSL_free wiped the buffer: 0 copies left")
	})
	t.Run("PlainFreeControl", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		p, secret := newProbe(t)
		testPlantPlainFree(secret)
		Zero(secret)
		runtime.GC()
		if hits := p.Count(t); len(hits) == 0 {
			t.Fatal("the scanner found no copy after a plain free(): the OPENSSL_free case proves nothing")
		}
	})
}

// TestResiduePEMRejected checks that a PEM parser that refuses its input leaves no copy of the key it
// decoded, or would have decoded: a private-key block under the wrong label, a private-key block after the
// block parsed, and a private-key block whose base64 is valid up to a bad character before its END line
// (encoding/pem decodes such a block into a buffer of its own and drops it). The caller then wipes its text,
// and the scanner must find no copy of the Ed25519 PKCS#8 seed. The control parses the same block under
// its own label.
func TestResiduePEMRejected(t *testing.T) {
	block := func(label string, b64 []byte) []byte {
		out := []byte("-----BEGIN " + label + "-----\n")
		out = append(out, b64...)
		return append(out, "\n-----END "+label+"-----\n"...)
	}
	cases := []struct {
		name string
		text func(b64 []byte) []byte
		ok   bool
	}{
		{"WrongLabel", func(b []byte) []byte { return block(pemSEC1, b) }, false},
		{"SecondBlock", func(b []byte) []byte {
			first := block(pemSPKI, []byte("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="))
			return append(first, block(pemPKCS8, b)...)
		}, false},
		{"BadBase64", func(b []byte) []byte { return block(pemPKCS8, append(b, '!')) }, false},
		{"AcceptedControl", func(b []byte) []byte { return block(pemPKCS8, b) }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !residue.RunInChild(t) {
				return
			}
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			m := maskedRandom(t, 48)
			for i, b := range ed25519PKCS8Prefix {
				m[i] = b ^ 0xA5
			}
			p := residue.New(t, m)
			der := make([]byte, 48)
			p.Plain(der)
			b64 := make([]byte, base64.StdEncoding.EncodedLen(len(der)))
			base64.StdEncoding.Encode(b64, der)
			Zero(der)
			text := c.text(b64)
			Zero(b64)
			parse := Default.ParsePKCS8PrivateKeyPEM
			if c.name == "SecondBlock" {
				parse = Default.ParseSPKIPublicKeyPEM
			}
			k, err := parse(text)
			testSignalSelf()
			if (err == nil) != c.ok {
				t.Fatalf("parse = %v, want ok %v", err, c.ok)
			}
			if k != nil {
				k.Close()
			}
			Zero(text)
			runtime.GC()
			reportResidue(t, "private key PEM refused or parsed by "+c.name, p.Count(t))
		})
	}
}
