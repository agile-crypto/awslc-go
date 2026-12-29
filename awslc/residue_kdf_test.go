//go:build cgo && linux

package awslc

import (
	"crypto/rand"
	"runtime"
	"testing"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// The KDF and MAC residue tests (R4), ported from ossl-go#7's TestReproResidueHKDFSecret and
// TestReproResiduePBKDF2Password. Each runs in its own child process: the secret is a random pattern
// written into the caller's slice from its masked form; the test runs the operation, zeroes the caller's
// slice and every returned slice, closes every object, runs runtime.GC() and fails on any copy the
// scanner finds anywhere in process memory.
//
// AWS-LC's OPENSSL_free wipes every allocation itself, which would hide a C copy the shim forgot. So each
// child first makes OPENSSL_malloc and OPENSSL_free plain malloc and free (testPlainOpenSSLMem, as
// TestResidueScannerFindsPlantedCopy does): then a copy is gone only if the binding, or AWS-LC's own code
// path, wiped it explicitly. After the operation the thread signals itself, so that whatever the call left in
// registers is saved on its signal stack, which the scanner reads.

// residueProbe starts a residue child: plain AWS-LC allocator, the goroutine locked to its thread, a probe for
// an n-byte random pattern and the caller's slice holding it.
func residueProbe(t *testing.T, n int) (*residue.Probe, []byte) {
	t.Helper()
	if !testPlainOpenSSLMem() {
		t.Fatal("CRYPTO_set_mem_functions refused the plain allocator")
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	m := make([]byte, n)
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	p := residue.New(t, m)
	secret := make([]byte, n)
	p.Plain(secret)
	return p, secret
}

// residueProbeKeyTail is residueProbe for a 32-byte key. The scanner skips the first 32
// bytes of its pattern, and glibc overwrites the first 16 bytes of every chunk it frees, so a search for the
// whole key misses a copy left in freed memory. The pattern is therefore 32 random filler bytes followed by
// the key's last n-16 bytes, and the scan looks for those: a copy of the key, live or freed, is found by its
// tail. The returned key is 16 random bytes and that tail; the caller passes it to the operation and wipes
// it. The filler is never written outside the probe.
func residueProbeKeyTail(t *testing.T, n int) (*residue.Probe, []byte) {
	t.Helper()
	if n != 32 {
		t.Fatalf("residueProbeKeyTail(%d): only 32-byte keys (a 16-byte tail)", n)
	}
	if !testPlainOpenSSLMem() {
		t.Fatal("CRYPTO_set_mem_functions refused the plain allocator")
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	tail := n - 16
	m := make([]byte, 32+tail)
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	p := residue.New(t, m)
	plain := make([]byte, 32+tail)
	p.Plain(plain)
	key := make([]byte, n)
	if _, err := rand.Read(key[:16]); err != nil {
		t.Fatal(err)
	}
	// A byte at a time, as Probe.Plain does: Go's copy moves 16 bytes through a vector register, which an
	// async preemption signal then saves on the signal stack, a copy of the key the scan finds that the
	// binding never made (seen at about 1 run in 100 before this loop).
	for i := 16; i < n; i++ {
		key[i] = plain[32+i-16]
	}
	Zero(plain)
	return p, key
}

// residueCheck wipes the caller's secret and every output, signals the thread, runs the GC and fails on any
// copy left.
func residueCheck(t *testing.T, p *residue.Probe, what string, secret []byte, outs ...[]byte) {
	t.Helper()
	testSignalSelf()
	Zero(secret)
	for _, o := range outs {
		Zero(o)
	}
	runtime.GC()
	if hits := p.Count(t); len(hits) != 0 {
		t.Fatalf("%s: %d copies left in process memory after the caller wiped its slice and closed every object: %v", what, len(hits), hits)
	}
	t.Logf("%s: no copy left after the caller wiped its slice", what)
}

func TestResidueHKDFSecret(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	p, secret := residueProbe(t, 64)
	out, err := Default.HKDF(SHA256, secret, []byte("salt"), []byte("info"), 32)
	if err != nil {
		t.Fatal(err)
	}
	residueCheck(t, p, "HKDF input key", secret, out)
}

func TestResiduePBKDF2Password(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	p, secret := residueProbe(t, 64)
	out, err := Default.PBKDF2(SHA256, secret, []byte("salt"), 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	residueCheck(t, p, "PBKDF2 password", secret, out)
}

func TestResidueScryptPassword(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	p, secret := residueProbe(t, 64)
	out, err := Default.Scrypt(secret, []byte("salt"), 1024, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	residueCheck(t, p, "scrypt password", secret, out)
}

// TestResidueMACKeyAfterClose checks R4's "no Go copy of a MAC key": an HMAC-SHA256 key and a CMAC-AES256
// key after NewMAC, one Sum and Close.
func TestResidueMACKeyAfterClose(t *testing.T) {
	t.Run("HMAC-SHA256", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		p, key := residueProbe(t, 64)
		m, err := Default.NewMAC(HMAC, key, MACParams{Digest: SHA256})
		if err != nil {
			t.Fatal(err)
		}
		m.Write([]byte("message"))
		tag := m.Sum(nil)
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		residueCheck(t, p, "HMAC-SHA256 key after Close", key, tag)
	})
	t.Run("CMAC-AES256", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		// An AES-256 key is 32 bytes, as long as the scanner's head skip: the probe looks for its last 16
		// bytes (residueProbeKeyTail), which also finds a copy whose head a free overwrote.
		p, key := residueProbeKeyTail(t, 32)
		m, err := Default.NewMAC(CMAC, key, MACParams{Cipher: AES256CBC})
		if err != nil {
			t.Fatal(err)
		}
		m.Write([]byte("message"))
		tag := m.Sum(nil)
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		residueCheck(t, p, "CMAC-AES256 key after Close", key, tag)
	})
}
