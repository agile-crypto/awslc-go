//go:build cgo && linux && awslc_leakcheck

package awslc

// The leak check (make leakcheck, build tag awslc_leakcheck), in both flavours.
//
//   - TestNoCleanupRan and TestMain: Close is the contract and runtime.AddCleanup only a net (D-3). In this
//     build a net that runs is a failure: some code dropped an owning object without Close. TestNoCleanupRan
//     first shows, in a child process, that the count sees an object of each owning type dropped without
//     Close; then it requires that no net ran in this process so far. TestMain checks the same after every
//     test of the package has run, so a leak in a test that runs after TestNoCleanupRan fails the run too.
//     SecureBuffer has no net (D-16); its leak check is the balance counter, which TestMain also checks.
//   - TestAllocationBalance: AWS-LC's allocator hook (CRYPTO_set_mem_functions) counts every OPENSSL_malloc
//     and OPENSSL_free of a child process; each operation, run again and again with every object closed,
//     must leave the count of live allocations where it was.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// leakGC runs the collector until the cleanups of everything unreachable have run: a cleanup runs on its own
// goroutine some time after the GC that found its object unreachable.
func leakGC() {
	for i := 0; i < 10; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	leakGC()
	if n, by := testCleanupCounts(); n != 0 {
		fmt.Fprintf(os.Stderr, "leakcheck: %d AddCleanup net(s) ran: %s: an owning object was dropped without Close\n",
			n, strings.Join(by, " "))
		code = 1
	}
	if !residue.InChild() {
		if n := testSecureLive(); n != 0 {
			fmt.Fprintf(os.Stderr, "leakcheck: %d SecureBuffer(s) not closed at the end of the run\n", n)
			code = 1
		}
	}
	os.Exit(code)
}

// TestNoCleanupRan: the control child drops one object of each owning type without Close and must see each
// type's net run; the parent then requires that no net ran in this process.
func TestNoCleanupRan(t *testing.T) {
	t.Run("ControlSeesDroppedObjects", func(t *testing.T) {
		if !residue.RunInChild(t) {
			return
		}
		want := dropOneOfEach(t)
		leakGC()
		n, by := testCleanupCounts()
		t.Logf("cleanups after dropping one of each owning type without Close: %d: %s", n, strings.Join(by, " "))
		got := map[string]string{}
		for _, e := range by {
			k, v, _ := strings.Cut(e, "=")
			got[k] = v
		}
		for _, k := range want {
			if got[k] != "1" {
				t.Errorf("one %s dropped without Close: its AddCleanup net ran %q times, want 1", k, got[k])
			}
		}
		if n != len(want) || len(by) != len(want) {
			t.Errorf("cleanups counted: %d over %d types, want %d over %d", n, len(by), len(want), len(want))
		}
		// The leaks were on purpose: forget them so that this child's TestMain passes.
		testResetCleanupCounts()
	})
	leakGC()
	if n, by := testCleanupCounts(); n != 0 {
		t.Fatalf("%d AddCleanup net(s) ran in this process: %s: an owning object was dropped without Close",
			n, strings.Join(by, " "))
	}
	t.Logf("no AddCleanup net ran (SecureBuffers live: %d)", testSecureLive())
}

// dropOneOfEach makes one object of each owning type that has a net, drops it without Close, and returns
// the types.
func dropOneOfEach(t *testing.T) []string {
	t.Helper()
	func() {
		h, err := Default.NewHash(SHA256)
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte("x"))
		m, err := Default.NewMAC(HMAC, make([]byte, 32), MACParams{Digest: SHA256})
		if err != nil {
			t.Fatal(err)
		}
		a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		c, err := Default.NewCipher(AES128CBC, make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		w, err := Default.NewKeyWrap(make([]byte, 32), true)
		if err != nil {
			t.Fatal(err)
		}
		k, err := Default.GenerateKey(EC, WithGroup(P256))
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewSigner(k, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _, _, _ = h, m, a, c, w, k, s
	}()
	return []string{"Hash", "MAC", "AEAD", "Cipher", "KeyWrap", "Key", "Signer/Verifier"}
}

// balanceOp is one operation of TestAllocationBalance: it creates every object it uses and closes it.
type balanceOp struct {
	name string
	run  func(t *testing.T)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func balanceOps(t *testing.T) []balanceOp {
	msg := []byte("the allocation balance message")
	key32 := bytes.Repeat([]byte{7}, 32)
	nonce := make([]byte, 12)
	signVerify := func(alg KeyAlgorithm, opts ...KeyOption) func(t *testing.T) {
		return func(t *testing.T) {
			k, err := Default.GenerateKey(alg, opts...)
			must(t, err)
			defer k.Close()
			sig, err := k.Sign(msg, nil)
			must(t, err)
			pub, err := k.Public()
			must(t, err)
			defer pub.Close()
			must(t, pub.Verify(msg, sig, nil))
			if pub.Verify(msg[1:], sig, nil) == nil {
				t.Fatal("a signature over another message verified")
			}
			der, err := k.MarshalPKCS8()
			must(t, err)
			k2, err := Default.ParsePKCS8PrivateKey(der)
			must(t, err)
			k2.Close()
			Zero(der)
			spki, err := k.MarshalSPKI()
			must(t, err)
			p2, err := Default.ParseSPKIPublicKey(spki)
			must(t, err)
			p2.Close()
		}
	}
	aead := func(name CipherName, key []byte) func(t *testing.T) {
		return func(t *testing.T) {
			a, err := Default.NewAEAD(name, key)
			must(t, err)
			defer a.Close()
			n := make([]byte, a.NonceSize())
			ct := a.Seal(nil, n, msg, msg[:4])
			pt, err := a.Open(nil, n, ct, msg[:4])
			must(t, err)
			if !bytes.Equal(pt, msg) {
				t.Fatal("Open returned other bytes")
			}
			ct[0] ^= 1
			if _, err := a.Open(nil, n, ct, msg[:4]); !errors.Is(err, ErrVerification) {
				t.Fatalf("Open of a changed ciphertext: %v", err)
			}
		}
	}
	ops := []balanceOp{
		{"Digest", func(t *testing.T) { _, err := Digest(SHA256, msg); must(t, err) }},
		{"DigestXOF", func(t *testing.T) { _, err := DigestXOF(SHAKE256, msg, 64); must(t, err) }},
		{"Hash", func(t *testing.T) {
			h, err := Default.NewHash(SHA384)
			must(t, err)
			h.Write(msg)
			h.Sum(nil)
			h.Reset()
			h.Write(msg)
			h.Sum(nil)
			must(t, h.Close())
		}},
		{"HMAC", func(t *testing.T) {
			m, err := Default.NewMAC(HMAC, key32, MACParams{Digest: SHA256})
			must(t, err)
			m.Write(msg)
			m.Sum(nil)
			m.Reset()
			m.Sum(nil)
			must(t, m.Close())
		}},
		{"CMAC", func(t *testing.T) {
			m, err := Default.NewMAC(CMAC, key32, MACParams{Cipher: AES256CBC})
			must(t, err)
			m.Write(msg)
			m.Sum(nil)
			must(t, m.Close())
		}},
		{"HKDF", func(t *testing.T) { _, err := Default.HKDF(SHA256, key32, msg, msg, 42); must(t, err) }},
		{"PBKDF2", func(t *testing.T) { _, err := Default.PBKDF2(SHA256, key32, msg, 1000, 32); must(t, err) }},
		{"AES-256-GCM", aead(AES256GCM, key32)},
		{"AES-128-CCM", aead(AES128CCM, key32[:16])},
		{"AES-256-GCM random nonce", func(t *testing.T) {
			a, err := Default.NewAEADRandomNonce(AES256GCM, key32)
			must(t, err)
			defer a.Close()
			ct, err := a.SealRandom(nil, msg, nil)
			must(t, err)
			_, err = a.Open(nil, nil, ct, nil)
			must(t, err)
		}},
		{"AES-128-CBC", func(t *testing.T) {
			c, err := Default.NewCipher(AES128CBC, key32[:16])
			must(t, err)
			defer c.Close()
			iv := make([]byte, 16)
			ct, err := c.Encrypt(nil, iv, msg)
			must(t, err)
			_, err = c.Decrypt(nil, iv, ct)
			must(t, err)
		}},
		{"KeyWrap", func(t *testing.T) {
			w, err := Default.NewKeyWrap(key32, true)
			must(t, err)
			defer w.Close()
			b, err := w.Wrap(msg)
			must(t, err)
			_, err = w.Unwrap(b)
			must(t, err)
		}},
		{"EC P-256 sign", signVerify(EC, WithGroup(P256))},
		{"Ed25519 sign", signVerify(Ed25519)},
		{"RSA-2048 sign", signVerify(RSA)},
		{"ML-DSA-65 sign", signVerify(MLDSA65)},
		{"ECDSA stream", func(t *testing.T) {
			k, err := Default.GenerateKey(EC, WithGroup(P384))
			must(t, err)
			defer k.Close()
			s, err := NewSigner(k, nil)
			must(t, err)
			s.Write(msg)
			sig, err := s.Sign()
			must(t, err)
			must(t, s.Close())
			v, err := NewVerifier(k, nil)
			must(t, err)
			v.Write(msg)
			must(t, v.Verify(sig))
			must(t, v.Close())
		}},
		{"ECDH P-256", func(t *testing.T) {
			a, err := Default.GenerateKey(EC, WithGroup(P256))
			must(t, err)
			defer a.Close()
			b, err := Default.GenerateKey(EC, WithGroup(P256))
			must(t, err)
			defer b.Close()
			_, err = a.Derive(b, nil)
			must(t, err)
		}},
		{"ML-KEM-768", func(t *testing.T) {
			k, err := Default.GenerateKey(MLKEM768)
			must(t, err)
			defer k.Close()
			ct, ss, err := k.Encapsulate()
			must(t, err)
			ss2, err := k.Decapsulate(ct)
			must(t, err)
			if !bytes.Equal(ss, ss2) {
				t.Fatal("ML-KEM secrets differ")
			}
		}},
		{"SecureBuffer export", func(t *testing.T) {
			sb, err := NewSecureBuffer(32)
			must(t, err)
			defer sb.Close()
			must(t, Default.GenerateKeyInto(sb))
			a, err := Default.NewAEADFromSecure(AES256GCM, sb)
			must(t, err)
			a.Seal(nil, nonce, msg, nil)
			must(t, a.Close())
		}},
		{"parse failure", func(t *testing.T) {
			if k, err := Default.ParsePKCS8PrivateKey([]byte{0x30, 0x03, 0x02, 0x01, 0x00}); err == nil {
				k.Close()
				t.Fatal("a broken PKCS#8 parsed")
			}
		}},
	}
	if !fipsBuild {
		// ChaCha20-Poly1305 and X25519 are not in the FIPS module's approved set; the FIPS flavour refuses
		// them before any allocation (D-18).
		ops = append(ops,
			balanceOp{"ChaCha20-Poly1305", aead(ChaCha20Poly1305, key32)},
			balanceOp{"X25519", func(t *testing.T) {
				a, err := Default.GenerateKey(X25519)
				must(t, err)
				defer a.Close()
				b, err := Default.GenerateKey(X25519)
				must(t, err)
				defer b.Close()
				_, err = a.Derive(b, nil)
				must(t, err)
			}})
	}
	return ops
}

// TestAllocationBalance counts AWS-LC's allocations in a child process through CRYPTO_set_mem_functions.
// For each operation: one warm-up run (one-time tables, the thread's state), then rounds runs; the number of
// live OPENSSL_malloc allocations after them must equal the number before. A control first leaks one key on
// purpose and must see the count grow, so a balance of 0 means the hook sees the library's allocations.
func TestAllocationBalance(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	if !testCountingOpenSSLMem() {
		t.Fatal("CRYPTO_set_mem_functions refused the counting allocator")
	}
	// The goroutine stays on one thread: per-thread library state is then made once, in the warm-up.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const rounds = 20

	// Control: a key kept alive and not closed is live memory the count must show. The first key of a
	// process also makes one-time state (the curve's group, the thread's DRBG), so one key is made and
	// closed before the count is read.
	warm, err := Default.GenerateKey(EC, WithGroup(P256))
	must(t, err)
	must(t, warm.Close())
	live0, _, total0 := testOpenSSLMemCount()
	k, err := Default.GenerateKey(EC, WithGroup(P256))
	must(t, err)
	live1, bytes1, total1 := testOpenSSLMemCount()
	if live1 <= live0 || total1 <= total0 {
		t.Fatalf("control: an open EC key: live allocations %d -> %d, made %d -> %d: the hook does not see AWS-LC's allocations",
			live0, live1, total0, total1)
	}
	must(t, k.Close())
	live2, _, _ := testOpenSSLMemCount()
	if live2 != live0 {
		t.Fatalf("control: after Close live allocations are %d, before the key %d", live2, live0)
	}
	t.Logf("control: one open EC P-256 key holds %d allocation(s) (%d bytes live in all); Close returns the count to %d",
		live1-live0, bytes1, live2)

	for _, op := range balanceOps(t) {
		op.run(t) // warm-up
		before, bb, t0 := testOpenSSLMemCount()
		for i := 0; i < rounds; i++ {
			op.run(t)
		}
		after, ba, t1 := testOpenSSLMemCount()
		if after != before || ba != bb {
			t.Errorf("%s: live allocations %d -> %d (%+d), bytes %d -> %d after %d runs with every object closed",
				op.name, before, after, after-before, bb, ba, rounds)
			continue
		}
		t.Logf("%s: %d allocations in %d runs, live count unchanged (%d)", op.name, t1-t0, rounds, after)
	}
	if t.Failed() {
		return
	}
	_, _, total := testOpenSSLMemCount()
	t.Logf("F-07: %s: CRYPTO_set_mem_functions counted %d OPENSSL_malloc allocations; every operation balanced",
		Version(), total)
}
