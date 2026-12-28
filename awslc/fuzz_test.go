//go:build cgo

package awslc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

// Go native fuzz targets for the parsers and the oracle-tier operations that take hostile bytes through the
// shim. Each target's property: no crash, and a result consistent with the API's contract (a parsed key is
// usable and re-encodes; Open never returns plaintext for bytes Seal did not make; Verify of bytes Sign did
// not make is exactly ErrVerification, and Verify agrees with Go's crypto/ecdsa and crypto/ed25519 on
// every input). go test runs the seed corpus; make fuzz runs each target for FUZZTIME.

// encodingSeeds adds every committed encoding fixture whose name starts with one of prefixes.
func encodingSeeds(f *testing.F, prefixes ...string) {
	f.Helper()
	files, err := filepath.Glob(filepath.Join(encodingsDir, "*.der"))
	if err != nil {
		f.Fatal(err)
	}
	n := 0
	for _, p := range files {
		base := filepath.Base(p)
		for _, pre := range prefixes {
			if len(base) >= len(pre) && base[:len(pre)] == pre {
				b, err := os.ReadFile(p)
				if err != nil {
					f.Fatal(err)
				}
				f.Add(b)
				n++
				break
			}
		}
	}
	if n == 0 {
		f.Fatalf("no encoding fixture matched %v", prefixes)
	}
}

// checkParsed checks a key a parser returned: it has a type and re-encodes, then closes it.
func checkParsed(t *testing.T, k *Key, err error, marshal func(*Key) ([]byte, error)) {
	t.Helper()
	if err != nil {
		if k != nil {
			t.Fatalf("a parse error (%v) came with a key", err)
		}
		return
	}
	defer k.Close()
	if _, err := k.Type(); err != nil {
		t.Fatalf("a parsed key has no type: %v", err)
	}
	if _, err := marshal(k); err != nil {
		t.Fatalf("a parsed key does not re-encode: %v", err)
	}
}

// checkVerify fails t unless Verify's verdict (err) matches the standard library's (ok), and a rejection is
// exactly ErrVerification. An accepted input the oracle rejects is a forgery Verify let through; a rejected
// one the oracle accepts is a valid signature Verify refused. For ECDSA the oracle accepts (r, n-s) too.
func checkVerify(t *testing.T, err error, ok bool, what string) {
	t.Helper()
	switch {
	case err == nil && !ok:
		t.Fatalf("Verify accepted %s that the standard library rejects", what)
	case err != nil && ok:
		t.Fatalf("Verify rejected %s that the standard library accepts: %v", what, err)
	case err != nil && (!errors.Is(err, ErrVerification) || err.Error() != ErrVerification.Error()):
		t.Fatalf("Verify of %s: %q, want exactly ErrVerification", what, err)
	}
}

func FuzzParsePKCS8(f *testing.F) {
	encodingSeeds(f, "awslc-ec-pkcs8", "awslc-ed-pkcs8", "openssl-ec-pkcs8", "openssl-ed-pkcs8", "osslgo-",
		"cli-ec-pkey", "cli-ed-pkey", "neg-ec-pkcs8", "neg-ed-pkcs8")
	for _, alg := range []KeyAlgorithm{RSA, MLDSA44, MLKEM512} {
		k, err := Default.GenerateKey(alg)
		if err != nil {
			f.Fatal(err)
		}
		der, err := k.MarshalPKCS8()
		k.Close()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, der []byte) {
		k, err := Default.ParsePKCS8PrivateKey(der)
		checkParsed(t, k, err, (*Key).MarshalPKCS8)
	})
}

func FuzzParseSPKI(f *testing.F) {
	for _, c := range []struct {
		alg  KeyAlgorithm
		opts []KeyOption
	}{{EC, []KeyOption{WithGroup(P256)}}, {Ed25519, nil}, {RSA, nil}, {MLDSA44, nil}, {MLKEM512, nil}} {
		k, err := Default.GenerateKey(c.alg, c.opts...)
		if err != nil {
			f.Fatal(err)
		}
		der, err := k.MarshalSPKI()
		k.Close()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, der []byte) {
		k, err := Default.ParseSPKIPublicKey(der)
		checkParsed(t, k, err, (*Key).MarshalSPKI)
	})
}

func FuzzParseSEC1(f *testing.F) {
	encodingSeeds(f, "awslc-ec-sec1", "openssl-ec-sec1", "osslgo-ec-sec1", "cli-ec-ec", "neg-ec-sec1")
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, der []byte) {
		k, err := Default.ParseSEC1PrivateKey(der)
		checkParsed(t, k, err, (*Key).MarshalSEC1)
	})
}

// FuzzP1363ToDER feeds r||s signatures to ECDSA Verify with Format SignatureP1363: the shim turns them into
// DER (p1363_to_der) before AWS-LC verifies, so every input crosses that conversion. Verify must accept
// exactly the inputs crypto/ecdsa accepts (64 bytes, r then s big-endian, over SHA-256 of msg) and reject
// every other input with exactly ErrVerification; the signature Sign made must verify.
func FuzzP1363ToDER(f *testing.F) {
	k, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { k.Close() })
	pub := stdPublic(f, k).(*ecdsa.PublicKey)
	msg := []byte("p1363 fuzz message")
	h := sha256.Sum256(msg)
	opts := &SignOptions{Format: SignatureP1363}
	sig, err := k.Sign(msg, opts)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig)
	f.Add(make([]byte, 64))
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(append([]byte{0x80}, make([]byte, 63)...))
	f.Add(sig[:63])
	f.Add([]byte{})
	// (r, n-s): the other valid signature over msg, which both verifiers must accept.
	alt := make([]byte, 64)
	copy(alt[:32], sig[:32])
	new(big.Int).Sub(pub.Curve.Params().N, new(big.Int).SetBytes(sig[32:])).FillBytes(alt[32:])
	f.Add(alt)
	f.Fuzz(func(t *testing.T, s []byte) {
		err := k.Verify(msg, s, opts)
		if bytes.Equal(s, sig) {
			if err != nil {
				t.Fatalf("the signature Sign made does not verify: %v", err)
			}
			return
		}
		ok := len(s) == 64 && ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(s[:32]), new(big.Int).SetBytes(s[32:]))
		checkVerify(t, err, ok, "a P1363 signature")
	})
}

// FuzzOpen opens fuzzed ciphertexts under a fixed AES-256-GCM key and nonce. Anything Seal did not make must
// return exactly ErrVerification and no plaintext.
func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce := make([]byte, 12)
	a, err := Default.NewAEAD(AES256GCM, key)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { a.Close() })
	msg := []byte("fuzz open plaintext")
	ct := a.Seal(nil, nonce, msg, []byte("aad"))
	f.Add(ct, []byte("aad"))
	f.Add(ct[:16], []byte(nil))
	f.Add([]byte{}, []byte("aad"))
	f.Add(make([]byte, 64), []byte{})
	f.Fuzz(func(t *testing.T, c, aad []byte) {
		pt, err := a.Open(nil, nonce, c, aad)
		if bytes.Equal(c, ct) && string(aad) == "aad" {
			if err != nil || !bytes.Equal(pt, msg) {
				t.Fatalf("Open of Seal's own output = %q, %v", pt, err)
			}
			return
		}
		if err == nil {
			t.Fatalf("Open accepted bytes Seal did not make: %x (aad %x) -> %q", c, aad, pt)
		}
		if pt != nil {
			t.Fatalf("Open returned plaintext with an error: %v", err)
		}
		if !errors.Is(err, ErrVerification) || err.Error() != ErrVerification.Error() {
			t.Fatalf("Open's error is %q, want exactly ErrVerification (R15)", err)
		}
	})
}

// FuzzVerify verifies fuzzed messages and signatures under fixed Ed25519 and ECDSA P-256 (DER, SHA-256)
// keys. Verify must accept exactly the pairs crypto/ed25519 and crypto/ecdsa accept and reject every other
// pair with exactly ErrVerification; the signed pair must verify.
func FuzzVerify(f *testing.F) {
	ed, err := Default.GenerateKey(Ed25519)
	if err != nil {
		f.Fatal(err)
	}
	ec, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { ed.Close(); ec.Close() })
	edPub := stdPublic(f, ed).(ed25519.PublicKey)
	ecPub := stdPublic(f, ec).(*ecdsa.PublicKey)
	msg := []byte("fuzz verify message")
	edSig, err := ed.Sign(msg, nil)
	if err != nil {
		f.Fatal(err)
	}
	ecSig, err := ec.Sign(msg, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(msg, edSig, false)
	f.Add(msg, ecSig, true)
	f.Add([]byte{}, []byte{}, false)
	f.Add(msg, ecSig[:len(ecSig)-1], true)
	f.Add(msg, append([]byte{0x30, 0x81}, ecSig...), true)
	f.Fuzz(func(t *testing.T, m, sig []byte, useEC bool) {
		k, want := ed, edSig
		if useEC {
			k, want = ec, ecSig
		}
		err := k.Verify(m, sig, nil)
		if bytes.Equal(m, msg) && bytes.Equal(sig, want) {
			if err != nil {
				t.Fatalf("the signed pair does not verify: %v", err)
			}
			return
		}
		if useEC {
			h := sha256.Sum256(m)
			checkVerify(t, err, ecdsa.VerifyASN1(ecPub, h[:], sig), "an ECDSA signature")
			return
		}
		checkVerify(t, err, ed25519.Verify(edPub, m, sig), "an Ed25519 signature")
	})
}
