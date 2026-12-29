//go:build cgo

package differential

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/agile-crypto/awslc-go/awslc"
)

// This file imports no ossl-go: it runs in both flavours (R17).

// stdKeys returns the standard library's private and public forms of an awslc key, through PKCS#8 and SPKI.
func stdKeys(t *testing.T, k *awslc.Key) (crypto.Signer, crypto.PublicKey) {
	t.Helper()
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("x509.ParsePKCS8PrivateKey(awslc MarshalPKCS8): %v", err)
	}
	awslc.Zero(der)
	spki, err := k.MarshalSPKI()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	return priv.(crypto.Signer), pub
}

// stdCase is one algorithm and option set, with the standard library's view of the same signature: the
// hash it uses and how to sign and verify with it.
type stdCase struct {
	name  string
	gen   func() (*awslc.Key, error)
	opts  *awslc.SignOptions
	hash  crypto.Hash // the digest the options mean (nil options: the key's default)
	pss   bool
	salt  int // crypto/rsa salt length for PSS signatures the standard library makes
	p1363 int // coordinate length for P1363 ECDSA, 0 for DER
}

func stdCases() []stdCase {
	rsa2048 := func() (*awslc.Key, error) { return awslc.Default.GenerateKey(awslc.RSA, awslc.WithRSABits(2048)) }
	ec := func(c awslc.Curve) func() (*awslc.Key, error) {
		return func() (*awslc.Key, error) { return awslc.Default.GenerateKey(awslc.EC, awslc.WithGroup(c)) }
	}
	ed := func() (*awslc.Key, error) { return awslc.Default.GenerateKey(awslc.Ed25519) }
	return []stdCase{
		// nil options: the defaults (R14): RSA-PSS, salt = digest, SHA-256 for RSA-2048; ECDSA by security level.
		{"RSA-PSS/nil", rsa2048, nil, crypto.SHA256, true, rsa.PSSSaltLengthEqualsHash, 0},
		{"RSA-PSS/SHA-384/max salt", rsa2048, &awslc.SignOptions{Digest: awslc.SHA384, PSSSaltLen: awslc.PSSSaltLengthMax}, crypto.SHA384, true, rsa.PSSSaltLengthAuto, 0},
		{"RSA-PKCS1v15/SHA-256", rsa2048, &awslc.SignOptions{Padding: awslc.RSAPKCS1v15}, crypto.SHA256, false, 0, 0},
		{"RSA-PKCS1v15/SHA-512", rsa2048, &awslc.SignOptions{Padding: awslc.RSAPKCS1v15, Digest: awslc.SHA512}, crypto.SHA512, false, 0, 0},
		{"ECDSA P-256/nil", ec(awslc.P256), nil, crypto.SHA256, false, 0, 0},
		{"ECDSA P-384/nil", ec(awslc.P384), nil, crypto.SHA384, false, 0, 0},
		{"ECDSA P-521/nil", ec(awslc.P521), nil, crypto.SHA384, false, 0, 0},
		{"ECDSA P-256/SHA-512/P1363", ec(awslc.P256), &awslc.SignOptions{Digest: awslc.SHA512, Format: awslc.SignatureP1363}, crypto.SHA512, false, 0, 32},
		{"ECDSA P-521/SHA-512", ec(awslc.P521), &awslc.SignOptions{Digest: awslc.SHA512}, crypto.SHA512, false, 0, 0},
		{"Ed25519/nil", ed, nil, 0, false, 0, 0},
		{"Ed25519ph", ed, &awslc.SignOptions{Prehash: true}, crypto.SHA512, false, 0, 0},
	}
}

func digestOf(h crypto.Hash, msg []byte) []byte {
	if h == 0 {
		return msg
	}
	x := h.New()
	x.Write(msg)
	return x.Sum(nil)
}

// stdVerify verifies sig over msg with the standard library, as the case's options mean it.
func (c stdCase) stdVerify(pub crypto.PublicKey, msg, sig []byte) error {
	d := digestOf(c.hash, msg)
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if c.pss {
			return rsa.VerifyPSS(p, c.hash, d, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		return rsa.VerifyPKCS1v15(p, c.hash, d, sig)
	case *ecdsa.PublicKey:
		if c.p1363 > 0 {
			if len(sig) != 2*c.p1363 || !ecdsa.Verify(p, d, new(big.Int).SetBytes(sig[:c.p1363]), new(big.Int).SetBytes(sig[c.p1363:])) {
				return errors.New("ecdsa.Verify failed")
			}
			return nil
		}
		if !ecdsa.VerifyASN1(p, d, sig) {
			return errors.New("ecdsa.VerifyASN1 failed")
		}
		return nil
	case ed25519.PublicKey:
		return ed25519.VerifyWithOptions(p, d, sig, &ed25519.Options{Hash: c.hash})
	}
	return errors.New("unknown key type")
}

// stdSign signs msg with the standard library, as the case's options mean it.
func (c stdCase) stdSign(t *testing.T, priv crypto.Signer, msg []byte) []byte {
	t.Helper()
	d := digestOf(c.hash, msg)
	var opts crypto.SignerOpts = c.hash
	if c.pss {
		opts = &rsa.PSSOptions{SaltLength: c.salt, Hash: c.hash}
	}
	if _, ok := priv.(ed25519.PrivateKey); ok {
		opts = &ed25519.Options{Hash: c.hash}
	}
	sig, err := priv.Sign(rand.Reader, d, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c.p1363 > 0 {
		var v struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(sig, &v); err != nil {
			t.Fatal(err)
		}
		sig = append(v.R.FillBytes(make([]byte, c.p1363)), v.S.FillBytes(make([]byte, c.p1363))...)
	}
	return sig
}

// TestDifferentialSignVerify checks awslc against the standard library, both ways, for RSA-PSS, RSA PKCS#1
// v1.5, ECDSA P-256/384/521 and Ed25519 (and Ed25519ph), with nil options and with explicit options: an
// awslc signature verifies with the standard library, and a standard-library signature verifies with awslc;
// a changed message fails under both. The RSA and ECDSA cases also go through the streaming Signer and
// Verifier.
func TestDifferentialSignVerify(t *testing.T) {
	msg := []byte("differential: the same statement signed by two implementations")
	for _, c := range stdCases() {
		t.Run(c.name, func(t *testing.T) {
			k, err := c.gen()
			if err != nil {
				t.Fatal(err)
			}
			defer k.Close()
			priv, pub := stdKeys(t, k)

			sig, err := k.Sign(msg, c.opts)
			if err != nil {
				t.Fatalf("awslc Sign: %v", err)
			}
			if err := c.stdVerify(pub, msg, sig); err != nil {
				t.Errorf("the standard library rejects awslc's signature: %v", err)
			}
			if err := c.stdVerify(pub, append(bytes.Clone(msg), 1), sig); err == nil {
				t.Error("the standard library accepts awslc's signature over another message")
			}
			ssig := c.stdSign(t, priv, msg)
			if err := k.Verify(msg, ssig, c.opts); err != nil {
				t.Errorf("awslc rejects the standard library's signature: %v", err)
			}
			if err := k.Verify(append(bytes.Clone(msg), 1), ssig, c.opts); !errors.Is(err, awslc.ErrVerification) {
				t.Errorf("awslc Verify over another message = %v, want ErrVerification", err)
			}

			typ, _ := k.Type()
			if typ == awslc.Ed25519 {
				if _, err := awslc.NewSigner(k, c.opts); err == nil {
					t.Error("NewSigner accepted an Ed25519 key")
				}
				return
			}
			// The streaming Signer and Verifier, written in pieces.
			s, err := awslc.NewSigner(k, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, err := io.Copy(s, bytes.NewReader(msg[:10])); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Write(msg[10:]); err != nil {
				t.Fatal(err)
			}
			streamed, err := s.Sign()
			if err != nil {
				t.Fatalf("Signer.Sign: %v", err)
			}
			if err := c.stdVerify(pub, msg, streamed); err != nil {
				t.Errorf("the standard library rejects the streamed signature: %v", err)
			}
			if _, err := s.Sign(); err == nil {
				t.Error("a second Signer.Sign succeeded")
			}
			v, err := awslc.NewVerifier(k, c.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			v.Write(msg[:3])
			v.Write(msg[3:])
			if err := v.Verify(ssig); err != nil {
				t.Errorf("the streamed Verifier rejects the standard library's signature: %v", err)
			}
			// The streamed Verifier refuses a changed message, a changed signature and a signature over
			// another message, with ErrVerification.
			changedSig := bytes.Clone(ssig)
			changedSig[len(changedSig)/2] ^= 1
			for _, bad := range []struct {
				what     string
				msg, sig []byte
			}{
				{"a changed message", append(bytes.Clone(msg), 1), ssig},
				{"a message with one bit changed", flipFirst(msg), ssig},
				{"a changed signature", msg, changedSig},
				{"a truncated signature", msg, ssig[:len(ssig)-1]},
				{"awslc's own signature over another message", msg, mustSign(t, k, []byte("another message"), c.opts)},
			} {
				bv, err := awslc.NewVerifier(k, c.opts)
				if err != nil {
					t.Fatal(err)
				}
				bv.Write(bad.msg[:3])
				bv.Write(bad.msg[3:])
				if err := bv.Verify(bad.sig); !errors.Is(err, awslc.ErrVerification) {
					t.Errorf("the streamed Verifier given %s = %v, want ErrVerification", bad.what, err)
				}
				bv.Close()
			}
			// Name answers in every state but closed.
			if n, err := s.Name(); err != nil || n != typ {
				t.Errorf("Signer.Name after Sign = %v, %v; want %v", n, err, typ)
			}
			if n, err := v.Name(); err != nil || n != typ {
				t.Errorf("Verifier.Name after Verify = %v, %v; want %v", n, err, typ)
			}
			s.Close()
			v.Close()
			if _, err := s.Name(); !errors.Is(err, awslc.ErrClosed) {
				t.Errorf("Signer.Name after Close = %v, want ErrClosed", err)
			}
			if _, err := v.Name(); !errors.Is(err, awslc.ErrClosed) {
				t.Errorf("Verifier.Name after Close = %v, want ErrClosed", err)
			}
		})
	}
}

// flipFirst returns a copy of b with its first bit changed.
func flipFirst(b []byte) []byte {
	c := bytes.Clone(b)
	c[0] ^= 0x80
	return c
}

func mustSign(t *testing.T, k *awslc.Key, msg []byte, opts *awslc.SignOptions) []byte {
	t.Helper()
	sig, err := k.Sign(msg, opts)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// TestSignerOutlivesKeyClose: a Signer and a Verifier hold their own reference to the key, so closing the
// Key while they stream does not end them (R3); closing them makes every later call ErrClosed. A Signer on
// a public key, and on Ed25519 and ML-DSA keys, is refused.
func TestSignerOutlivesKeyClose(t *testing.T) {
	msg := []byte("a stream that outlives its key")
	k, err := awslc.Default.GenerateKey(awslc.EC, awslc.WithGroup(awslc.P256))
	if err != nil {
		t.Fatal(err)
	}
	_, pub := stdKeys(t, k)
	s, err := awslc.NewSigner(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := awslc.NewVerifier(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Write(msg[:5])
	v.Write(msg[:5])
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(msg, nil); !errors.Is(err, awslc.ErrClosed) {
		t.Fatalf("Key.Sign after Close = %v, want ErrClosed", err)
	}
	for i := 0; i < 50; i++ { // churn the C heap where the key was
		if x, err := awslc.Default.GenerateKey(awslc.EC, awslc.WithGroup(awslc.P256)); err == nil {
			x.Close()
		}
	}
	s.Write(msg[5:])
	sig, err := s.Sign()
	if err != nil {
		t.Fatalf("Signer.Sign after Key.Close: %v", err)
	}
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digestOf(crypto.SHA256, msg), sig) {
		t.Error("the signature made after Key.Close does not verify")
	}
	v.Write(msg[5:])
	if err := v.Verify(sig); err != nil {
		t.Errorf("Verifier.Verify after Key.Close: %v", err)
	}
	for _, c := range []io.Closer{s, v, s, v} {
		if err := c.Close(); err != nil {
			t.Errorf("Close = %v, want nil (idempotent)", err)
		}
	}
	if _, err := s.Write(msg); !errors.Is(err, awslc.ErrClosed) {
		t.Errorf("Write after Close = %v, want ErrClosed", err)
	}
	if _, err := s.Sign(); !errors.Is(err, awslc.ErrClosed) {
		t.Errorf("Sign after Close = %v, want ErrClosed", err)
	}
	if err := v.Verify(sig); !errors.Is(err, awslc.ErrClosed) {
		t.Errorf("Verify after Close = %v, want ErrClosed", err)
	}
	if _, err := awslc.NewSigner(k, nil); !errors.Is(err, awslc.ErrClosed) {
		t.Errorf("NewSigner on a closed key = %v, want ErrClosed", err)
	}

	for _, alg := range []awslc.KeyAlgorithm{awslc.Ed25519, awslc.MLDSA65} {
		x, err := awslc.Default.GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := awslc.NewSigner(x, nil); err == nil {
			t.Errorf("NewSigner accepted a %v key", alg)
		}
		x.Close()
	}
	r, err := awslc.Default.GenerateKey(awslc.RSA)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rp, err := r.Public()
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()
	if _, err := awslc.NewSigner(rp, nil); err == nil {
		t.Error("NewSigner accepted a public key")
	}
}
