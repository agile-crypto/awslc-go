//go:build cgo

package awslc

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"os"
	"testing"
)

// TestPQDSASetParamsRejectsWrongKeyType checks R18 (F-08): AWS-LC's EVP_PKEY_CTX_pqdsa_set_params does not
// check the ctx's key type and overwrites the first field of another type's ctx data (an EC ctx's digest, an
// RSA ctx's key size). The binding's setter, awslc_pctx_pqdsa_set_params, is called here on an EC P-256 sign
// ctx and an RSA keygen ctx: it must return an error, and the ctx must be unchanged: the ECDSA signature
// over a SHA-256 digest from that ctx verifies with the standard library, and RSA-2048 keygen on that ctx
// succeeds. The raw setter on a second ctx of each kind is logged: on the keyless RSA keygen ctx it returns 1
// (and overwrites the key size, F-08); on the EC sign ctx, which holds a key, AWS-LC's own ctx->pkey check
// refuses it.
func TestPQDSASetParamsRejectsWrongKeyType(t *testing.T) {
	t.Run("EC P-256 sign ctx", func(t *testing.T) {
		k := genKey(t, EC, WithGroup(P256))
		d := sha256.Sum256([]byte("pq setter"))
		setter, raw, used, sig, err := testPQSetter(k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		if setter != 0 {
			t.Errorf("the checked setter on an EC ctx returned %d, want 0", setter)
		}
		if used != 1 || !ecdsa.VerifyASN1(stdPublic(t, k).(*ecdsa.PublicKey), d[:], sig) {
			t.Errorf("the EC ctx changed: sign rc %d, the standard library rejects its SHA-256 signature", used)
		}
		t.Logf("F-08: the unchecked EVP_PKEY_CTX_pqdsa_set_params on an EC ctx returned %d", raw)
	})
	t.Run("RSA keygen ctx", func(t *testing.T) {
		setter, raw, used, _, err := testPQSetter(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if setter != 0 {
			t.Errorf("the checked setter on an RSA ctx returned %d, want 0", setter)
		}
		if used != 1 {
			t.Error("the RSA ctx changed: RSA-2048 keygen on it failed")
		}
		t.Logf("F-08: the unchecked EVP_PKEY_CTX_pqdsa_set_params on an RSA ctx returned %d", raw)
	})
}

// x509ParsePKCS8 parses PKCS#8 DER with the standard library (the test's private key for the standard
// library's own signatures).
func x509ParsePKCS8(der []byte) (any, error) { return x509.ParsePKCS8PrivateKey(der) }

// readFile returns the contents of a file of this package.
func readFile(name string) (string, error) {
	b, err := os.ReadFile(name)
	return string(b), err
}
