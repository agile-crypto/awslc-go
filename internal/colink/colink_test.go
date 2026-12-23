//go:build cgo && !awslc_fips

package colink

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/agile-crypto/ossl-go/ossl"
)

// pinnedRelease returns "AWS-LC <n>" for the AWSLC_TAG v<n> of ../../AWSLC_VERSION, the release
// scripts/build-awslc.sh builds, so a version bump needs no edit here.
func pinnedRelease(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../AWSLC_VERSION")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "AWSLC_TAG="); ok {
			return "AWS-LC " + strings.TrimPrefix(strings.TrimSpace(v), "v")
		}
	}
	t.Fatal("AWSLC_VERSION has no AWSLC_TAG")
	return ""
}

// TestCoLinkWithOsslGo links ossl-go (OpenSSL 3.5, dynamic) and the prefixed static AWS-LC into one binary.
// Each library must answer its own calls: OpenSSL reports 3.5.x, AWS-LC reports the release AWSLC_VERSION
// pins (5.18.0), and an ECDSA P-256
// SHA-256 signature made by either verifies under the other, while a changed message fails under both.
// Without the prefix, ossl-go's calls reach AWS-LC and the first key generation crashes.
func TestCoLinkWithOsslGo(t *testing.T) {
	if v := ossl.Version(); !strings.HasPrefix(v, "3.5.") {
		t.Fatalf("ossl.Version() = %q, want 3.5.x", v)
	}
	if err := ossl.CheckVersion(); err != nil {
		t.Fatalf("ossl.CheckVersion() = %v", err)
	}
	if want := pinnedRelease(t); Version() != want {
		t.Fatalf("AWS-LC version = %q, want %q", Version(), want)
	}

	msg := []byte("awslc-go co-link message")
	bad := bytes.Clone(msg)
	bad[len(bad)-1] ^= 1
	opts := &ossl.SignOptions{Digest: ossl.SHA256}

	t.Run("OpenSSLSignsAWSLCVerifies", func(t *testing.T) {
		k, err := ossl.Default.GenerateKey(ossl.EC, ossl.WithGroup(ossl.P256))
		if err != nil {
			t.Fatalf("ossl GenerateKey: %v", err)
		}
		defer k.Close()
		sig, err := k.Sign(msg, opts)
		if err != nil {
			t.Fatalf("ossl Sign: %v", err)
		}
		spki, err := k.MarshalSPKI()
		if err != nil {
			t.Fatalf("ossl MarshalSPKI: %v", err)
		}
		if ok, err := Verify(spki, msg, sig); err != nil || !ok {
			t.Fatalf("AWS-LC verify of an OpenSSL signature = %v, %v; want true, nil", ok, err)
		}
		if ok, err := Verify(spki, bad, sig); err != nil || ok {
			t.Fatalf("AWS-LC verify over a changed message = %v, %v; want false, nil", ok, err)
		}
	})

	t.Run("AWSLCSignsOpenSSLVerifies", func(t *testing.T) {
		spki, sig, err := GenerateAndSign(msg)
		if err != nil {
			t.Fatalf("AWS-LC generate and sign: %v", err)
		}
		pk, err := ossl.Default.ParseSPKIPublicKey(spki)
		if err != nil {
			t.Fatalf("ossl ParseSPKIPublicKey of the AWS-LC key: %v", err)
		}
		defer pk.Close()
		if err := pk.Verify(msg, sig, opts); err != nil {
			t.Fatalf("ossl verify of an AWS-LC signature: %v", err)
		}
		if err := pk.Verify(bad, sig, opts); err == nil {
			t.Fatal("ossl verify over a changed message succeeded")
		}
		if ok, err := Verify(spki, msg, sig); err != nil || !ok {
			t.Fatalf("AWS-LC verify of its own signature = %v, %v; want true, nil", ok, err)
		}
	})
}
