//go:build cgo && !awslc_fips

package differential

import (
	"testing"

	"github.com/agile-crypto/ossl-go/ossl"
)

// The benchmarks of awslc/bench_test.go, run through ossl-go (OpenSSL 3.5): the same operations, inputs and
// sub-benchmark names, so make bench prints both bindings side by side. Default flavour only: no FIPS test
// binary links ossl-go (R17).

var osslBenchSizes = []struct {
	name string
	n    int
}{{"64B", 64}, {"1KiB", 1 << 10}, {"16KiB", 16 << 10}}

var osslBenchSigners = []struct {
	name string
	alg  ossl.KeyAlgorithm
	opts []ossl.KeyOption
}{
	{"Ed25519", ossl.Ed25519, nil},
	{"ECDSA-P256", ossl.EC, []ossl.KeyOption{ossl.WithGroup(ossl.P256)}},
	{"RSA-2048-PSS", ossl.RSA, []ossl.KeyOption{ossl.WithRSABits(2048)}},
	{"ML-DSA-65", ossl.MLDSA65, nil},
}

var osslBenchMsg = make([]byte, 256)

func BenchmarkOsslGoDigest(b *testing.B) {
	for _, s := range osslBenchSizes {
		data := make([]byte, s.n)
		b.Run("SHA2-256/"+s.name, func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := ossl.Digest(ossl.SHA256, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func osslBenchKey(b *testing.B, alg ossl.KeyAlgorithm, opts []ossl.KeyOption) *ossl.Key {
	b.Helper()
	k, err := ossl.Default.GenerateKey(alg, opts...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { k.Close() })
	return k
}

func BenchmarkOsslGoSign(b *testing.B) {
	for _, s := range osslBenchSigners {
		b.Run(s.name, func(b *testing.B) {
			k := osslBenchKey(b, s.alg, s.opts)
			for b.Loop() {
				if _, err := k.Sign(osslBenchMsg, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkOsslGoVerify(b *testing.B) {
	for _, s := range osslBenchSigners {
		b.Run(s.name, func(b *testing.B) {
			k := osslBenchKey(b, s.alg, s.opts)
			sig, err := k.Sign(osslBenchMsg, nil)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if err := k.Verify(osslBenchMsg, sig, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func osslBenchAEAD(b *testing.B) *ossl.AEAD {
	b.Helper()
	a, err := ossl.Default.NewAEAD(ossl.AES256GCM, make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { a.Close() })
	return a
}

func BenchmarkOsslGoSeal(b *testing.B) {
	for _, s := range osslBenchSizes {
		b.Run("AES-256-GCM/"+s.name, func(b *testing.B) {
			a := osslBenchAEAD(b)
			nonce, pt := make([]byte, 12), make([]byte, s.n)
			dst := make([]byte, 0, s.n+16)
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := a.SealErr(dst[:0], nonce, pt, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkOsslGoOpen(b *testing.B) {
	for _, s := range osslBenchSizes {
		b.Run("AES-256-GCM/"+s.name, func(b *testing.B) {
			a := osslBenchAEAD(b)
			nonce := make([]byte, 12)
			ct := a.Seal(nil, nonce, make([]byte, s.n), nil)
			dst := make([]byte, 0, s.n)
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := a.Open(dst[:0], nonce, ct, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
