//go:build cgo

package awslc

import (
	"testing"
)

// Benchmarks of awslc alone, in both flavours: no ossl-go import (R17). internal/differential's
// bench_osslgo_test.go runs the same operations, with the same sub-benchmark names and inputs, through
// ossl-go in the default flavour, so make bench prints the two side by side. Each benchmark sets up its key
// or AEAD once, outside the timer, and reports bytes per second where the input has a size.

// benchSizes are the message sizes of the digest and AEAD benchmarks.
var benchSizes = []struct {
	name string
	n    int
}{{"64B", 64}, {"1KiB", 1 << 10}, {"16KiB", 16 << 10}}

// benchSigners are the key types of the signature benchmarks: one per family the catalogue offers in both
// flavours.
var benchSigners = []struct {
	name string
	alg  KeyAlgorithm
	opts []KeyOption
}{
	{"Ed25519", Ed25519, nil},
	{"ECDSA-P256", EC, []KeyOption{WithGroup(P256)}},
	{"RSA-2048-PSS", RSA, []KeyOption{WithRSABits(2048)}},
	{"ML-DSA-65", MLDSA65, nil},
}

// benchMsg is the signed message: 256 bytes, the order of a request digest plus its framing.
var benchMsg = make([]byte, 256)

func BenchmarkDigest(b *testing.B) {
	for _, s := range benchSizes {
		data := make([]byte, s.n)
		b.Run("SHA2-256/"+s.name, func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := Digest(SHA256, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchKey(b *testing.B, alg KeyAlgorithm, opts []KeyOption) *Key {
	b.Helper()
	k, err := Default.GenerateKey(alg, opts...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { k.Close() })
	return k
}

func BenchmarkSign(b *testing.B) {
	for _, s := range benchSigners {
		b.Run(s.name, func(b *testing.B) {
			k := benchKey(b, s.alg, s.opts)
			for b.Loop() {
				if _, err := k.Sign(benchMsg, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, s := range benchSigners {
		b.Run(s.name, func(b *testing.B) {
			k := benchKey(b, s.alg, s.opts)
			sig, err := k.Sign(benchMsg, nil)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if err := k.Verify(benchMsg, sig, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchAEAD(b *testing.B) *AEAD {
	b.Helper()
	a, err := Default.NewAEAD(AES256GCM, make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { a.Close() })
	return a
}

func BenchmarkSeal(b *testing.B) {
	for _, s := range benchSizes {
		b.Run("AES-256-GCM/"+s.name, func(b *testing.B) {
			a := benchAEAD(b)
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

func BenchmarkOpen(b *testing.B) {
	for _, s := range benchSizes {
		b.Run("AES-256-GCM/"+s.name, func(b *testing.B) {
			a := benchAEAD(b)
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
