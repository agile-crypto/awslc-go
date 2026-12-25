//go:build cgo

package awslc

import (
	"errors"
	"reflect"
	"runtime"
	"testing"
)

// TestKeyMethodsAfterClose closes a key and calls every exported method of *Key, read with reflect so that a
// method added later is covered too, and expects ErrClosed from each (R7). A second Close returns nil. A nil
// *Key behaves as a closed one.
func TestKeyMethodsAfterClose(t *testing.T) {
	k, err := Default.GenerateKey(EC, WithGroup(P256))
	if err != nil {
		t.Fatal(err)
	}
	if typ, err := k.Type(); err != nil || typ != EC {
		t.Fatalf("open key Type() = %v, %v", typ, err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("second Close() = %v, want nil", err)
	}

	typ := reflect.TypeOf(k)
	if typ.NumMethod() < 10 {
		t.Fatalf("*Key has %d exported methods; the key and encoding API is missing", typ.NumMethod())
	}
	for _, kk := range []struct {
		name string
		k    *Key
	}{{"closed", k}, {"nil", nil}} {
		for i := range typ.NumMethod() {
			m := typ.Method(i)
			if m.Name == "Close" {
				continue
			}
			in := []reflect.Value{reflect.ValueOf(kk.k)}
			for j := 1; j < m.Type.NumIn(); j++ {
				in = append(in, reflect.Zero(m.Type.In(j)))
			}
			var out []reflect.Value
			if m.Type.IsVariadic() {
				out = m.Func.CallSlice(in)
			} else {
				out = m.Func.Call(in)
			}
			last := out[len(out)-1]
			errV, ok := last.Interface().(error)
			if !ok || !errors.Is(errV, ErrClosed) {
				t.Errorf("%s Key.%s returned %v as its last result, want ErrClosed", kk.name, m.Name, last.Interface())
			}
		}
	}
	var nilKey *Key
	if err := nilKey.Close(); err != nil {
		t.Errorf("nil Key.Close() = %v, want nil", err)
	}
}

// TestGenerateKeyRejectsBadOptions checks that every option GenerateKey cannot honour is refused in Go,
// before any cgo call (R13): an RSA size outside 2048..16384, an option for another key type, EC without a
// curve, an unknown curve or algorithm. X25519 and ML-KEM keys are served since E1-4 step 1 and take no
// option.
func TestGenerateKeyRejectsBadOptions(t *testing.T) {
	cases := []struct {
		name        string
		alg         KeyAlgorithm
		opts        []KeyOption
		unavailable bool
	}{
		{"RSA 1024 bits", RSA, []KeyOption{WithRSABits(1024)}, false},
		{"RSA 2047 bits", RSA, []KeyOption{WithRSABits(2047)}, false},
		{"RSA 16448 bits", RSA, []KeyOption{WithRSABits(16448)}, false},
		{"RSA with a curve", RSA, []KeyOption{WithGroup(P256)}, false},
		{"EC without a curve", EC, nil, false},
		{"EC with RSA bits", EC, []KeyOption{WithGroup(P256), WithRSABits(2048)}, false},
		{"EC unknown curve", EC, []KeyOption{WithGroup(Curve(99))}, false},
		{"EC zero curve", EC, []KeyOption{WithGroup(Curve(0))}, false},
		{"Ed25519 with a curve", Ed25519, []KeyOption{WithGroup(P256)}, false},
		{"ML-DSA-65 with RSA bits", MLDSA65, []KeyOption{WithRSABits(2048)}, false},
		{"nil option", Ed25519, []KeyOption{nil}, false},
		{"unknown algorithm", KeyAlgorithm(99), nil, false},
		{"zero algorithm", KeyAlgorithm(0), nil, false},
		{"X25519 with a curve", X25519, []KeyOption{WithGroup(P256)}, false},
		{"ML-KEM-768 with RSA bits", MLKEM768, []KeyOption{WithRSABits(2048)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := runtime.NumCgoCall()
			k, err := Default.GenerateKey(c.alg, c.opts...)
			calls := runtime.NumCgoCall() - before
			if err == nil || k != nil {
				t.Fatalf("GenerateKey = %v, %v; want nil and an error", k, err)
			}
			if c.unavailable != errors.Is(err, ErrUnavailable) {
				t.Errorf("GenerateKey error %v: errors.Is(ErrUnavailable) = %v, want %v", err, !c.unavailable, c.unavailable)
			}
			if calls != 0 {
				t.Errorf("GenerateKey made %d cgo calls before refusing; want 0", calls)
			}
		})
	}
}

// TestGenerateKeyReportsType generates one key of each type this step serves and checks what Type, Bits and
// Size report, and that the key keeps its Context's policy after that Context is closed (R4).
func TestGenerateKeyReportsType(t *testing.T) {
	ctx, err := NewContext(General)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		alg  KeyAlgorithm
		opts []KeyOption
		bits int
		size int
	}{
		{RSA, nil, 2048, 256},
		{RSA, []KeyOption{WithRSABits(3072)}, 3072, 384},
		{EC, []KeyOption{WithGroup(P224)}, 224, 0},
		{EC, []KeyOption{WithGroup(P256)}, 256, 0},
		{EC, []KeyOption{WithGroup(P384)}, 384, 0},
		{EC, []KeyOption{WithGroup(P521)}, 521, 0},
		{Ed25519, nil, 256, 64}, // 256 as ossl-go reports it, not AWS-LC's 253
		{MLDSA44, nil, 1312 * 8, 2420},
		{MLDSA65, nil, 1952 * 8, 3309},
		{MLDSA87, nil, 2592 * 8, 4627},
		{X25519, nil, 253, 32},    // EVP_PKEY_bits and EVP_PKEY_size, as ossl-go reports them
		{MLKEM512, nil, 512, 768}, // the parameter set and its ciphertext length, as ossl-go reports them
		{MLKEM768, nil, 768, 1088},
		{MLKEM1024, nil, 1024, 1568},
	}
	var keys []*Key
	for _, c := range cases {
		k, err := ctx.GenerateKey(c.alg, c.opts...)
		if err != nil {
			t.Fatalf("GenerateKey(%v): %v", c.alg, err)
		}
		keys = append(keys, k)
		typ, err := k.Type()
		if err != nil || typ != c.alg {
			t.Errorf("GenerateKey(%v): Type() = %v, %v", c.alg, typ, err)
		}
		bits, _ := k.Bits()
		size, _ := k.Size()
		if c.bits != 0 && bits != c.bits {
			t.Errorf("GenerateKey(%v): Bits() = %d, want %d", c.alg, bits, c.bits)
		}
		if c.size != 0 && size != c.size {
			t.Errorf("GenerateKey(%v): Size() = %d, want %d", c.alg, size, c.size)
		}
		if size <= 0 {
			t.Errorf("GenerateKey(%v): Size() = %d", c.alg, size)
		}
	}
	if err := ctx.Close(); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if _, err := k.MarshalSPKI(); err != nil {
			t.Errorf("a key outlived its closed Context badly: MarshalSPKI = %v", err)
		}
		if k.policy != General {
			t.Errorf("key policy = %v, want the Context's General", k.policy)
		}
		k.Close()
	}
	if _, err := ctx.GenerateKey(Ed25519); !errors.Is(err, ErrClosed) {
		t.Errorf("GenerateKey on a closed Context = %v, want ErrClosed", err)
	}
}

// TestRSABitsOptionBoundaries checks the RSA sizes checkKeyOptions accepts in Go: both ends of 2048..16384
// are accepted, and a size that is not a multiple of 128 is refused before any cgo call, because AWS-LC
// rounds it down and would return a smaller key than asked with no error (rsa.h: "3071 bits will provide a
// key that is 2944 bits"). checkKeyOptions is called directly, so no 16384-bit key is generated.
func TestRSABitsOptionBoundaries(t *testing.T) {
	for _, bits := range []int{minRSABits, 3072, 4096, maxRSABits} {
		if got, _, err := checkKeyOptions(RSA, []KeyOption{WithRSABits(bits)}); err != nil || got != bits {
			t.Errorf("checkKeyOptions(RSA, WithRSABits(%d)) = %d, %v; want %d, nil", bits, got, err, bits)
		}
	}
	for _, bits := range []int{2049, 2944 + 1, 3000, 4095, maxRSABits - 1} {
		before := runtime.NumCgoCall()
		k, err := Default.GenerateKey(RSA, WithRSABits(bits))
		calls := runtime.NumCgoCall() - before
		if err == nil {
			b, _ := k.Bits()
			k.Close()
			t.Errorf("GenerateKey(RSA, WithRSABits(%d)) = a %d-bit key, nil; want an error", bits, b)
			continue
		}
		if calls != 0 {
			t.Errorf("GenerateKey(RSA, WithRSABits(%d)) made %d cgo calls before refusing; want 0", bits, calls)
		}
	}
}
