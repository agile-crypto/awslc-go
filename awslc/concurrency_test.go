//go:build cgo

package awslc

import (
	"sync"
	"testing"
)

const (
	concGoroutines = 8
	concIterations = 100
)

// parallel runs fn on several goroutines and waits for them.
func parallel(t *testing.T, fn func(worker int) error) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make([]error, concGoroutines)
	for i := 0; i < concGoroutines; i++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			errs[w] = fn(w)
		}(i)
	}
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Errorf("worker %d: %v", w, err)
		}
	}
}

// TestConcurrentSignVerifyOnSharedKey is ossl-go's test of the same name: Sign and Verify build their own
// contexts per call and only read the EVP_PKEY, so one Key serves many goroutines. Run under -race and
// cgocheck2 (make ci). The RSA-2048 subtest answers F-23: concurrent Sign on one RSA key is safe in AWS-LC
// (its blinding cache is taken under the RSA's lock).
func TestConcurrentSignVerifyOnSharedKey(t *testing.T) {
	for _, c := range []struct {
		name string
		alg  KeyAlgorithm
		opts []KeyOption
	}{
		{"EC P-256", EC, []KeyOption{WithGroup(P256)}},
		{"RSA-2048", RSA, []KeyOption{WithRSABits(2048)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := genKey(t, c.alg, c.opts...)
			parallel(t, func(w int) error {
				msg := []byte{byte(w), 'm', 's', 'g'}
				for i := 0; i < concIterations; i++ {
					sig, err := k.Sign(msg, nil)
					if err != nil {
						return err
					}
					if err := k.Verify(msg, sig, nil); err != nil {
						return err
					}
				}
				return nil
			})
			if c.alg == RSA && !t.Failed() {
				t.Logf("F-23: %d goroutines x %d Sign+Verify on one RSA-2048 key: all verified", concGoroutines, concIterations)
			}
		})
	}
}
