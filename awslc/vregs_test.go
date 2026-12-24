//go:build cgo

package awslc

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// TestShimClearsVectorRegisters pins AWSLC_END's clear of the vector registers (F14 of the step 2 review):
// deleting awslc_clear_vector_regs() from AWSLC_END fails it on every run, on every CPU and under -race.
// The residue tests catch a missing clear only when AWS-LC's assembly happens to leave a secret in a
// register that a signal then saves, which depends on the CPU's code path and on timing. Here a test shim
// loads a secret into vector registers that AWSLC_END's drain does not touch (xmm12-xmm15, and zmm31 with
// AVX-512; v28-v31 on arm64), and the same C call stores those registers right after the shim returns: what
// a signal frame would hold at that moment. The control does the same with no shim, so no AWSLC_END, and
// must find the secret there; otherwise a clean result proves nothing.
func TestShimClearsVectorRegisters(t *testing.T) {
	secret := make([]byte, 64)
	for i := 0; i < 200; i++ {
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		dump, ok, free := testVectorRegsAfterShim(secret)
		if !ok {
			free()
			t.Fatal("the test shim failed")
		}
		for off := 0; off+16 <= 64; off += 16 {
			if bytes.Contains(dump, secret[off:off+16]) {
				free()
				t.Fatalf("run %d: bytes %d-%d of the secret are still in a vector register after the shim returned", i, off, off+15)
			}
		}
		free()

		ctl, freeCtl := testVectorRegsNoClear(secret)
		found := bytes.Contains(ctl, secret[:16]) && bytes.Contains(ctl, secret[48:])
		freeCtl()
		if !found {
			t.Fatalf("run %d: the control found no copy of the secret in the registers it loaded: the test proves nothing", i)
		}
	}
	Zero(secret)
}
