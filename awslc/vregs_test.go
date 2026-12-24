//go:build cgo

package awslc

import (
	"bytes"
	"crypto/rand"
	"debug/elf"
	"os"
	"os/exec"
	"runtime"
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

// TestNoLazyBinding pins the -z now link flag (link.go). glibc binds a libc function the first time it is
// called, and its resolver leaves a copy of the caller's vector registers in dead stack; AWS-LC calls
// memcpy, memset and calloc with key material in those registers. That copy is what CI's residue tests
// found as "copies left ... in [stack]" for the PBKDF2 and scrypt passwords: the first KDF call of the
// process was also its first call of memcpy or memset. With -z now every libc call is bound at start-up,
// so no first call goes through the resolver. The test checks the binary's dynamic flags and, in a child
// process (one first call per process), that a first libc call with a secret in the registers the resolver
// saves leaves no copy of it in dead stack.
func TestNoLazyBinding(t *testing.T) {
	if os.Getenv("AWSLC_TEST_FIRST_PLT") == "1" {
		secret := make([]byte, 64)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		runtime.LockOSThread()
		n := testFirstPLTStackCopies(secret)
		Zero(secret)
		if n != 0 {
			t.Fatalf("a first libc call left %d copies of the vector registers in dead stack: lazy binding", n)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	flags, err := f.DynValue(elf.DT_FLAGS)
	if err != nil {
		t.Fatal(err)
	}
	flags1, err := f.DynValue(elf.DT_FLAGS_1)
	if err != nil {
		t.Fatal(err)
	}
	now := false
	for _, v := range flags {
		now = now || elf.DynFlag(v)&elf.DF_BIND_NOW != 0
	}
	for _, v := range flags1 {
		now = now || elf.DynFlag1(v)&elf.DF_1_NOW != 0
	}
	if !now {
		t.Errorf("%s has neither DF_BIND_NOW nor DF_1_NOW: libc calls are bound lazily (want -Wl,-z,now)", exe)
	}
	cmd := exec.Command(exe, "-test.run=^TestNoLazyBinding$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "AWSLC_TEST_FIRST_PLT=1", "LD_BIND_NOW=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("child: %v\n%s", err, out)
	}
}
