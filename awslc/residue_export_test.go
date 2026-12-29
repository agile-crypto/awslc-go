//go:build cgo && linux

package awslc

import (
	"runtime"
	"testing"
	"unsafe"

	"github.com/agile-crypto/awslc-go/internal/residue"
)

// TestResidueSecureExport checks R4 and R21 for the SecureBuffer path of a private key, in its own child
// process and with AWS-LC's default allocator, as the other key residue tests run. The pattern is an Ed25519
// PKCS#8 with a random seed (the scanner searches what follows its first 32 bytes: the seed's last 16). It is
// written straight into a SecureBuffer, a byte at a time by the probe, so no Go copy exists. The key is parsed
// from it with ParsePrivateKeySecure, marshalled into a second SecureBuffer with MarshalPrivateKeyInto, and
// parsed again from that; every key is closed.
//
// With the buffers open, the only copies of the seed in process memory are in the two SecureBuffers' own
// mappings, one each (the scan skips them by address). After both are closed, none is found anywhere.
func TestResidueSecureExport(t *testing.T) {
	if !residue.RunInChild(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m := maskedRandom(t, 48)
	for i, b := range ed25519PKCS8Prefix {
		m[i] = b ^ 0xA5
	}
	p := residue.New(t, m)
	src, err := NewSecureBuffer(48)
	if err != nil {
		t.Fatal(err)
	}
	p.Plain(src.Bytes())
	k, err := Default.ParsePrivateKeySecure(src, src.Len())
	if err != nil {
		t.Fatal(err)
	}
	dst, err := NewSecureBuffer(256)
	if err != nil {
		t.Fatal(err)
	}
	n, err := k.MarshalPrivateKeyInto(dst)
	if err != nil || n != 48 {
		t.Fatalf("MarshalPrivateKeyInto = %d, %v", n, err)
	}
	k2, err := Default.ParsePrivateKeySecure(dst, n)
	if err != nil {
		t.Fatal(err)
	}
	testSignalSelf()
	k.Close()
	k2.Close()
	runtime.GC()

	within := func(h residue.Hit, sb *SecureBuffer) bool {
		v := sb.Bytes()
		start := uintptr(unsafe.Pointer(unsafe.SliceData(v)))
		return h.Addr >= start && h.Addr < start+uintptr(len(v))
	}
	var outside []residue.Hit
	inSrc, inDst := 0, 0
	for _, h := range p.Count(t) {
		switch {
		case within(h, src):
			inSrc++
		case within(h, dst):
			inDst++
		default:
			outside = append(outside, h)
		}
	}
	if inSrc != 1 || inDst != 1 {
		t.Errorf("copies inside the SecureBuffers: %d in the source, %d in the export; want 1 each", inSrc, inDst)
	}
	reportResidue(t, "Ed25519 PKCS#8 through ParsePrivateKeySecure and MarshalPrivateKeyInto, outside the two SecureBuffers", outside)

	src.Close()
	dst.Close()
	runtime.GC()
	reportResidue(t, "Ed25519 PKCS#8 after both SecureBuffers were closed", p.Count(t))
}
