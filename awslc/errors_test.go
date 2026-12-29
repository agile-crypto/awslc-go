//go:build cgo

package awslc

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Library and reason codes from AWS-LC v5.18.0's include/openssl/err.h, evp_errors.h and cipher.h, written
// out as literals so that the expected values do not come from the code under test.
const (
	libSys    = 2  // ERR_LIB_SYS
	libEVP    = 6  // ERR_LIB_EVP
	libCipher = 30 // ERR_LIB_CIPHER
	libUser   = 33 // ERR_LIB_USER

	reasonEVPDecodeError   = 102 // EVP_R_DECODE_ERROR
	reasonCipherBadDecrypt = 101 // CIPHER_R_BAD_DECRYPT
	reasonInternalError    = 68  // ERR_R_INTERNAL_ERROR = 4 | ERR_R_FATAL (64)
	reasonENOENT           = 2   // a system error carries errno as its reason
)

// TestErrorEntriesDecoded pushes entries with known library and reason codes through a shim that follows the
// contract (clear, operate, drain) and checks that the decoded entries carry the same codes, in queue order,
// with their library and reason text. It also checks that AWS-LC packs a code as lib<<24 | reason, which is
// what ERR_GET_LIB and ERR_GET_REASON undo in the shim.
func TestErrorEntriesDecoded(t *testing.T) {
	in := []ErrEntry{
		{Lib: libEVP, Reason: reasonEVPDecodeError, LibName: "public key routines", ReasonText: "DECODE_ERROR"},
		{Lib: libCipher, Reason: reasonCipherBadDecrypt, LibName: "Cipher functions", ReasonText: "BAD_DECRYPT"},
		{Lib: libCipher, Reason: reasonInternalError, LibName: "Cipher functions", ReasonText: "internal error"},
		{Lib: libSys, Reason: reasonENOENT, LibName: "system library"},
	}
	err := testShimErrors("TestOp", in)
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("testShimErrors = %v (%T), want *Error", err, err)
	}
	if e.Op != "TestOp" || e.Truncated || len(e.Entries) != len(in) {
		t.Fatalf("Error{Op: %q, Truncated: %v, %d entries}, want {TestOp, false, %d}", e.Op, e.Truncated, len(e.Entries), len(in))
	}
	for i, want := range in {
		got := e.Entries[i]
		if got.Lib != want.Lib || got.Reason != want.Reason {
			t.Errorf("entry %d = lib %d reason %d, want lib %d reason %d", i, got.Lib, got.Reason, want.Lib, want.Reason)
		}
		if got.LibName != want.LibName {
			t.Errorf("entry %d LibName = %q, want %q", i, got.LibName, want.LibName)
		}
		if want.ReasonText != "" && got.ReasonText != want.ReasonText {
			t.Errorf("entry %d ReasonText = %q, want %q", i, got.ReasonText, want.ReasonText)
		}
		if got.ReasonText == "" {
			t.Errorf("entry %d has no reason text", i)
		}
		if !e.Has(want.Lib, want.Reason) {
			t.Errorf("Has(%d, %d) = false", want.Lib, want.Reason)
		}
	}
	if e.Has(libEVP, reasonCipherBadDecrypt) {
		t.Error("Has(EVP, BAD_DECRYPT) = true: the reason belongs to another library")
	}
	msg := e.Error()
	if !strings.HasPrefix(msg, "awslc: TestOp: ") || !strings.Contains(msg, "DECODE_ERROR") {
		t.Errorf("Error() = %q", msg)
	}
	t.Logf("decoded: %s", msg)

	// AWS-LC's packing (ERR_PACK in err.h): lib in bits 24-31, reason in bits 0-11.
	for _, c := range []struct {
		lib, reason int
		packed      uint32
	}{
		{libEVP, reasonEVPDecodeError, 0x06000066},
		{libCipher, reasonCipherBadDecrypt, 0x1e000065},
		{libCipher, reasonInternalError, 0x1e000044},
		{libSys, reasonENOENT, 0x02000002},
	} {
		packed, lib, reason := testPackedCode(c.lib, c.reason)
		if packed != c.packed || lib != c.lib || reason != c.reason {
			t.Errorf("put(lib %d, reason %d): packed %#08x, ERR_GET_LIB %d, ERR_GET_REASON %d; want %#08x, %d, %d",
				c.lib, c.reason, packed, lib, reason, c.packed, c.lib, c.reason)
		}
		t.Logf("lib %d reason %d -> packed %#08x -> ERR_GET_LIB %d ERR_GET_REASON %d", c.lib, c.reason, packed, lib, reason)
	}
}

// TestErrorTruncatedFlag checks the bound of the decoded list: a queue with more entries than the result can
// hold gives the first AWSLC_MAX_ERR (8) and the truncated flag; exactly 8 gives no flag. The shim drains the
// rest, so nothing is left for the next call on that thread.
func TestErrorTruncatedFlag(t *testing.T) {
	for _, c := range []struct {
		n, want   int
		truncated bool
	}{
		{1, 1, false},
		{8, 8, false},
		{9, 8, true},
		{12, 8, true},
	} {
		in := make([]ErrEntry, c.n)
		for i := range in {
			in[i] = ErrEntry{Lib: libUser, Reason: 100 + i}
		}
		var e *Error
		if err := testShimErrors("Trunc", in); !errors.As(err, &e) {
			t.Fatalf("%d entries: %v, want *Error", c.n, err)
		}
		if len(e.Entries) != c.want || e.Truncated != c.truncated {
			t.Errorf("%d queued: %d entries, truncated %v; want %d, %v", c.n, len(e.Entries), e.Truncated, c.want, c.truncated)
		}
		for i, got := range e.Entries {
			if got.Reason != 100+i {
				t.Errorf("%d queued: entry %d reason %d, want %d (oldest first)", c.n, i, got.Reason, 100+i)
			}
		}
		if err := testShimErrors("After", nil); err != nil {
			t.Errorf("%d queued: the next call on the thread returned %v, want nil", c.n, err)
		}
	}

	// The drain must leave the queue empty. Counted in the same C call, on the same thread, right after the
	// drain and before anything clears the queue again (the "After" call above clears it on entry, so it
	// cannot see what a drain left).
	for n := 0; n <= 2*8; n++ {
		in := make([]ErrEntry, n)
		for i := range in {
			in[i] = ErrEntry{Lib: libUser, Reason: 100 + i}
		}
		left, err := testShimErrorsLeft("Left", in)
		if left != 0 {
			t.Errorf("%d queued: %d entries left on the thread's queue after the drain, want 0", n, left)
		}
		var e *Error
		if n == 0 && err != nil || n > 0 && (!errors.As(err, &e) || len(e.Entries) != min(n, 8) || e.Truncated != (n > 8)) {
			t.Errorf("%d queued: %v, want %d entries, truncated %v", n, err, min(n, 8), n > 8)
		}
	}
}

// TestErrorResultMapping checks resultError for each rc of shim.h, with an entry on the queue every time:
// AWSLC_OK is nil, AWSLC_VERIFY_FAIL is exactly ErrVerification with no detail (the entry is drained, not
// reported), and AWSLC_FAIL is an *Error carrying the entry.
func TestErrorResultMapping(t *testing.T) {
	if err := testResult("Map", testRcOK, libCipher, reasonCipherBadDecrypt); err != nil {
		t.Errorf("rc AWSLC_OK = %v, want nil", err)
	}
	err := testResult("Map", testRcVerifyFail, libCipher, reasonCipherBadDecrypt)
	if err != ErrVerification {
		t.Errorf("rc AWSLC_VERIFY_FAIL = %v (%T), want exactly ErrVerification", err, err)
	}
	var e *Error
	if errors.As(err, &e) {
		t.Errorf("rc AWSLC_VERIFY_FAIL carries detail %v, want none", e)
	}
	err = testResult("Map", testRcFail, libCipher, reasonCipherBadDecrypt)
	if !errors.As(err, &e) || e.Op != "Map" || len(e.Entries) != 1 || !e.Has(libCipher, reasonCipherBadDecrypt) {
		t.Errorf("rc AWSLC_FAIL = %v, want an *Error for Map with the CIPHER BAD_DECRYPT entry", err)
	}
	if errors.Is(err, ErrVerification) {
		t.Errorf("rc AWSLC_FAIL = %v, is ErrVerification", err)
	}
	if err := testShimErrors("After", nil); err != nil {
		t.Errorf("the call after the mappings returned %v, want nil", err)
	}
}

// TestErrorSystemReasonText drains several system-library entries in one call. AWS-LC gives a system entry
// the text strerror(reason), which glibc writes into one buffer per thread for an errno it has no message
// for ("Unknown error N"): every later strerror call overwrites it. Each entry must keep its own text.
func TestErrorSystemReasonText(t *testing.T) {
	// 41 and 58 have no glibc message on Linux (gaps in the errno table); 2 is ENOENT.
	reasons := []int{41, 58, reasonENOENT, 41}
	in := make([]ErrEntry, len(reasons))
	for i, r := range reasons {
		in[i] = ErrEntry{Lib: libSys, Reason: r}
	}
	var e *Error
	if err := testShimErrors("Sys", in); !errors.As(err, &e) || len(e.Entries) != len(in) {
		t.Fatalf("testShimErrors = %v, want an *Error with %d entries", err, len(in))
	}
	for i, r := range reasons {
		want := testStrerror(r)
		if got := e.Entries[i].ReasonText; got != want {
			t.Errorf("entry %d (system, reason %d): ReasonText %q, want %q", i, r, got, want)
		}
	}
	t.Logf("decoded: %s", e)
}

// TestErrorAttributionUnderMigration runs many goroutines that fail and succeed through the shim while the
// scheduler moves them between threads. Each goroutine fails with its own reason code; between calls it also
// leaves a stray entry on whatever thread it is on, as code that does not drain would. Every failing call
// must report its own Op and exactly its own entry, and every succeeding call no error: the shim clears and
// drains on the thread it runs on.
func TestErrorAttributionUnderMigration(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	}
	const goroutines, rounds = 64, 300
	var wg sync.WaitGroup
	errs := make(chan string, goroutines)
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			op := "Op" + string(rune('A'+g%26)) + string(rune('a'+g/26))
			reason := 200 + g
			own := []ErrEntry{{Lib: libUser, Reason: reason}}
			for r := range rounds {
				runtime.Gosched()
				if r%3 == 2 {
					testLeaveStrayError(libUser, 999)
					runtime.Gosched()
				}
				if r%2 == 0 {
					if err := testShimErrors("", nil); err != nil {
						errs <- "succeeding call returned " + err.Error()
						return
					}
					continue
				}
				var e *Error
				err := testShimErrors(op, own)
				if !errors.As(err, &e) {
					errs <- "failing call returned a non-*Error"
					return
				}
				if e.Op != op || len(e.Entries) != 1 || e.Entries[0].Lib != libUser || e.Entries[0].Reason != reason {
					errs <- "goroutine " + op + " got " + e.Error()
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}
