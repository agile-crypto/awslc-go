//go:build cgo

package awslc

// Test hooks. cgo is not allowed in _test.go files, so the C side of the tests lives here, in unexported
// functions whose names start with test. Nothing in the package's API calls them.

/*
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include "shim.h"

// awslc_test_put_errors is a shim that follows the contract with a synthetic operation: it pushes n given
// (lib, reason) entries, fails when n > 0, and drains.
static awslc_res awslc_test_put_errors(const int *libs, const int *reasons, size_t n) {
  AWSLC_BEGIN(res);
  for (size_t i = 0; i < n; i++) {
    ERR_put_error(libs[i], 0, reasons[i], "awslc_test", 0);
  }
  res.rc = n == 0 ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

// awslc_test_packed pushes one entry and reports how AWS-LC packed it and how ERR_GET_LIB and ERR_GET_REASON
// decode it, then clears the queue.
static void awslc_test_packed(int lib, int reason, uint32_t *packed, int *glib, int *greason) {
  ERR_clear_error();
  ERR_put_error(lib, 0, reason, "awslc_test", 0);
  *packed = ERR_peek_error();
  *glib = ERR_GET_LIB(*packed);
  *greason = ERR_GET_REASON(*packed);
  ERR_clear_error();
}

// awslc_test_leave_error pushes one entry and leaves it on the queue, as a call that does not drain would.
static void awslc_test_leave_error(int lib, int reason) {
  ERR_put_error(lib, 0, reason, "awslc_test_stray", 0);
}

// awslc_test_put_errors_left is awslc_test_put_errors with AWSLC_END spelled out, so that the same call, on
// the same thread and before anything clears the queue again, counts what awslc_drain left on it (*left).
static awslc_res awslc_test_put_errors_left(const int *libs, const int *reasons, size_t n, int *left) {
  AWSLC_BEGIN(res);
  for (size_t i = 0; i < n; i++) {
    ERR_put_error(libs[i], 0, reasons[i], "awslc_test", 0);
  }
  res.rc = n == 0 ? AWSLC_OK : AWSLC_FAIL;
  awslc_drain(&res);
  *left = 0;
  while (ERR_get_error() != 0) {
    (*left)++;
  }
  return res;
}

// awslc_test_result is a shim that pushes one entry, as a failing library call would, and returns rc: the
// result resultError maps, with detail drained whatever rc is.
static awslc_res awslc_test_result(int rc, int lib, int reason) {
  AWSLC_BEGIN(res);
  ERR_put_error(lib, 0, reason, "awslc_test", 0);
  res.rc = rc;
  AWSLC_END(res);
}

// awslc_test_strerror copies strerror(e) into buf within one call: the expected text of a system entry.
static void awslc_test_strerror(int e, char *buf, size_t n) {
  snprintf(buf, n, "%s", strerror(e));
}
*/
import "C"

import "unsafe"

// testShimErrors runs a contract shim that fails with the given entries (or succeeds when there are none)
// and returns what op would return.
func testShimErrors(op string, entries []ErrEntry) error {
	libs := make([]C.int, len(entries)+1)
	reasons := make([]C.int, len(entries)+1)
	for i, e := range entries {
		libs[i], reasons[i] = C.int(e.Lib), C.int(e.Reason)
	}
	res := C.awslc_test_put_errors((*C.int)(unsafe.Pointer(&libs[0])), (*C.int)(unsafe.Pointer(&reasons[0])),
		C.size_t(len(entries)))
	return resultError(op, &res)
}

// testShimErrorsLeft is testShimErrors that also returns how many entries the drain left on the thread's
// queue, counted in the same cgo call.
func testShimErrorsLeft(op string, entries []ErrEntry) (left int, err error) {
	libs := make([]C.int, len(entries)+1)
	reasons := make([]C.int, len(entries)+1)
	for i, e := range entries {
		libs[i], reasons[i] = C.int(e.Lib), C.int(e.Reason)
	}
	var l C.int
	res := C.awslc_test_put_errors_left((*C.int)(unsafe.Pointer(&libs[0])), (*C.int)(unsafe.Pointer(&reasons[0])),
		C.size_t(len(entries)), &l)
	return int(l), resultError(op, &res)
}

// Result codes of shim.h, for testResult.
const (
	testRcOK         = int(C.AWSLC_OK)
	testRcFail       = int(C.AWSLC_FAIL)
	testRcVerifyFail = int(C.AWSLC_VERIFY_FAIL)
)

// testResult runs a shim that leaves one (lib, reason) entry and returns rc, and maps it as op would.
func testResult(op string, rc, lib, reason int) error {
	res := C.awslc_test_result(C.int(rc), C.int(lib), C.int(reason))
	return resultError(op, &res)
}

// testStrerror returns strerror(e), copied in C before any other call can overwrite it.
func testStrerror(e int) string {
	var buf [256]C.char
	C.awslc_test_strerror(C.int(e), &buf[0], C.size_t(len(buf)))
	return C.GoString(&buf[0])
}

// testPackedCode returns AWS-LC's packed code for (lib, reason) and ERR_GET_LIB and ERR_GET_REASON of it.
func testPackedCode(lib, reason int) (packed uint32, gotLib, gotReason int) {
	var p C.uint32_t
	var l, r C.int
	C.awslc_test_packed(C.int(lib), C.int(reason), &p, &l, &r)
	return uint32(p), int(l), int(r)
}

// testLeaveStrayError leaves one entry on the current thread's queue.
func testLeaveStrayError(lib, reason int) {
	C.awslc_test_leave_error(C.int(lib), C.int(reason))
}
