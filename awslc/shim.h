// shim.h: the C boundary of package awslc (DESIGN 6.3).
//
// Every operation is one C function that Go calls once. It returns an awslc_res by value and runs, on the
// thread it was called on:
//
//   AWSLC_BEGIN(res)      clear the thread's error queue
//   ... the operation, with goto-cleanup for every local allocation ...
//   AWSLC_END(res)        drain the queue into res (decoded entries, truncated flag) and return res
//
// Go never calls ERR_* itself: errors are cleared, decoded and drained here, on the thread that made them,
// so a goroutine that moves to another thread between calls cannot lose or misattribute an error.
//
// A shim of class `service` also reads the FIPS service indicator immediately before and after its one
// service call and sets `approved` from the two reads; a `passthrough` shim reads no indicator and leaves
// `approved` 0. Every shim in this file so far is passthrough; the bracket helper and the class table come
// with the strict gate.
//
// Inputs are (pointer, length) pairs over Go memory that holds no Go pointers; outputs are caller-sized Go
// buffers, resliced in Go to res.outlen.
#ifndef AWSLC_GO_SHIM_H
#define AWSLC_GO_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/err.h>

// AWSLC_MAX_ERR is how many queue entries one result carries; more set `truncated`.
#define AWSLC_MAX_ERR 8

// AWSLC_REASON_LEN bounds one entry's reason text, its NUL included. The longest text AWS-LC v5.18.0 has
// is 46 bytes (crypto/err/*.errordata) and glibc's longest strerror text 49; a longer one is cut.
#define AWSLC_REASON_LEN 96

// rc values.
#define AWSLC_OK 1
#define AWSLC_FAIL 0
#define AWSLC_VERIFY_FAIL (-1)  // well-formed input that does not verify or authenticate

typedef struct {
  int rc;              // AWSLC_OK, AWSLC_FAIL or AWSLC_VERIFY_FAIL
  int approved;        // service indicator verdict of a service shim; 0 in every passthrough shim
  uint32_t nerr;       // decoded entries in lib[], reason[], libstr[], reasonstr[] (<= AWSLC_MAX_ERR)
  int lib[AWSLC_MAX_ERR];           // ERR_GET_LIB of each entry, oldest first
  int reason[AWSLC_MAX_ERR];        // ERR_GET_REASON of each entry
  const char *libstr[AWSLC_MAX_ERR];     // ERR_lib_error_string: static strings (kLibraryNames, a literal)
  // ERR_reason_error_string, copied: for a system entry it is strerror's text, which may sit in a buffer
  // the next strerror call on this thread overwrites (crypto/err/err.c:417-421), so it is copied here, in
  // the drain, before any other call. "" when AWS-LC has no text.
  char reasonstr[AWSLC_MAX_ERR][AWSLC_REASON_LEN];
  int truncated;       // 1 when the queue held more than AWSLC_MAX_ERR entries
  size_t outlen;       // bytes written to the caller's output buffer
} awslc_res;

// awslc_drain moves every entry of this thread's error queue into res, decoding at most AWSLC_MAX_ERR of
// them, and leaves the queue empty. Called by AWSLC_END only.
void awslc_drain(awslc_res *res);

#define AWSLC_BEGIN(res)            \
  awslc_res res;                    \
  memset(&(res), 0, sizeof(res));   \
  ERR_clear_error()

#define AWSLC_END(res)  \
  awslc_drain(&(res));  \
  return (res)

#endif  // AWSLC_GO_SHIM_H
