//go:build cgo

package awslc

// Test hooks for the service indicator (E1-5 step 2, A17): the calling thread's counter, the two reads of
// the last bracket the thread ran, and two shims built on the same bracket macro as every service shim, which
// run a key parse before or inside the bracket (TestStrictBracketExcludesKeyParse). Nothing in the package's
// API calls them. In the default flavour the module's indicator stubs return 0 and 1 (every bracket moves by
// exactly 1); the FIPS-only tests that use these hooks do not run there.

/*
#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/service_indicator.h>
#include "shim.h"

static uint64_t awslc_test_counter(void) { return FIPS_service_indicator_before_call(); }
static void awslc_test_last_bracket(uint64_t *before, uint64_t *after) {
  *before = awslc_last_before;
  *after = awslc_last_after;
}

static const EVP_MD *awslc_test_md(int which) { return which == 1 ? EVP_md5() : EVP_sha256(); }

// awslc_test_parse_then_digest parses der as PKCS#8 before the bracket, as R11 says, then runs a one-shot
// digest (MD5: which 1, SHA-256: which 2) inside it, and reports the bracket's verdict and reads.
static awslc_res awslc_test_parse_then_digest(const uint8_t *der, size_t n, int which, uint64_t *before,
                                              uint64_t *after) {
  AWSLC_BEGIN(res);
  CBS cbs;
  CBS_init(&cbs, der, n);
  EVP_PKEY *k = EVP_parse_private_key(&cbs);
  uint8_t out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  int ok = 0;
  res.rc = AWSLC_FAIL;
  if (k == NULL) {
    goto out;
  }
  AWSLC_SERVICE_READS(res, ok, EVP_Digest("probe", 5, out, &len, awslc_test_md(which), NULL), *before, *after);
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
out:
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

// awslc_test_parse_in_bracket runs an EVP_parse_private_key of der inside a bracket: what no service shim may
// do. It reports the verdict, which must be not approved for an ML-DSA seed parse (it moves the counter by
// more than 1, F-56), and must not abort, as the module's own CALL_SERVICE_AND_CHECK_APPROVED would.
static awslc_res awslc_test_parse_in_bracket(const uint8_t *der, size_t n, uint64_t *before, uint64_t *after) {
  AWSLC_BEGIN(res);
  CBS cbs;
  CBS_init(&cbs, der, n);
  EVP_PKEY *k = NULL;
  AWSLC_SERVICE_READS(res, k, EVP_parse_private_key(&cbs), *before, *after);
  res.rc = k != NULL ? AWSLC_OK : AWSLC_FAIL;
  EVP_PKEY_free(k);
  AWSLC_END(res);
}
*/
import "C"

// The digests testParseThenDigestBracket runs inside its bracket.
const (
	testDigestMD5    = 1
	testDigestSHA256 = 2
)

// testIndicatorCounter reads the calling thread's indicator counter (FIPS_service_indicator_before_call).
// The caller locks the goroutine to its thread around every read it compares.
func testIndicatorCounter() uint64 { return uint64(C.awslc_test_counter()) }

// testLastBracket returns the two reads of the last bracket the calling thread ran.
func testLastBracket() (before, after uint64) {
	var b, a C.uint64_t
	C.awslc_test_last_bracket(&b, &a)
	return uint64(b), uint64(a)
}

// testParseThenDigestBracket parses der (PKCS#8) before a bracket and runs digest inside it.
func testParseThenDigestBracket(der []byte, digest int) (approved bool, before, after uint64, err error) {
	var b, a C.uint64_t
	res := C.awslc_test_parse_then_digest(cbytes(der), C.size_t(len(der)), C.int(digest), &b, &a)
	return res.approved != 0, uint64(b), uint64(a), resultError("testParseThenDigestBracket", &res)
}

// testParseInBracket parses der (PKCS#8) inside a bracket.
func testParseInBracket(der []byte) (approved bool, before, after uint64, err error) {
	var b, a C.uint64_t
	res := C.awslc_test_parse_in_bracket(cbytes(der), C.size_t(len(der)), &b, &a)
	return res.approved != 0, uint64(b), uint64(a), resultError("testParseInBracket", &res)
}
