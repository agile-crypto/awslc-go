//go:build cgo && !awslc_fips

// Package colink holds the tests that link ossl-go (OpenSSL 3.5) and awslc's prefixed static AWS-LC into
// one binary. Its C helper reaches AWS-LC through the same awslc-go.pc as package awslc; it is test support,
// not API: the binding's own keys and signatures arrive with their families.
package colink

/*
#cgo pkg-config: awslc-go
#include <string.h>
#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/service_indicator.h>

static const char *colink_version(void) { return awslc_version_string(); }

// colink_gen_sign generates a P-256 key, signs msg with ECDSA-SHA256 (DER signature) and exports the
// public key as SPKI DER, in one call. Returns 1 on success, 0 on failure.
static int colink_gen_sign(const uint8_t *msg, size_t msglen, uint8_t *spki, size_t *spkilen,
                           uint8_t *sig, size_t *siglen) {
  int ok = 0;
  EVP_PKEY *k = NULL;
  EVP_PKEY_CTX *kc = NULL;
  EVP_MD_CTX *md = NULL;
  CBB cbb;
  uint8_t *der = NULL;
  size_t derlen = 0;
  CBB_zero(&cbb);
  ERR_clear_error();
  kc = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  md = EVP_MD_CTX_new();
  if (kc == NULL || md == NULL || EVP_PKEY_keygen_init(kc) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc, NID_X9_62_prime256v1) != 1 ||
      EVP_PKEY_keygen(kc, &k) != 1) {
    goto out;
  }
  if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, k) != 1 ||
      EVP_DigestSign(md, sig, siglen, msg, msglen) != 1) {
    goto out;
  }
  if (!CBB_init(&cbb, 128) || !EVP_marshal_public_key(&cbb, k) ||
      !CBB_finish(&cbb, &der, &derlen) || derlen > *spkilen) {
    goto out;
  }
  memcpy(spki, der, derlen);
  *spkilen = derlen;
  ok = 1;
out:
  OPENSSL_free(der);
  CBB_cleanup(&cbb);
  EVP_MD_CTX_free(md);
  EVP_PKEY_CTX_free(kc);
  EVP_PKEY_free(k);
  ERR_clear_error();
  return ok;
}

// colink_verify verifies an ECDSA-SHA256 DER signature under an SPKI DER key.
// Returns 1 valid, 0 invalid, -1 when the key does not parse.
static int colink_verify(const uint8_t *spki, size_t spkilen, const uint8_t *msg, size_t msglen,
                         const uint8_t *sig, size_t siglen) {
  CBS cbs;
  EVP_MD_CTX *md = NULL;
  EVP_PKEY *k = NULL;
  int r = -1;
  ERR_clear_error();
  CBS_init(&cbs, spki, spkilen);
  k = EVP_parse_public_key(&cbs);
  if (k == NULL || CBS_len(&cbs) != 0) {
    goto out;
  }
  md = EVP_MD_CTX_new();
  if (md == NULL || EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, k) != 1) {
    goto out;
  }
  r = EVP_DigestVerify(md, sig, siglen, msg, msglen) == 1 ? 1 : 0;
out:
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(k);
  ERR_clear_error();
  return r;
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Version is AWS-LC's awslc_version_string().
func Version() string { return C.GoString(C.colink_version()) }

// ptr returns a pointer to b's first byte, or nil for an empty slice.
func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// GenerateAndSign makes a fresh P-256 key in AWS-LC and returns its SPKI DER and an ECDSA-SHA256 DER
// signature over msg.
func GenerateAndSign(msg []byte) (spki, sig []byte, err error) {
	spki = make([]byte, 256)
	sig = make([]byte, 128)
	sl, gl := C.size_t(len(spki)), C.size_t(len(sig))
	if C.colink_gen_sign(ptr(msg), C.size_t(len(msg)), ptr(spki), &sl, ptr(sig), &gl) != 1 {
		return nil, nil, errors.New("colink: AWS-LC P-256 key generation or signing failed")
	}
	return spki[:sl], sig[:gl], nil
}

// Verify checks an ECDSA-SHA256 DER signature over msg under an SPKI DER key in AWS-LC. It returns an error
// only when the key does not parse.
func Verify(spki, msg, sig []byte) (bool, error) {
	switch C.colink_verify(ptr(spki), C.size_t(len(spki)), ptr(msg), C.size_t(len(msg)), ptr(sig), C.size_t(len(sig))) {
	case 1:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, errors.New("colink: AWS-LC could not parse the SPKI key")
	}
}
