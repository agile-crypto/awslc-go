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
// service call (AWSLC_SERVICE) and sets `approved` from the two reads; a `passthrough` shim reads no
// indicator and leaves `approved` 0. Each shim's class is in shimClass (context.go, D-12): digests, MACs,
// KDFs, random, key generation, AEAD seal and open, cipher, key wrap, signatures, OAEP, KEM and ECDH are
// service; parse, marshal, export, introspection, object setup, free, version and self-test are
// passthrough. Under RequireApproved, Go refuses and wipes a service result that is not approved (R11).
//
// Inputs are (pointer, length) pairs over Go memory that holds no Go pointers; outputs are caller-sized Go
// buffers, resliced in Go to res.outlen.
#ifndef AWSLC_GO_SHIM_H
#define AWSLC_GO_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/cipher.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/service_indicator.h>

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

// awslc_clear_vector_regs zeroes the vector registers a C call may leave changed (the caller-saved ones).
// AWS-LC's assembly (SHA, AES, ChaCha20) keeps secret material in them and does not clear them on return, and
// the next signal the thread takes writes every register into its signal frame on the signal stack, which is
// Go heap: a copy of a key or password that no wipe of a buffer reaches. Called by AWSLC_END, so every shim
// clears them before it returns.
void awslc_clear_vector_regs(void);

#define AWSLC_BEGIN(res)            \
  awslc_res res;                    \
  memset(&(res), 0, sizeof(res));   \
  ERR_clear_error()

#define AWSLC_END(res)          \
  awslc_drain(&(res));          \
  awslc_clear_vector_regs();    \
  return (res)

// AWSLC_SERVICE(res, lhs, call) is the indicator bracket of a service shim (R11, D-12): it reads the
// thread's counter immediately before and immediately after the one module call, assigns the call's result
// to lhs, and sets res.approved only when the counter moved by exactly 1. Nothing else may run between the
// two reads: no key parse or key construction, which move the counter themselves (F-56). It compares the
// two reads of this bracket only, never a read with a fixed value (F-66). The module's own
// CALL_SERVICE_AND_CHECK_APPROVED is never used: it asserts a move of exactly 1 and aborts a debug build.
//
// The call may be one expression over several module calls on one context (Init && Update && Final): the
// service, never a key parse or key construction. AWSLC_SERVICE_READS is the same bracket with its two reads
// kept in the caller's variables, for the tests that print them; every service shim uses AWSLC_SERVICE.
static inline int awslc_moved_by_one(uint64_t before, uint64_t after) { return after == before + 1; }

// awslc_last_before and awslc_last_after are the two reads of the last bracket this thread ran, for the tests
// that print a shim's own reads (TestStrictBracketExcludesKeyParse). They are written after the second read,
// so they are not inside any bracket, and nothing in the binding reads them.
extern _Thread_local uint64_t awslc_last_before, awslc_last_after;

#define AWSLC_SERVICE_READS(res, lhs, call, before, after)      \
  do {                                                          \
    (before) = FIPS_service_indicator_before_call();            \
    (lhs) = (call);                                             \
    (after) = FIPS_service_indicator_after_call();              \
    (res).approved = awslc_moved_by_one((before), (after));     \
    awslc_last_before = (before);                               \
    awslc_last_after = (after);                                 \
  } while (0)

#define AWSLC_SERVICE(res, lhs, call)                                         \
  do {                                                                        \
    uint64_t awslc_before_, awslc_after_;                                     \
    AWSLC_SERVICE_READS(res, lhs, call, awslc_before_, awslc_after_);         \
  } while (0)

// ---- The arena's destructor table (arena.go) ----

// Kinds of C allocation an arena owns. Each kind has one destructor in awslc_arena_free.
enum {
  AWSLC_OWN_BYTES = 1,    // OPENSSL_malloc'd copy of public bytes: OPENSSL_free
  AWSLC_OWN_SECRET = 2,   // OPENSSL_malloc'd copy of a secret: OPENSSL_cleanse, then OPENSSL_free
  AWSLC_OWN_BN = 3,       // BIGNUM: BN_clear_free
  AWSLC_OWN_PKEY = 4,     // EVP_PKEY: EVP_PKEY_free
  AWSLC_OWN_ECSIG = 5,    // ECDSA_SIG: ECDSA_SIG_free
  AWSLC_OWN_ECKEY = 6,    // EC_KEY: EC_KEY_free
  AWSLC_OWN_OSSLBUF = 7,  // library output that may hold a secret (CBB_finish): OPENSSL_cleanse, OPENSSL_free
};

// awslc_arena_copy returns an OPENSSL_malloc'd copy of n bytes at p (n may be 0) followed by a NUL byte;
// NULL when out of memory. It copies a byte at a time, never through vector registers (shim.c says why).
uint8_t *awslc_arena_copy(const uint8_t *p, size_t n);

// awslc_arena_bn returns BN_bin2bn of the n big-endian bytes at p; NULL on failure.
void *awslc_arena_bn(const uint8_t *p, size_t n);

// awslc_arena_free releases n arena items, last first, each with its kind's destructor. ptrs, kinds and
// lens are Go memory that holds only C pointers and integers.
void awslc_arena_free(void *const *ptrs, const int *kinds, const size_t *lens, size_t n);

// awslc_arena_set_free_hook installs a function that awslc_arena_free calls for each item just before its
// destructor (after any wipe). Tests only; NULL removes it.
void awslc_arena_set_free_hook(void (*hook)(void *p, int kind, size_t len));

// ---- SecureBuffer's allocator (secure.go) ----

// awslc_secure_alloc maps a guard page, ceil(n / page) data pages and a guard page, locks the data pages
// and excludes them from core dumps (and from a forked child where the kernel supports it). On success it
// sets *data to the first data byte and returns rc AWSLC_OK. On failure nothing stays mapped, rc is
// AWSLC_FAIL and *errnum is the errno of the call that failed, or -1 where SecureBuffer is not available.
awslc_res awslc_secure_alloc(size_t n, uint8_t **data, int *errnum);

// awslc_secure_free wipes the n-byte buffer at data, unlocks it and unmaps it with its guard pages. With
// keep set (tests only) it wipes and unlocks but leaves the mapping in place; awslc_secure_unmap then
// releases it.
void awslc_secure_free(uint8_t *data, size_t n, int keep);
void awslc_secure_unmap(uint8_t *data, size_t n);

// awslc_cleanse is OPENSSL_cleanse: a wipe the compiler does not remove (Zero).
void awslc_cleanse(void *p, size_t n);

// ---- Version, FIPS status and self-test (version.go): passthrough, no indicator ----

const char *awslc_runtime_version(void);  // awslc_version_string() of the linked library
const char *awslc_build_version(void);    // AWSLC_VERSION_STRING of the headers compiled against
int awslc_fips_mode(void);                // FIPS_mode()
awslc_res awslc_self_test(void);          // BORINGSSL_self_test()

// ---- Names (names.go): one switch from the closed Go enums to AWS-LC's static objects ----

// Kinds of name; the ids within a kind are the Go constants' values.
enum {
  AWSLC_NAME_DIGEST = 1,
  AWSLC_NAME_CIPHER = 2,
  AWSLC_NAME_MAC = 3,
  AWSLC_NAME_KEY = 4,
  AWSLC_NAME_CURVE = 5,
};

// awslc_name_info resolves (kind, id): its NID, a size (digest output bytes, cipher key bytes, curve bits,
// otherwise 0) and OBJ_nid2sn of the NID. Digests, ciphers with an EVP_CIPHER or EVP_AEAD and curves are
// read from AWS-LC's static getters. Returns 1 when the id is known, 0 otherwise.
int awslc_name_info(int kind, int id, int *nid, int *size, const char **sn);

// Getters the families use with the same ids; NULL for an id without that kind of object.
const EVP_MD *awslc_digest(int id);
const EVP_CIPHER *awslc_cipher(int id);
const EVP_AEAD *awslc_aead(int id);

// ---- Keys (key.go, encode.go) ----

// awslc_key_info is what Go keeps about a key, read in the shim that made it. alg and curve are the values of
// the Go KeyAlgorithm and Curve constants; alg is 0 for a key type the binding has no constant for.
typedef struct {
  int alg;
  int curve;      // EC only
  int bits;       // EVP_PKEY_bits; for ML-KEM the parameter set's number (512, 768, 1024)
  int size;       // EVP_PKEY_size: the largest signature; for ML-KEM the ciphertext length
  int priv;       // 1 when the key holds private material
} awslc_key_info;

// awslc_pctx is an EVP_PKEY_CTX with the key type it was created for. AWS-LC has no public getter for a
// ctx's key type, and its typed PQ setters do not check it (F-08), so every key-type ctx is made by
// awslc_pctx_new_id or awslc_pctx_new_key, which record it, and the setter below checks it (R18).
typedef struct {
  EVP_PKEY_CTX *ctx;
  int id;  // the EVP_PKEY_* type the ctx was created for
} awslc_pctx;

int awslc_pctx_new_id(awslc_pctx *p, int id);
int awslc_pctx_new_key(awslc_pctx *p, EVP_PKEY *key);
void awslc_pctx_free(awslc_pctx *p);

// awslc_pctx_pqdsa_set_params calls EVP_PKEY_CTX_pqdsa_set_params only when p was created for
// EVP_PKEY_PQDSA; for any other type it pushes EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE, returns 0 and
// leaves the ctx unchanged (R18).
int awslc_pctx_pqdsa_set_params(awslc_pctx *p, int nid);

// awslc_pctx_kem_set_params calls EVP_PKEY_CTX_kem_set_params only when p was created for EVP_PKEY_KEM; for
// any other type it pushes EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE, returns 0 and leaves the ctx
// unchanged (R18: AWS-LC's setter writes the KEM into ctx->data whatever the ctx's type, F-08).
int awslc_pctx_kem_set_params(awslc_pctx *p, int nid);

// awslc_key_generate generates a key of the Go KeyAlgorithm alg (with the Go Curve curve for EC, rsabits
// for RSA). Class service: the bracket holds EVP_PKEY_keygen only.
awslc_res awslc_key_generate(int alg, int curve, int rsabits, EVP_PKEY **out, awslc_key_info *info);

// Parsers, class passthrough. Each reads the n bytes at p in place (a CBS over the caller's memory, no
// copy), rejects trailing bytes, and refuses a key type or size the binding does not serve (info->alg says
// which type it was). On failure *out is NULL.
awslc_res awslc_parse_pkcs8(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info);
awslc_res awslc_parse_sec1(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info);
awslc_res awslc_parse_spki(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info);
awslc_res awslc_parse_raw_private(int alg, const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info);
awslc_res awslc_parse_raw_public(int alg, const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info);

// awslc_key_public returns a new public-only key with key's public half (SPKI round trip, in this call).
awslc_res awslc_key_public(const EVP_PKEY *key, EVP_PKEY **out, awslc_key_info *info);

// Marshallers, class passthrough. On success *out is CBB_finish's buffer (OPENSSL_malloc'd, res.outlen
// bytes), which the caller owns: Go hands it to its arena, as SECRET for private keys.
awslc_res awslc_marshal_pkcs8(const EVP_PKEY *key, uint8_t **out);
awslc_res awslc_marshal_sec1(const EVP_PKEY *key, uint8_t **out);
awslc_res awslc_marshal_spki(const EVP_PKEY *key, uint8_t **out);

// Raw export, class passthrough: into the caller's cap-byte buffer, res.outlen bytes.
awslc_res awslc_raw_private(const EVP_PKEY *key, uint8_t *out, size_t cap);
awslc_res awslc_raw_public(const EVP_PKEY *key, uint8_t *out, size_t cap);

// awslc_key_free is EVP_PKEY_free (Close and the AddCleanup net).
void awslc_key_free(EVP_PKEY *key);

// ---- Signatures (sign.go) ----

// awslc_sign_opts is a SignOptions checked in Go (checkSignOptions): every field applies to the key type.
typedef struct {
  int digest;       // Go DigestName id; 0 for key types that hash internally (Ed25519, ML-DSA)
  int pss;          // RSA: 1 for RSASSA-PSS, 0 for PKCS#1 v1.5
  int saltlen;      // RSA-PSS: RSA_PSS_SALTLEN_DIGEST or an exact byte count (never RSA_PSS_SALTLEN_AUTO)
  int mgf1;         // RSA-PSS: Go DigestName id of the MGF1 digest
  int p1363;        // EC: the signature is r||s, each coord bytes
  int coord;        // EC: the curve order's byte length
  int prehash;      // Ed25519: Ed25519ph
  const uint8_t *context;  // Ed25519ph and ML-DSA: the signing context; NULL for none
  size_t context_len;
} awslc_sign_opts;

// Message signing, class service: EVP_DigestSign / EVP_DigestVerify over msg, for every key type (ML-DSA
// included, R27). Ed25519ph signs SHA-512(msg) through an EVP_PKEY_ED25519PH key built from key before the
// bracket (F-56). The bracket holds the one EVP_DigestSign or EVP_DigestVerify call. Sign writes into out (cap
// bytes; res.outlen); a signature that does not verify is rc AWSLC_VERIFY_FAIL.
awslc_res awslc_sign(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *msg, size_t n, uint8_t *out,
                     size_t cap);
awslc_res awslc_verify(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *msg, size_t n,
                       const uint8_t *sig, size_t siglen);

// Digest signing, class service: the only shims that call EVP_PKEY_sign or EVP_PKEY_verify. Before the call
// each checks, in C, that the key's EVP_PKEY_id is RSA, RSA-PSS, EC or EVP_PKEY_ED25519PH, and returns an
// error with no output for any other key (R27). An Ed25519 key with o->prehash is turned into an
// EVP_PKEY_ED25519PH key first, before the bracket (F-56); a pure Ed25519 or ML-DSA key never reaches either
// call.
awslc_res awslc_sign_digest(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *dg, size_t n, uint8_t *out,
                            size_t cap);
awslc_res awslc_verify_digest(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *dg, size_t n,
                              const uint8_t *sig, size_t siglen);

// ---- Streaming Signer and Verifier (signer.go) ----

// awslc_stream_new makes an EVP_MD_CTX for EVP_DigestSignUpdate/Final (verify = 0) or
// EVP_DigestVerifyUpdate/Final (verify = 1) with key and the options, and takes its own reference on key
// (*owned), released by awslc_stream_free, so the stream outlives a Close of the Key. RSA and EC keys only.
// Class passthrough (object setup).
awslc_res awslc_stream_new(EVP_PKEY *key, const awslc_sign_opts *o, int verify, EVP_MD_CTX **out, EVP_PKEY **owned);

// awslc_stream_update feeds n bytes. Class passthrough: hashing the message is not the signature service.
awslc_res awslc_stream_update(EVP_MD_CTX *md, int verify, const uint8_t *p, size_t n);

// The finals, class service: the bracket holds EVP_DigestSignFinal or EVP_DigestVerifyFinal only.
awslc_res awslc_stream_sign_final(EVP_MD_CTX *md, const awslc_sign_opts *o, uint8_t *out, size_t cap);
awslc_res awslc_stream_verify_final(EVP_MD_CTX *md, const awslc_sign_opts *o, const uint8_t *sig, size_t siglen);

// awslc_stream_free frees the context and drops the stream's reference on the key.
void awslc_stream_free(EVP_MD_CTX *md, EVP_PKEY *owned);

// ---- Digests (digest.go) ----
//
// A Hash owns one EVP_MD_CTX (awslc_hash_new, awslc_hash_free). Sum and SumXOF finalise a copy of it made on
// the stack, so the Hash's own state never changes, and wipe the copy before they return. The one-shot
// digests keep their whole context on the stack and wipe it before they return.

// awslc_hash_new allocates an EVP_MD_CTX for digest id and starts it. On success *out is the context and
// *size, *block are EVP_MD_size and EVP_MD_block_size (size 0 for an XOF).
awslc_res awslc_hash_new(int id, EVP_MD_CTX **out, size_t *size, size_t *block);

// awslc_hash_update hashes n bytes at p (n may be 0, p then NULL).
awslc_res awslc_hash_update(EVP_MD_CTX *ctx, const uint8_t *p, size_t n);

// awslc_hash_sum writes the digest of the state in ctx to out (cap bytes, at least EVP_MAX_MD_SIZE) and sets
// outlen. ctx is not changed.
awslc_res awslc_hash_sum(const EVP_MD_CTX *ctx, uint8_t *out, size_t cap);

// awslc_hash_xof writes n bytes of XOF output for the state in ctx to out and sets outlen. ctx is not
// changed.
awslc_res awslc_hash_xof(const EVP_MD_CTX *ctx, uint8_t *out, size_t n);

// awslc_hash_reset wipes the state in ctx and starts it again for digest id.
awslc_res awslc_hash_reset(EVP_MD_CTX *ctx, int id);

// awslc_hash_free wipes the digest state in ctx and frees it. NULL is a no-op.
void awslc_hash_free(EVP_MD_CTX *ctx);

// awslc_digest_oneshot writes digest id of the n bytes at p to out (cap bytes, at least EVP_MAX_MD_SIZE) and
// sets outlen.
awslc_res awslc_digest_oneshot(int id, const uint8_t *p, size_t n, uint8_t *out, size_t cap);

// awslc_digest_xof_oneshot writes outn bytes of XOF id over the n bytes at p to out and sets outlen.
awslc_res awslc_digest_xof_oneshot(int id, const uint8_t *p, size_t n, uint8_t *out, size_t outn);

// ---- MACs (mac.go) ----
//
// A MAC owns one HMAC_CTX or CMAC_CTX, keyed once in awslc_mac_new; Go keeps no copy of the key. Sum
// finalises a copy, so the state does not change, and wipes the copy. Reset restarts the message under the
// same key: HMAC_Init_ex(ctx, NULL, 0, NULL, NULL) for HMAC, CMAC_Reset for CMAC.

// Kinds of MAC context: the MACName values of names.go.
enum { AWSLC_MAC_HMAC = 1, AWSLC_MAC_CMAC = 2 };

// awslc_mac_new keys a MAC of kind over alg (a digest id for HMAC, a cipher id of AES-*-CBC for CMAC) with
// the keylen bytes at key. On success *out is the context and *size, *block its output and block sizes.
awslc_res awslc_mac_new(int kind, int alg, const uint8_t *key, size_t keylen, void **out, size_t *size,
                        size_t *block);

// awslc_mac_update adds n bytes at p to the message.
awslc_res awslc_mac_update(int kind, void *ctx, const uint8_t *p, size_t n);

// awslc_mac_sum writes the MAC of the message so far to out (cap bytes, at least EVP_MAX_MD_SIZE) and sets
// outlen. ctx is not changed.
awslc_res awslc_mac_sum(int kind, const void *ctx, uint8_t *out, size_t cap);

// awslc_mac_reset starts a new message under the same key.
awslc_res awslc_mac_reset(int kind, void *ctx);

// awslc_mac_free wipes the context, its key schedule included, and frees it. NULL is a no-op.
void awslc_mac_free(int kind, void *ctx);

// ---- KDFs (kdf.go) ----
//
// Each KDF is one call over the caller's Go memory: every input, the secret included, is a (ptr, len)
// argument, and the output is written into the caller's n-byte buffer. Nothing is copied into C memory the
// shim allocates, so no KDF leaves a C copy of its secret. On failure the output buffer is wiped.

awslc_res awslc_hkdf(int md, const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len, uint8_t *out, size_t n);
awslc_res awslc_hkdf_expand(int md, const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
                            uint8_t *out, size_t n);
awslc_res awslc_pbkdf2(int md, const uint8_t *password, size_t password_len, const uint8_t *salt,
                       size_t salt_len, uint32_t iterations, uint8_t *out, size_t n);
awslc_res awslc_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                       uint64_t N, uint64_t r, uint64_t p, size_t max_mem, uint8_t *out, size_t n);
awslc_res awslc_sskdf_digest(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                             size_t info_len, uint8_t *out, size_t n);
awslc_res awslc_sskdf_hmac(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                           size_t info_len, const uint8_t *salt, size_t salt_len, uint8_t *out, size_t n);
awslc_res awslc_kbkdf_ctr_hmac(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                               size_t info_len, uint8_t *out, size_t n);

// ---- AEAD, Cipher, KeyWrap (aead.go, cipher.go, keywrap.go) ----
//
// AES-GCM and ChaCha20-Poly1305 run on an EVP_AEAD_CTX that the caller allocates (aead.go puts it in a
// SecureBuffer, D-6) and awslc_aead_init initialises in place. One context serves concurrent Seal and Open
// (aead.h's list includes these AEADs; TestAEADConcurrentSealOpen, F-09).
//
// AES-CCM (an EVP_CIPHER in AWS-LC, F-18), AES-CBC and AES-CTR keep a keyed template EVP_CIPHER_CTX; each
// operation copies it onto the stack, sets the nonce or IV, runs, and wipes the copy, so concurrent
// operations share nothing mutable. A template or copy is wiped by keying it again with zeros, which
// overwrites its key schedule in place, before AWS-LC frees it.
//
// Every decryption writes into the caller's buffer and wipes it on failure; a failure to authenticate or to
// unpad is AWSLC_VERIFY_FAIL.

awslc_res awslc_aead_init(EVP_AEAD_CTX *ctx, int id, const uint8_t *key, size_t keylen, size_t taglen);
// awslc_aead_init_randnonce initialises ctx for EVP_aead_aes_128_gcm_randnonce (id AES128GCM) or
// EVP_aead_aes_256_gcm_randnonce (id AES256GCM), the module-generated-IV AES-GCM the FIPS module approves
// for sealing (F-10, Q-3); AWS-LC has no 192-bit one (F-53). Seal (awslc_aead_seal with no nonce) writes
// ciphertext || 16-byte tag || 12-byte nonce; Open takes the same and no nonce.
awslc_res awslc_aead_init_randnonce(EVP_AEAD_CTX *ctx, int id, const uint8_t *key, size_t keylen);
void awslc_aead_cleanup(EVP_AEAD_CTX *ctx);
awslc_res awslc_aead_seal(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t cap, const uint8_t *nonce, size_t nlen,
                          const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen);
awslc_res awslc_aead_open(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t cap, const uint8_t *nonce, size_t nlen,
                          const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen);

// awslc_ccm_new returns a template keyed for AES-CCM cipher id. awslc_cipher_ctx_free wipes and frees it.
awslc_res awslc_ccm_new(int id, const uint8_t *key, size_t keylen, EVP_CIPHER_CTX **out);
// awslc_ccm_seal writes inlen bytes of ciphertext and then the taglen-byte tag to out.
awslc_res awslc_ccm_seal(const EVP_CIPHER_CTX *t, size_t taglen, const uint8_t *nonce, size_t nlen,
                         const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen, uint8_t *out);
// awslc_ccm_open checks tag (taglen bytes) and writes inlen bytes of plaintext to out.
awslc_res awslc_ccm_open(const EVP_CIPHER_CTX *t, size_t taglen, const uint8_t *nonce, size_t nlen,
                         const uint8_t *in, size_t inlen, const uint8_t *tag, const uint8_t *ad, size_t adlen,
                         uint8_t *out);

// awslc_cipher_new returns the templates of AES-CBC or AES-CTR cipher id: *enc for encryption and, for CBC,
// whose decryption key schedule differs, *dec for decryption (NULL for CTR). nopad turns PKCS#7 padding off.
awslc_res awslc_cipher_new(int id, const uint8_t *key, size_t keylen, int nopad, EVP_CIPHER_CTX **enc,
                           EVP_CIPHER_CTX **dec);
// awslc_cipher_run encrypts or decrypts inlen bytes under template t and the 16-byte iv into out (inlen plus
// a block of room when encrypting with padding, inlen when decrypting).
awslc_res awslc_cipher_run(const EVP_CIPHER_CTX *t, int decrypt, const uint8_t *iv, const uint8_t *in,
                           size_t inlen, uint8_t *out);
// awslc_cipher_ctx_free wipes the key schedule of a template and frees it. NULL is a no-op.
void awslc_cipher_ctx_free(EVP_CIPHER_CTX *t);

// awslc_keywrap_size is the bytes awslc_keywrap_init needs: an encryption and a decryption AES_KEY, each
// 16-byte aligned.
size_t awslc_keywrap_size(void);
// awslc_keywrap_init sets both key schedules of the KEK into ks (awslc_keywrap_size bytes, 16-byte aligned).
awslc_res awslc_keywrap_init(uint8_t *ks, const uint8_t *kek, size_t keklen);
// awslc_keywrap_run wraps or unwraps inlen bytes (RFC 3394, or RFC 5649 when padded) into out (cap bytes).
awslc_res awslc_keywrap_run(const uint8_t *ks, int padded, int wrap, const uint8_t *in, size_t inlen, uint8_t *out,
                            size_t cap);

// ---- RSA-OAEP, KEM, key agreement (asym.go) ----
//
// Each is class service: the bracket holds the one EVP_PKEY_encrypt, EVP_PKEY_decrypt, EVP_PKEY_encapsulate,
// EVP_PKEY_decapsulate or EVP_PKEY_derive call, and the ctx setup runs before it. Options, key types, the peer
// and every length were checked in Go (R13). Secrets are written straight into the caller's buffer (Go memory
// or a SecureBuffer), never into C memory, and the buffer is wiped on failure.

// awslc_oaep encrypts (decrypt = 0) or decrypts inlen bytes at in with RSA-OAEP under digest md and MGF1
// digest mgf1 (Go DigestName ids) into out (cap bytes, the modulus size); res.outlen is the output length.
// label (label_len bytes) is NULL for none, or an arena buffer that EVP_PKEY_CTX_set0_rsa_oaep_label takes
// over: *label_taken is 1 exactly when it did, and the caller then disowns it (R3). A decryption that fails
// is AWSLC_VERIFY_FAIL with no entries and out wiped (R15).
awslc_res awslc_oaep(EVP_PKEY *key, int decrypt, int md, int mgf1, uint8_t *label, size_t label_len,
                     int *label_taken, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap);

// awslc_kem_encapsulate writes a ciphertext to ct (ctcap bytes; res.outlen) and its shared secret to ss
// (sscap bytes; *sslen) under the public half of key. On failure both buffers are wiped.
awslc_res awslc_kem_encapsulate(EVP_PKEY *key, uint8_t *ct, size_t ctcap, uint8_t *ss, size_t sscap,
                                size_t *sslen);

// awslc_kem_decapsulate writes the shared secret of the ctlen-byte ciphertext ct to ss (sscap bytes;
// res.outlen) and zeroes ss past the secret. A corrupted ciphertext is not an error (FIPS 203 implicit
// rejection). On failure ss is wiped.
awslc_res awslc_kem_decapsulate(EVP_PKEY *key, const uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sscap);

// awslc_derive writes the ECDH or X25519 shared secret of key and peer to out (cap bytes; res.outlen).
// EVP_PKEY_derive_set_peer checks that the peer's type and curve match; Go has checked it already. On failure
// out is wiped.
awslc_res awslc_derive(EVP_PKEY *key, EVP_PKEY *peer, uint8_t *out, size_t cap);

// ---- Secure export (export.go) ----
//
// Key bytes go into the caller's buffer (a SecureBuffer's memory) or out wrapped, never through a C buffer the
// caller does not own: the private-key DER is built in a fixed buffer on the shim's stack, which is wiped
// before the shim returns.

// awslc_rand_into fills the n bytes at out with RAND_bytes. Class service (random).
awslc_res awslc_rand_into(uint8_t *out, size_t n);

// awslc_marshal_pkcs8_into writes the bytes awslc_marshal_pkcs8 makes for key into out (cap bytes), zeroes
// out past them, and sets res.outlen. A DER longer than cap is an error and nothing is written. Class
// passthrough.
awslc_res awslc_marshal_pkcs8_into(const EVP_PKEY *key, uint8_t *out, size_t cap);

// awslc_marshal_pkcs8_wrapped wraps the PKCS#8 of key with RFC 5649 under the key schedules ks
// (awslc_keywrap_init's) into out (cap bytes, at least the DER rounded up to 8 bytes plus 8) and sets
// res.outlen. Class service: its bracket holds the key wrap only, with the marshal before it (D-12).
awslc_res awslc_marshal_pkcs8_wrapped(const EVP_PKEY *key, const uint8_t *ks, uint8_t *out, size_t cap);

// AWSLC_MARSHAL_CAP is the largest PKCS#8 the marshallers make: more than RSA-16384 (about 9.4 KiB) and
// ML-DSA-87 (4962 bytes).
#define AWSLC_MARSHAL_CAP 12288

#endif  // AWSLC_GO_SHIM_H
