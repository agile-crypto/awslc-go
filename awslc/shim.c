//go:build cgo

// shim.c: the C shims of package awslc. See shim.h for the contract every shim follows.

#include "shim.h"

#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/cmac.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/obj.h>
#include <openssl/service_indicator.h>

#if defined(__linux__)
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>
#endif
#include <stdio.h>

_Thread_local uint64_t awslc_last_before, awslc_last_after;

void awslc_drain(awslc_res *res) {
  uint32_t packed;
  res->nerr = 0;
  res->truncated = 0;
  while ((packed = ERR_get_error()) != 0) {
    if (res->nerr == AWSLC_MAX_ERR) {
      res->truncated = 1;
      continue;  // keep draining: nothing may be left for the next call on this thread
    }
    uint32_t i = res->nerr++;
    res->lib[i] = ERR_GET_LIB(packed);
    res->reason[i] = ERR_GET_REASON(packed);
    res->libstr[i] = ERR_lib_error_string(packed);
    // Copied at once: a system entry's text is strerror's, which the next strerror call may overwrite.
    const char *r = ERR_reason_error_string(packed);
    snprintf(res->reasonstr[i], AWSLC_REASON_LEN, "%s", r != NULL ? r : "");
  }
}

// awslc_clear_vector_regs (shim.h, called by AWSLC_END) zeroes every vector register a C call may leave
// changed. AWS-LC's assembly (ChaCha20, AES, SHA) keeps key material in them and does not clear them on
// return, and the next signal the thread takes writes every register into its signal frame, on the thread's
// signal stack, which is Go heap: a copy of the key that no wipe of a buffer reaches (the mechanism of
// awslc-go#14 review F32, there for memcpy). Only caller-saved state is cleared, so the ABI holds: x86-64 has
// no callee-saved vector registers; on arm64 the low halves of v8-v15 are callee-saved, so only their high
// halves are cleared.
#if defined(__x86_64__)
__attribute__((noinline, target("avx512f"))) static void clear_zmm(void) {
  __asm__ volatile(
      "vpxord %%zmm0, %%zmm0, %%zmm0\n\tvpxord %%zmm1, %%zmm1, %%zmm1\n\tvpxord %%zmm2, %%zmm2, %%zmm2\n\t"
      "vpxord %%zmm3, %%zmm3, %%zmm3\n\tvpxord %%zmm4, %%zmm4, %%zmm4\n\tvpxord %%zmm5, %%zmm5, %%zmm5\n\t"
      "vpxord %%zmm6, %%zmm6, %%zmm6\n\tvpxord %%zmm7, %%zmm7, %%zmm7\n\tvpxord %%zmm8, %%zmm8, %%zmm8\n\t"
      "vpxord %%zmm9, %%zmm9, %%zmm9\n\tvpxord %%zmm10, %%zmm10, %%zmm10\n\tvpxord %%zmm11, %%zmm11, %%zmm11\n\t"
      "vpxord %%zmm12, %%zmm12, %%zmm12\n\tvpxord %%zmm13, %%zmm13, %%zmm13\n\tvpxord %%zmm14, %%zmm14, %%zmm14\n\t"
      "vpxord %%zmm15, %%zmm15, %%zmm15\n\tvpxord %%zmm16, %%zmm16, %%zmm16\n\tvpxord %%zmm17, %%zmm17, %%zmm17\n\t"
      "vpxord %%zmm18, %%zmm18, %%zmm18\n\tvpxord %%zmm19, %%zmm19, %%zmm19\n\tvpxord %%zmm20, %%zmm20, %%zmm20\n\t"
      "vpxord %%zmm21, %%zmm21, %%zmm21\n\tvpxord %%zmm22, %%zmm22, %%zmm22\n\tvpxord %%zmm23, %%zmm23, %%zmm23\n\t"
      "vpxord %%zmm24, %%zmm24, %%zmm24\n\tvpxord %%zmm25, %%zmm25, %%zmm25\n\tvpxord %%zmm26, %%zmm26, %%zmm26\n\t"
      "vpxord %%zmm27, %%zmm27, %%zmm27\n\tvpxord %%zmm28, %%zmm28, %%zmm28\n\tvpxord %%zmm29, %%zmm29, %%zmm29\n\t"
      "vpxord %%zmm30, %%zmm30, %%zmm30\n\tvpxord %%zmm31, %%zmm31, %%zmm31\n\tvzeroupper\n\t"
      ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
      "xmm12", "xmm13", "xmm14", "xmm15", "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
      "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31");
}
__attribute__((noinline, target("avx"))) static void clear_ymm(void) { __asm__ volatile("vzeroall" ::: "xmm0",
    "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13",
    "xmm14", "xmm15"); }
__attribute__((noinline)) static void clear_xmm(void) {
  __asm__ volatile(
      "pxor %%xmm0, %%xmm0\n\tpxor %%xmm1, %%xmm1\n\tpxor %%xmm2, %%xmm2\n\tpxor %%xmm3, %%xmm3\n\t"
      "pxor %%xmm4, %%xmm4\n\tpxor %%xmm5, %%xmm5\n\tpxor %%xmm6, %%xmm6\n\tpxor %%xmm7, %%xmm7\n\t"
      "pxor %%xmm8, %%xmm8\n\tpxor %%xmm9, %%xmm9\n\tpxor %%xmm10, %%xmm10\n\tpxor %%xmm11, %%xmm11\n\t"
      "pxor %%xmm12, %%xmm12\n\tpxor %%xmm13, %%xmm13\n\tpxor %%xmm14, %%xmm14\n\tpxor %%xmm15, %%xmm15\n\t"
      ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
      "xmm12", "xmm13", "xmm14", "xmm15");
}
void awslc_clear_vector_regs(void) {
  if (__builtin_cpu_supports("avx512f")) {
    clear_zmm();
  } else if (__builtin_cpu_supports("avx")) {
    clear_ymm();
  } else {
    clear_xmm();
  }
}
#elif defined(__aarch64__)
__attribute__((noinline)) void awslc_clear_vector_regs(void) {
  __asm__ volatile(
      "movi v0.16b, #0\n\tmovi v1.16b, #0\n\tmovi v2.16b, #0\n\tmovi v3.16b, #0\n\t"
      "movi v4.16b, #0\n\tmovi v5.16b, #0\n\tmovi v6.16b, #0\n\tmovi v7.16b, #0\n\t"
      "mov v8.d[1], xzr\n\tmov v9.d[1], xzr\n\tmov v10.d[1], xzr\n\tmov v11.d[1], xzr\n\t"
      "mov v12.d[1], xzr\n\tmov v13.d[1], xzr\n\tmov v14.d[1], xzr\n\tmov v15.d[1], xzr\n\t"
      "movi v16.16b, #0\n\tmovi v17.16b, #0\n\tmovi v18.16b, #0\n\tmovi v19.16b, #0\n\t"
      "movi v20.16b, #0\n\tmovi v21.16b, #0\n\tmovi v22.16b, #0\n\tmovi v23.16b, #0\n\t"
      "movi v24.16b, #0\n\tmovi v25.16b, #0\n\tmovi v26.16b, #0\n\tmovi v27.16b, #0\n\t"
      "movi v28.16b, #0\n\tmovi v29.16b, #0\n\tmovi v30.16b, #0\n\tmovi v31.16b, #0\n\t"
      ::: "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19", "v20", "v21", "v22",
      "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "memory");
}
#else
void awslc_clear_vector_regs(void) {}
#endif

// ---- Arena ----

static void (*arena_free_hook)(void *p, int kind, size_t len);

void awslc_arena_set_free_hook(void (*hook)(void *p, int kind, size_t len)) { arena_free_hook = hook; }

uint8_t *awslc_arena_copy(const uint8_t *p, size_t n) {
  // One spare byte, so that a zero-length copy is still a distinct allocation and a C string has its NUL.
  uint8_t *q = OPENSSL_malloc(n + 1);
  if (q == NULL) {
    return NULL;
  }
  // A byte loop through volatile pointers, not memcpy: glibc's vector memcpy leaves the last bytes it
  // copied in a vector register (ymm16/ymm17 on AVX-512 CPUs, which vzeroupper does not clear), and the
  // kernel writes every register into the signal frame of the next signal that thread takes, on its signal
  // stack: a copy of a secret that no wipe of the buffer reaches (awslc-go#14 review F32). A byte at a time
  // through a general register leaves at most one byte of it.
  const volatile uint8_t *s = p;
  volatile uint8_t *d = q;
  for (size_t i = 0; i < n; i++) {
    d[i] = s[i];
  }
  q[n] = 0;
  return q;
}

void *awslc_arena_bn(const uint8_t *p, size_t n) { return BN_bin2bn(p, n, NULL); }

void awslc_arena_free(void *const *ptrs, const int *kinds, const size_t *lens, size_t n) {
  for (size_t i = n; i-- > 0;) {
    void *p = ptrs[i];
    if (p == NULL) {
      continue;
    }
    switch (kinds[i]) {
      case AWSLC_OWN_SECRET:
      case AWSLC_OWN_OSSLBUF:
        OPENSSL_cleanse(p, lens[i]);
        break;
      default:
        break;
    }
    if (arena_free_hook != NULL) {
      arena_free_hook(p, kinds[i], lens[i]);
    }
    switch (kinds[i]) {
      case AWSLC_OWN_BYTES:
      case AWSLC_OWN_SECRET:
      case AWSLC_OWN_OSSLBUF:
        OPENSSL_free(p);
        break;
      case AWSLC_OWN_BN:
        BN_clear_free((BIGNUM *)p);
        break;
      case AWSLC_OWN_PKEY:
        EVP_PKEY_free((EVP_PKEY *)p);
        break;
      case AWSLC_OWN_ECSIG:
        ECDSA_SIG_free((ECDSA_SIG *)p);
        break;
      case AWSLC_OWN_ECKEY:
        EC_KEY_free((EC_KEY *)p);
        break;
      default:
        abort();  // a kind with no destructor is a bug in arena.go
    }
  }
}

// ---- SecureBuffer ----

#if defined(__linux__)

static size_t secure_data_len(size_t n, size_t pg) { return (n + pg - 1) / pg * pg; }

awslc_res awslc_secure_alloc(size_t n, uint8_t **data, int *errnum) {
  AWSLC_BEGIN(res);
  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  size_t dl = secure_data_len(n, pg);
  size_t total = dl + 2 * pg;
  uint8_t *base = NULL;
  *data = NULL;
  *errnum = 0;
  res.rc = AWSLC_FAIL;
  if (n == 0 || dl < n) {
    *errnum = EINVAL;
    goto out;
  }
  base = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (base == MAP_FAILED) {
    *errnum = errno;
    base = NULL;
    goto out;
  }
  uint8_t *d = base + pg;
  if (mprotect(d, dl, PROT_READ | PROT_WRITE) != 0 || mlock(d, dl) != 0 ||
      madvise(d, dl, MADV_DONTDUMP) != 0) {
    *errnum = errno;
    goto out;
  }
#if defined(MADV_WIPEONFORK)
  if (madvise(d, dl, MADV_WIPEONFORK) != 0 && errno != EINVAL) {
    *errnum = errno;
    goto out;
  }
#endif
  *data = d;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK && base != NULL) {
    munmap(base, total);  // also drops any lock taken above
  }
  AWSLC_END(res);
}

void awslc_secure_free(uint8_t *data, size_t n, int keep) {
  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  size_t dl = secure_data_len(n, pg);
  OPENSSL_cleanse(data, dl);
  munlock(data, dl);
  if (!keep) {
    munmap(data - pg, dl + 2 * pg);
  }
}

void awslc_secure_unmap(uint8_t *data, size_t n) {
  size_t pg = (size_t)sysconf(_SC_PAGESIZE);
  munmap(data - pg, secure_data_len(n, pg) + 2 * pg);
}

#else  // !__linux__: no MADV_DONTDUMP, so no SecureBuffer (documented gap)

awslc_res awslc_secure_alloc(size_t n, uint8_t **data, int *errnum) {
  AWSLC_BEGIN(res);
  (void)n;
  *data = NULL;
  *errnum = -1;
  res.rc = AWSLC_FAIL;
  AWSLC_END(res);
}

void awslc_secure_free(uint8_t *data, size_t n, int keep) { (void)data, (void)n, (void)keep; }
void awslc_secure_unmap(uint8_t *data, size_t n) { (void)data, (void)n; }

#endif

void awslc_cleanse(void *p, size_t n) { OPENSSL_cleanse(p, n); }

// ---- Version, FIPS status, self-test ----

const char *awslc_runtime_version(void) { return awslc_version_string(); }
const char *awslc_build_version(void) { return AWSLC_VERSION_STRING; }
int awslc_fips_mode(void) { return FIPS_mode(); }

awslc_res awslc_self_test(void) {
  AWSLC_BEGIN(res);
  res.rc = BORINGSSL_self_test() == 1 ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

// ---- Names ----
//
// The ids are the values of the Go constants in names.go; TestNamesResolve checks every one against the
// NIDs of AWS-LC's nid.h.

const EVP_MD *awslc_digest(int id) {
  switch (id) {
    case 1: return EVP_sha1();
    case 2: return EVP_sha224();
    case 3: return EVP_sha256();
    case 4: return EVP_sha384();
    case 5: return EVP_sha512();
    case 6: return EVP_sha512_224();
    case 7: return EVP_sha512_256();
    case 8: return EVP_sha3_224();
    case 9: return EVP_sha3_256();
    case 10: return EVP_sha3_384();
    case 11: return EVP_sha3_512();
    case 12: return EVP_shake128();
    case 13: return EVP_shake256();
    case 14: return EVP_md5();
    default: return NULL;
  }
}

const EVP_AEAD *awslc_aead(int id) {
  switch (id) {
    case 1: return EVP_aead_aes_128_gcm();
    case 2: return EVP_aead_aes_192_gcm();
    case 3: return EVP_aead_aes_256_gcm();
    case 19: return EVP_aead_chacha20_poly1305();
    default: return NULL;
  }
}

const EVP_CIPHER *awslc_cipher(int id) {
  switch (id) {
    case 1: return EVP_aes_128_gcm();
    case 2: return EVP_aes_192_gcm();
    case 3: return EVP_aes_256_gcm();
    case 4: return EVP_aes_128_ccm();
    case 5: return EVP_aes_192_ccm();
    case 6: return EVP_aes_256_ccm();
    case 7: return EVP_aes_128_cbc();
    case 8: return EVP_aes_192_cbc();
    case 9: return EVP_aes_256_cbc();
    case 10: return EVP_aes_128_ctr();
    case 11: return EVP_aes_192_ctr();
    case 12: return EVP_aes_256_ctr();
    case 19: return EVP_chacha20_poly1305();
    default: return NULL;
  }
}

// Key wrap without an EVP_CIPHER in AWS-LC (AES_wrap_key, AES_wrap_key_padded): NID and key bytes.
static int cipher_wrap_info(int id, int *nid, int *keylen) {
  switch (id) {
    case 13: *nid = NID_id_aes128_wrap; *keylen = 16; return 1;
    case 14: *nid = NID_id_aes192_wrap; *keylen = 24; return 1;
    case 15: *nid = NID_id_aes256_wrap; *keylen = 32; return 1;
    case 16: *nid = NID_id_aes128_wrap_pad; *keylen = 16; return 1;
    case 17: *nid = NID_id_aes192_wrap_pad; *keylen = 24; return 1;
    case 18: *nid = NID_id_aes256_wrap_pad; *keylen = 32; return 1;
    default: return 0;
  }
}

static const EC_GROUP *awslc_curve(int id) {
  switch (id) {
    case 1: return EC_group_p224();
    case 2: return EC_group_p256();
    case 3: return EC_group_p384();
    case 4: return EC_group_p521();
    default: return NULL;
  }
}

int awslc_name_info(int kind, int id, int *nid, int *size, const char **sn) {
  *nid = NID_undef;
  *size = 0;
  *sn = NULL;
  switch (kind) {
    case AWSLC_NAME_DIGEST: {
      const EVP_MD *md = awslc_digest(id);
      if (md == NULL) return 0;
      *nid = EVP_MD_type(md);
      *size = (int)EVP_MD_size(md);
      break;
    }
    case AWSLC_NAME_CIPHER: {
      if (cipher_wrap_info(id, nid, size)) {
        break;  // key wrap: AES_wrap_key / AES_wrap_key_padded, no EVP_CIPHER
      }
      const EVP_CIPHER *c = awslc_cipher(id);
      if (c == NULL) return 0;
      // D-18 item 6, both flavours: the CCM ids take the NID of the binding's own table. The FIPS module's
      // EVP_aes_192_ccm and EVP_aes_256_ccm report NID_aes_128_ccm (crypto/fipsmodule/cipher/e_aesccm.c at
      // 1276fc7d); the key length still comes from the cipher.
      switch (id) {
        case 4: *nid = NID_aes_128_ccm; break;
        case 5: *nid = NID_aes_192_ccm; break;
        case 6: *nid = NID_aes_256_ccm; break;
        default: *nid = EVP_CIPHER_nid(c); break;
      }
      *size = (int)EVP_CIPHER_key_length(c);
      const EVP_AEAD *a = awslc_aead(id);
      if (a != NULL && (int)EVP_AEAD_key_length(a) != *size) {
        return 0;  // the AEAD and the cipher must agree on the key size
      }
      break;
    }
    case AWSLC_NAME_MAC:
      switch (id) {
        case 1: *nid = NID_hmac; break;
        case 2: *nid = NID_cmac; break;
        default: return 0;
      }
      break;
    case AWSLC_NAME_KEY:
      switch (id) {
        case 1: *nid = EVP_PKEY_RSA; break;
        case 2: *nid = EVP_PKEY_EC; break;
        case 3: *nid = EVP_PKEY_ED25519; break;
        case 4: *nid = EVP_PKEY_X25519; break;
        case 5: *nid = NID_MLKEM512; break;
        case 6: *nid = NID_MLKEM768; break;
        case 7: *nid = NID_MLKEM1024; break;
        case 8: *nid = NID_MLDSA44; break;
        case 9: *nid = NID_MLDSA65; break;
        case 10: *nid = NID_MLDSA87; break;
        default: return 0;
      }
      break;
    case AWSLC_NAME_CURVE: {
      const EC_GROUP *g = awslc_curve(id);
      if (g == NULL) return 0;
      *nid = EC_GROUP_get_curve_name(g);
      *size = (int)EC_GROUP_get_degree(g);
      break;
    }
    default:
      return 0;
  }
  *sn = OBJ_nid2sn(*nid);
  return *nid != NID_undef;
}

// ---- Keys ----
//
// Key types and curves are the values of the Go KeyAlgorithm and Curve constants (names.go); key_alg maps an
// EVP_PKEY back to them. Parse, marshal, export and introspection shims are class passthrough and read no
// indicator; key generation is class service (D-12).

#include <openssl/bytestring.h>
#include <openssl/rsa.h>

// The RSA sizes the binding generates and parses (input 4A: AWS-LC does not bound a parsed modulus).
#define AWSLC_RSA_MIN_BITS 2048
#define AWSLC_RSA_MAX_BITS 16384

static int curve_id_of_nid(int nid) {
  switch (nid) {
    case NID_secp224r1: return 1;
    case NID_X9_62_prime256v1: return 2;
    case NID_secp384r1: return 3;
    case NID_secp521r1: return 4;
    default: return 0;
  }
}

static int mldsa_nid(int alg) {
  switch (alg) {
    case 8: return NID_MLDSA44;
    case 9: return NID_MLDSA65;
    case 10: return NID_MLDSA87;
    default: return NID_undef;
  }
}

// D-18 item 1. The FIPS module (AWS-LC FIPS 4.0.0, built with BORINGSSL_FIPS) declares neither
// EVP_PKEY_pqdsa_get_type, EVP_PKEY_kem_get_type nor EVP_PKEY_get_private_seed, so in that flavour the
// parameter set and the private half are found through calls it does declare. The default flavour keeps the
// v5.18.0 calls. Each helper returns the same answer in both flavours (TestNamesResolve, the key_info and KAT
// tests run in both).
#if defined(BORINGSSL_FIPS)
// mldsa_type: EVP_PKEY_bits of an ML-DSA key is 8 times its public key length (pqdsa_bits in
// crypto/evp_extra/p_pqdsa_asn1.c at 1276fc7d): 1312, 1952 and 2592 bytes.
static int mldsa_type(const EVP_PKEY *key) {
  switch (EVP_PKEY_bits(key)) {
    case 8 * 1312: return NID_MLDSA44;
    case 8 * 1952: return NID_MLDSA65;
    case 8 * 2592: return NID_MLDSA87;
    default: return NID_undef;
  }
}

// mlkem_type: the size query of EVP_PKEY_get_raw_public_key answers the parameter set's public key length
// without reading key material (kem_get_pub_raw): 800, 1184 and 1568 bytes.
static int mlkem_type(const EVP_PKEY *key) {
  size_t n = 0;
  if (EVP_PKEY_get_raw_public_key(key, NULL, &n) != 1) {
    ERR_clear_error();
    return NID_undef;
  }
  switch (n) {
    case 800: return NID_MLKEM512;
    case 1184: return NID_MLKEM768;
    case 1568: return NID_MLKEM1024;
    default: return NID_undef;
  }
}

// The largest ML-KEM decapsulation key (ML-KEM-1024).
#define AWSLC_MLKEM_MAX_DK 3168

// mlkem_has_private: the module's raw-private getter answers a size query for any key, but with a buffer it
// fails with NO_KEY_SET when there is no secret key (kem_get_priv_raw). The secret key it copies goes into a
// stack buffer that is wiped before return (R4).
static int mlkem_has_private(const EVP_PKEY *key) {
  uint8_t dk[AWSLC_MLKEM_MAX_DK];
  size_t n = sizeof(dk);
  int priv = EVP_PKEY_get_raw_private_key(key, dk, &n) == 1;
  OPENSSL_cleanse(dk, sizeof(dk));
  ERR_clear_error();
  return priv;
}

// mldsa_seed_len: the module keeps no seed and has no getter for one (D-18 item 3): ML-DSA PKCS#8 is the
// expanded-only form.
static int mldsa_seed_len(const EVP_PKEY *key, size_t *n) {
  (void)key;
  *n = 0;
  return 0;
}

static int mldsa_get_seed(const EVP_PKEY *key, uint8_t *out, size_t *n) {
  (void)key;
  (void)out;
  (void)n;
  return 0;
}

// set_sig_context: the module's setter, which supports Ed25519ph only. Go refuses a non-empty ML-DSA context
// in this flavour (D-18 item 2), so an ML-DSA key reaches here only with a set, empty context: the module's
// default, and the setter is not called for it.
static int set_sig_context(EVP_PKEY_CTX *pctx, int id, const uint8_t *c, size_t n) {
  if (id == EVP_PKEY_PQDSA) {
    if (n != 0) {
      OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
      return 0;
    }
    return 1;
  }
  return EVP_PKEY_CTX_set_signature_context(pctx, c, n);
}
#else
static int mldsa_type(const EVP_PKEY *key) { return EVP_PKEY_pqdsa_get_type(key); }

static int mlkem_type(const EVP_PKEY *key) { return EVP_PKEY_kem_get_type(key); }

// mlkem_has_private: AWS-LC's raw-private getter answers a size query before it looks for the secret key, so
// it cannot tell a public key. The seed getter checks the secret key first: NOT_A_PRIVATE_KEY for a public
// key, and OPERATION_NOT_SUPPORTED for a private key held without its seed (parsed from the expandedKey form).
static int mlkem_has_private(const EVP_PKEY *key) {
  size_t n = 0;
  int priv;
  if (EVP_PKEY_get_private_seed(key, NULL, &n) == 1) {
    priv = 1;
  } else {
    uint32_t e = ERR_peek_last_error();
    priv = ERR_GET_LIB(e) == ERR_LIB_EVP && ERR_GET_REASON(e) == EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE;
  }
  ERR_clear_error();
  return priv;
}

static int mldsa_seed_len(const EVP_PKEY *key, size_t *n) {
  int ok = EVP_PKEY_get_private_seed(key, NULL, n) == 1;
  ERR_clear_error();
  return ok;
}

static int mldsa_get_seed(const EVP_PKEY *key, uint8_t *out, size_t *n) {
  return EVP_PKEY_get_private_seed(key, out, n) == 1;
}

static int set_sig_context(EVP_PKEY_CTX *pctx, int id, const uint8_t *c, size_t n) {
  (void)id;
  return EVP_PKEY_CTX_set1_signature_context_string(pctx, c, n);
}
#endif

// key_info fills info for key and returns 1 when the binding serves its type (RSA 2048..16384 bits, EC on a
// supported curve, Ed25519, ML-DSA-44/65/87). For any other key it pushes UNSUPPORTED_ALGORITHM (or
// INVALID_KEYBITS) and returns 0. info->alg is the Go constant, or 0.
static int key_info(const EVP_PKEY *key, awslc_key_info *info) {
  memset(info, 0, sizeof(*info));
  info->bits = EVP_PKEY_bits(key);
  info->size = EVP_PKEY_size(key);
  switch (EVP_PKEY_id(key)) {
    case EVP_PKEY_RSA: {
      const RSA *rsa = EVP_PKEY_get0_RSA(key);
      info->alg = 1;
      info->priv = rsa != NULL && RSA_get0_d(rsa) != NULL;
      if (info->bits < AWSLC_RSA_MIN_BITS || info->bits > AWSLC_RSA_MAX_BITS) {
        OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_KEYBITS);
        return 0;
      }
      return 1;
    }
    case EVP_PKEY_EC: {
      const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(key);
      info->alg = 2;
      info->priv = ec != NULL && EC_KEY_get0_private_key(ec) != NULL;
      info->curve = ec == NULL ? 0 : curve_id_of_nid(EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)));
      if (info->curve == 0) {
        OPENSSL_PUT_ERROR(EC, EC_R_UNKNOWN_GROUP);
        return 0;
      }
      return 1;
    }
    case EVP_PKEY_ED25519: {
      size_t n = 0;
      info->alg = 3;
      info->priv = EVP_PKEY_get_raw_private_key(key, NULL, &n) == 1;
      ERR_clear_error();  // a public key has no private half: not an error here
      return 1;
    }
    case EVP_PKEY_PQDSA: {
      size_t n = 0;
      switch (mldsa_type(key)) {
        case NID_MLDSA44: info->alg = 8; break;
        case NID_MLDSA65: info->alg = 9; break;
        case NID_MLDSA87: info->alg = 10; break;
        default:
          OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
          return 0;
      }
      info->priv = EVP_PKEY_get_raw_private_key(key, NULL, &n) == 1;
      ERR_clear_error();
      return 1;
    }
    case EVP_PKEY_X25519: {
      size_t n = 0;
      info->alg = 4;
      info->priv = EVP_PKEY_get_raw_private_key(key, NULL, &n) == 1;  // checks has_private first
      ERR_clear_error();
      return 1;
    }
    case EVP_PKEY_KEM: {
      switch (mlkem_type(key)) {
        case NID_MLKEM512: info->alg = 5; info->bits = 512; info->size = 768; break;
        case NID_MLKEM768: info->alg = 6; info->bits = 768; info->size = 1088; break;
        case NID_MLKEM1024: info->alg = 7; info->bits = 1024; info->size = 1568; break;
        default:
          OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
          return 0;
      }
      info->priv = mlkem_has_private(key);
      ERR_clear_error();
      return 1;
    }
    default:
      OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
      return 0;
  }
}

// finish_key hands *k to *out when the binding serves it, and frees it otherwise.
static int finish_key(EVP_PKEY **k, EVP_PKEY **out, awslc_key_info *info) {
  if (*k == NULL || !key_info(*k, info)) {
    return 0;
  }
  *out = *k;
  *k = NULL;
  return 1;
}

int awslc_pctx_new_id(awslc_pctx *p, int id) {
  p->id = id;
  p->ctx = EVP_PKEY_CTX_new_id(id, NULL);
  return p->ctx != NULL;
}

int awslc_pctx_new_key(awslc_pctx *p, EVP_PKEY *key) {
  p->id = EVP_PKEY_id(key);
  p->ctx = EVP_PKEY_CTX_new(key, NULL);
  return p->ctx != NULL;
}

void awslc_pctx_free(awslc_pctx *p) {
  EVP_PKEY_CTX_free(p->ctx);
  p->ctx = NULL;
}

int awslc_pctx_pqdsa_set_params(awslc_pctx *p, int nid) {
  if (p->ctx == NULL || p->id != EVP_PKEY_PQDSA) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    return 0;
  }
  return EVP_PKEY_CTX_pqdsa_set_params(p->ctx, nid);
}

int awslc_pctx_kem_set_params(awslc_pctx *p, int nid) {
  if (p->ctx == NULL || p->id != EVP_PKEY_KEM) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    return 0;
  }
  return EVP_PKEY_CTX_kem_set_params(p->ctx, nid);
}

static int mlkem_nid(int alg) {
  switch (alg) {
    case 5: return NID_MLKEM512;
    case 6: return NID_MLKEM768;
    case 7: return NID_MLKEM1024;
    default: return NID_undef;
  }
}

awslc_res awslc_key_generate(int alg, int curve, int rsabits, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  awslc_pctx p = {NULL, 0};
  EVP_PKEY *k = NULL;
  int ok = 0;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  switch (alg) {
    case 1:
      ok = awslc_pctx_new_id(&p, EVP_PKEY_RSA) && EVP_PKEY_keygen_init(p.ctx) &&
           rsabits >= AWSLC_RSA_MIN_BITS && rsabits <= AWSLC_RSA_MAX_BITS &&
           EVP_PKEY_CTX_set_rsa_keygen_bits(p.ctx, rsabits);
      break;
    case 2: {
      const EC_GROUP *g = awslc_curve(curve);
      ok = g != NULL && awslc_pctx_new_id(&p, EVP_PKEY_EC) && EVP_PKEY_keygen_init(p.ctx) &&
           EVP_PKEY_CTX_set_ec_paramgen_curve_nid(p.ctx, EC_GROUP_get_curve_name(g));
      break;
    }
    case 3:
      ok = awslc_pctx_new_id(&p, EVP_PKEY_ED25519) && EVP_PKEY_keygen_init(p.ctx);
      break;
    case 4:
      ok = awslc_pctx_new_id(&p, EVP_PKEY_X25519) && EVP_PKEY_keygen_init(p.ctx);
      break;
    case 5:
    case 6:
    case 7:
      ok = awslc_pctx_new_id(&p, EVP_PKEY_KEM) && EVP_PKEY_keygen_init(p.ctx) &&
           awslc_pctx_kem_set_params(&p, mlkem_nid(alg));
      break;
    case 8:
    case 9:
    case 10:
      ok = awslc_pctx_new_id(&p, EVP_PKEY_PQDSA) && EVP_PKEY_keygen_init(p.ctx) &&
           awslc_pctx_pqdsa_set_params(&p, mldsa_nid(alg));
      break;
    default:
      OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
      break;
  }
  if (!ok) {
    goto out;
  }
  int rc;
  AWSLC_SERVICE(res, rc, EVP_PKEY_keygen(p.ctx, &k));
  if (rc != 1 || !finish_key(&k, out, info)) {
    goto out;
  }
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_PKEY_free(k);
  awslc_pctx_free(&p);
  AWSLC_END(res);
}

// mlkem_complete (D-18 item 4, both flavours) gives an ML-KEM private key parsed without its public half
// the encapsulation key. The FIPS module's PKCS#8 decoder sets only the secret key, and then cannot marshal
// SPKI. FIPS 203 puts ek inside dk: ek = dk[384k : 768k+32]. The shim builds a new key from both halves with
// EVP_PKEY_kem_new_raw_key and requires the module's pair check (EVP_PKEY_kem_check_key) to pass; then *k is
// replaced. The copy of dk is a stack buffer, wiped on every path (R4). Any other key is left as it is.
// This is passthrough work (D-12): no indicator is read.
static int mlkem_complete(EVP_PKEY **k) {
  if (EVP_PKEY_id(*k) != EVP_PKEY_KEM) {
    return 1;
  }
  int nid = mlkem_type(*k);
  size_t kk;
  switch (nid) {
    case NID_MLKEM512: kk = 2; break;
    case NID_MLKEM768: kk = 3; break;
    case NID_MLKEM1024: kk = 4; break;
    default:
      OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
      return 0;
  }
  uint8_t ek[1568];
  size_t eklen = sizeof(ek);
  if (EVP_PKEY_get_raw_public_key(*k, ek, &eklen) == 1) {
    return 1;  // the public half is set (v5.18.0 derives it on parse)
  }
  ERR_clear_error();
  uint8_t dk[3168];
  size_t dklen = sizeof(dk);
  EVP_PKEY *full = NULL;
  int ok = 0;
  if (EVP_PKEY_get_raw_private_key(*k, dk, &dklen) == 1 && dklen == 768 * kk + 96) {
    full = EVP_PKEY_kem_new_raw_key(nid, dk + 384 * kk, 384 * kk + 32, dk, dklen);
    ok = full != NULL && EVP_PKEY_kem_check_key(full) == 1;
  }
  OPENSSL_cleanse(dk, sizeof(dk));
  if (!ok) {
    EVP_PKEY_free(full);
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    return 0;
  }
  EVP_PKEY_free(*k);
  *k = full;
  return 1;
}

awslc_res awslc_parse_pkcs8(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  CBS cbs;
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  CBS_init(&cbs, p, n);
  k = EVP_parse_private_key(&cbs);  // PKCS#8 only (D-11): never d2i_AutoPrivateKey
  if (k == NULL) {
    goto out;
  }
  if (CBS_len(&cbs) != 0) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);  // trailing bytes
    goto out;
  }
  if (mlkem_complete(&k) && finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
out:
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

awslc_res awslc_parse_sec1(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  CBS cbs;
  EC_KEY *ec = NULL;
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  CBS_init(&cbs, p, n);
  // A NULL group: the parameters field is required, so SEC1 without parameters is an error (D-11, F-44).
  ec = EC_KEY_parse_private_key(&cbs, NULL);
  if (ec == NULL) {
    goto out;
  }
  if (CBS_len(&cbs) != 0) {
    OPENSSL_PUT_ERROR(EC, EC_R_DECODE_ERROR);
    goto out;
  }
  k = EVP_PKEY_new();
  if (k == NULL || !EVP_PKEY_assign_EC_KEY(k, ec)) {
    goto out;
  }
  ec = NULL;  // owned by k
  if (finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
out:
  EC_KEY_free(ec);
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

awslc_res awslc_parse_spki(const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  CBS cbs;
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  CBS_init(&cbs, p, n);
  k = EVP_parse_public_key(&cbs);
  if (k == NULL) {
    goto out;
  }
  if (CBS_len(&cbs) != 0) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_DECODE_ERROR);
    goto out;
  }
  if (finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
out:
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

awslc_res awslc_parse_raw_private(int alg, const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  if (alg == 3) {
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, p, n);
  } else if (mldsa_nid(alg) != NID_undef) {
    k = EVP_PKEY_pqdsa_new_raw_private_key(mldsa_nid(alg), p, n);  // the 32-byte seed or the expanded key
  } else {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
  }
  if (finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

awslc_res awslc_parse_raw_public(int alg, const uint8_t *p, size_t n, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  if (alg == 3) {
    k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, p, n);
  } else if (mldsa_nid(alg) != NID_undef) {
    k = EVP_PKEY_pqdsa_new_raw_public_key(mldsa_nid(alg), p, n);
  } else {
    OPENSSL_PUT_ERROR(EVP, EVP_R_UNSUPPORTED_ALGORITHM);
  }
  if (finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

awslc_res awslc_key_public(const EVP_PKEY *key, EVP_PKEY **out, awslc_key_info *info) {
  AWSLC_BEGIN(res);
  CBB cbb;
  CBS cbs;
  uint8_t *der = NULL;
  size_t len = 0;
  EVP_PKEY *k = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  CBB_zero(&cbb);
  if (!CBB_init(&cbb, 4096) || !EVP_marshal_public_key(&cbb, key) || !CBB_finish(&cbb, &der, &len)) {
    goto out;
  }
  CBS_init(&cbs, der, len);
  k = EVP_parse_public_key(&cbs);
  if (finish_key(&k, out, info)) {
    res.rc = AWSLC_OK;
  }
out:
  CBB_cleanup(&cbb);
  OPENSSL_free(der);
  EVP_PKEY_free(k);
  AWSLC_END(res);
}

// marshal_mldsa writes an ML-DSA private key in the form OpenSSL 3.5 emits by default (Q-4): PKCS#8 whose
// privateKey OCTET STRING holds SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }, or, for a key that
// has no seed (one parsed from the expanded-only form), OCTET STRING expandedKey, as OpenSSL re-emits such a
// key. The seed and the expanded key are written straight into the CBB's buffer, with no other copy.
// AWS-LC's own EVP_marshal_private_key writes the seed-only form, which OpenSSL does not emit by default.
// In the FIPS flavour the module has no seed getter, so every key takes the expanded-only form (D-18 item 3).
static int marshal_mldsa(CBB *out, const EVP_PKEY *key) {
  size_t seedlen = 0, privlen = 0;
  int have_seed = mldsa_seed_len(key, &seedlen);
  if (EVP_PKEY_get_raw_private_key(key, NULL, &privlen) != 1) {
    return 0;
  }
  CBB pkcs8, algorithm, pk, seq, oct;
  uint8_t *dst;
  size_t n;
  if (!CBB_add_asn1(out, &pkcs8, CBS_ASN1_SEQUENCE) || !CBB_add_asn1_uint64(&pkcs8, 0) ||
      !CBB_add_asn1(&pkcs8, &algorithm, CBS_ASN1_SEQUENCE) ||
      !OBJ_nid2cbb(&algorithm, mldsa_type(key)) ||
      !CBB_add_asn1(&pkcs8, &pk, CBS_ASN1_OCTETSTRING)) {
    return 0;
  }
  CBB *inner = &pk;
  if (have_seed) {
    if (!CBB_add_asn1(&pk, &seq, CBS_ASN1_SEQUENCE) || !CBB_add_asn1(&seq, &oct, CBS_ASN1_OCTETSTRING) ||
        !CBB_add_space(&oct, &dst, seedlen)) {
      return 0;
    }
    n = seedlen;
    if (!mldsa_get_seed(key, dst, &n) || n != seedlen) {
      return 0;
    }
    inner = &seq;
  }
  if (!CBB_add_asn1(inner, &oct, CBS_ASN1_OCTETSTRING) || !CBB_add_space(&oct, &dst, privlen)) {
    return 0;
  }
  n = privlen;
  if (EVP_PKEY_get_raw_private_key(key, dst, &n) != 1 || n != privlen) {
    return 0;
  }
  return CBB_flush(out);
}

// marshal finishes one marshaller: the CBB starts large enough for every key the binding serves, so it
// never grows (a grown CBB is freed by OPENSSL_free, which wipes it in the default allocator, F-06), and its
// buffer goes to *out for the Go arena. On failure the partial buffer is wiped before it is freed.
static void marshal_finish(awslc_res *res, CBB *cbb, int ok, uint8_t **out) {
  size_t len = 0;
  if (ok && CBB_finish(cbb, out, &len)) {
    res->outlen = len;
    res->rc = AWSLC_OK;
    return;
  }
  *out = NULL;
  res->rc = AWSLC_FAIL;
  // CBB_cleanup frees without a wipe; the CBB is a base one, whose buffer is cbb->u.base.buf.
  if (cbb->is_child == 0 && cbb->u.base.buf != NULL) {
    OPENSSL_cleanse(cbb->u.base.buf, cbb->u.base.cap);
  }
  CBB_cleanup(cbb);
}

// AWSLC_MARSHAL_CAP (shim.h) is the CBB's initial size: no PKCS#8 the binding makes is larger.

awslc_res awslc_marshal_pkcs8(const EVP_PKEY *key, uint8_t **out) {
  AWSLC_BEGIN(res);
  CBB cbb;
  int ok = CBB_init(&cbb, AWSLC_MARSHAL_CAP);
  if (ok) {
    ok = EVP_PKEY_id(key) == EVP_PKEY_PQDSA ? marshal_mldsa(&cbb, key) : EVP_marshal_private_key(&cbb, key);
  }
  marshal_finish(&res, &cbb, ok, out);
  AWSLC_END(res);
}

awslc_res awslc_marshal_sec1(const EVP_PKEY *key, uint8_t **out) {
  AWSLC_BEGIN(res);
  CBB cbb;
  const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(key);
  int ok = CBB_init(&cbb, AWSLC_MARSHAL_CAP);
  // The key's own encoding flags and no others (D-11): a key keeps the form it was generated or parsed in.
  ok = ok && ec != NULL && EC_KEY_marshal_private_key(&cbb, ec, EC_KEY_get_enc_flags(ec));
  marshal_finish(&res, &cbb, ok, out);
  AWSLC_END(res);
}

awslc_res awslc_marshal_spki(const EVP_PKEY *key, uint8_t **out) {
  AWSLC_BEGIN(res);
  CBB cbb;
  int ok = CBB_init(&cbb, AWSLC_MARSHAL_CAP) && EVP_marshal_public_key(&cbb, key);
  marshal_finish(&res, &cbb, ok, out);
  AWSLC_END(res);
}

awslc_res awslc_raw_private(const EVP_PKEY *key, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  size_t n = cap;
  res.rc = AWSLC_FAIL;
  if (EVP_PKEY_get_raw_private_key(key, out, &n) == 1) {
    res.outlen = n;
    res.rc = AWSLC_OK;
  }
  AWSLC_END(res);
}

awslc_res awslc_raw_public(const EVP_PKEY *key, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  size_t n = cap;
  res.rc = AWSLC_FAIL;
  if (EVP_PKEY_get_raw_public_key(key, out, &n) == 1) {
    res.outlen = n;
    res.rc = AWSLC_OK;
  }
  AWSLC_END(res);
}

void awslc_key_free(EVP_PKEY *key) { EVP_PKEY_free(key); }

// ---- Signatures ----
//
// Every shim here is class service: its bracket (AWSLC_SERVICE) holds the one EVP_DigestSign,
// EVP_DigestVerify, EVP_PKEY_sign or EVP_PKEY_verify call, and nothing that parses or builds a key runs
// inside it (F-56). Options were checked in Go (checkSignOptions); the shims apply them.

#include <openssl/ecdsa.h>

// The largest DER ECDSA signature (P-521): SEQUENCE { INTEGER r, INTEGER s }, 66-byte coordinates.
#define AWSLC_MAX_ECDSA_DER 141

// ph_key builds the EVP_PKEY_ED25519PH key an Ed25519 key signs (private) or verifies (public) with. The raw
// key passes through a stack buffer that is wiped before return. It runs before any bracket: making an
// Ed25519 key hashes its seed, which moves the indicator (F-56).
static EVP_PKEY *ph_key(const EVP_PKEY *key, int private) {
  uint8_t raw[32];
  size_t n = sizeof(raw);
  EVP_PKEY *ph = NULL;
  int ok = private ? EVP_PKEY_get_raw_private_key(key, raw, &n) : EVP_PKEY_get_raw_public_key(key, raw, &n);
  if (ok && n == sizeof(raw)) {
    ph = private ? EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519PH, NULL, raw, n)
                 : EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519PH, NULL, raw, n);
  }
  OPENSSL_cleanse(raw, sizeof(raw));
  return ph;
}

// apply_sign_opts sets the RSA padding, PSS salt and MGF1 digest, and the signing context, on a sign or
// verify ctx. The digest itself is set by the caller (EVP_DigestSignInit or EVP_PKEY_CTX_set_signature_md).
static int apply_sign_opts(EVP_PKEY_CTX *pctx, int id, const awslc_sign_opts *o) {
  if (id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS) {
    if (!o->pss) {
      return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING);
    }
    const EVP_MD *mgf1 = awslc_digest(o->mgf1 != 0 ? o->mgf1 : o->digest);
    return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) &&
           EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, o->saltlen) && mgf1 != NULL &&
           EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf1);
  }
  if (o->context != NULL && (id == EVP_PKEY_ED25519PH || id == EVP_PKEY_PQDSA)) {
    return set_sig_context(pctx, id, o->context, o->context_len);
  }
  return 1;
}

// der_to_p1363 writes the DER ECDSA signature der as r||s, each coord bytes, into out (cap bytes).
static int der_to_p1363(const uint8_t *der, size_t n, int coord, uint8_t *out, size_t cap, size_t *outlen) {
  ECDSA_SIG *s = ECDSA_SIG_from_bytes(der, n);
  const BIGNUM *r = NULL, *ss = NULL;
  int ok = 0;
  if (s != NULL && coord > 0 && cap >= 2 * (size_t)coord) {
    ECDSA_SIG_get0(s, &r, &ss);
    ok = BN_bn2bin_padded(out, coord, r) && BN_bn2bin_padded(out + coord, coord, ss);
    *outlen = ok ? 2 * (size_t)coord : 0;
  }
  ECDSA_SIG_free(s);
  return ok;
}

// p1363_to_der turns r||s (2*coord bytes) into a DER signature in a new buffer (*der, *n; OPENSSL_free it).
// It returns 0 for a signature of the wrong length.
static int p1363_to_der(const uint8_t *sig, size_t siglen, int coord, uint8_t **der, size_t *n) {
  ECDSA_SIG *s = NULL;
  BIGNUM *r = NULL, *ss = NULL;
  int ok = 0;
  *der = NULL;
  if (coord <= 0 || siglen != 2 * (size_t)coord) {
    return 0;
  }
  s = ECDSA_SIG_new();
  r = BN_bin2bn(sig, coord, NULL);
  ss = BN_bin2bn(sig + coord, coord, NULL);
  if (s != NULL && r != NULL && ss != NULL && ECDSA_SIG_set0(s, r, ss)) {
    r = ss = NULL;  // owned by s
    ok = ECDSA_SIG_to_bytes(der, n, s);
  }
  BN_free(r);
  BN_free(ss);
  ECDSA_SIG_free(s);
  return ok;
}

// sign_init sets up md for EVP_DigestSign (verify = 0) or EVP_DigestVerify (verify = 1) with key, or with the
// Ed25519ph key it builds into *ph.
static int sign_init(EVP_MD_CTX *md, EVP_PKEY *key, const awslc_sign_opts *o, int verify, EVP_PKEY **ph) {
  EVP_PKEY *k = key;
  const EVP_MD *dg = o->digest != 0 ? awslc_digest(o->digest) : NULL;
  if (o->prehash) {
    if (EVP_PKEY_id(key) != EVP_PKEY_ED25519 || (*ph = ph_key(key, !verify)) == NULL) {
      OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
      return 0;
    }
    k = *ph;
    dg = EVP_sha512();
  }
  EVP_PKEY_CTX *pctx = NULL;
  int ok = verify ? EVP_DigestVerifyInit(md, &pctx, dg, NULL, k) : EVP_DigestSignInit(md, &pctx, dg, NULL, k);
  return ok && apply_sign_opts(pctx, EVP_PKEY_id(k), o);
}

awslc_res awslc_sign(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *msg, size_t n, uint8_t *out,
                     size_t cap) {
  AWSLC_BEGIN(res);
  EVP_MD_CTX md;
  EVP_PKEY *ph = NULL;
  uint8_t der[AWSLC_MAX_ECDSA_DER];
  EVP_MD_CTX_init(&md);
  res.rc = AWSLC_FAIL;
  if (!sign_init(&md, key, o, 0, &ph)) {
    goto out;
  }
  uint8_t *dst = o->p1363 ? der : out;
  size_t len = o->p1363 ? sizeof(der) : cap;
  int rc;
  AWSLC_SERVICE(res, rc, EVP_DigestSign(&md, dst, &len, msg, n));
  if (rc != 1) {
    goto out;
  }
  if (o->p1363) {
    if (!der_to_p1363(der, len, o->coord, out, cap, &len)) {
      goto out;
    }
  }
  res.outlen = len;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_MD_CTX_cleanup(&md);
  EVP_PKEY_free(ph);
  AWSLC_END(res);
}

awslc_res awslc_verify(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *msg, size_t n,
                       const uint8_t *sig, size_t siglen) {
  AWSLC_BEGIN(res);
  EVP_MD_CTX md;
  EVP_PKEY *ph = NULL;
  uint8_t *der = NULL;
  size_t derlen = 0;
  EVP_MD_CTX_init(&md);
  res.rc = AWSLC_FAIL;
  if (o->p1363) {
    if (!p1363_to_der(sig, siglen, o->coord, &der, &derlen)) {
      res.rc = AWSLC_VERIFY_FAIL;  // a malformed signature is a rejection
      goto out;
    }
    sig = der;
    siglen = derlen;
  }
  if (!sign_init(&md, key, o, 1, &ph)) {
    goto out;
  }
  int rc;
  AWSLC_SERVICE(res, rc, EVP_DigestVerify(&md, sig, siglen, msg, n));
  res.rc = rc == 1 ? AWSLC_OK : AWSLC_VERIFY_FAIL;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  OPENSSL_free(der);
  EVP_MD_CTX_cleanup(&md);
  EVP_PKEY_free(ph);
  AWSLC_END(res);
}

// digest_key_ok is the C half of R27: the digest shims sign or verify only with RSA, RSA-PSS, EC and
// Ed25519ph keys. An ML-DSA key (EVP_PKEY_sign there signs an external mu, F-57) or a pure Ed25519 key never
// reaches EVP_PKEY_sign or EVP_PKEY_verify.
static int digest_key_ok(const EVP_PKEY *k) {
  switch (EVP_PKEY_id(k)) {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
    case EVP_PKEY_EC:
    case EVP_PKEY_ED25519PH:
      return 1;
    default:
      OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
      return 0;
  }
}

// digest_init makes the EVP_PKEY_sign (verify = 0) or EVP_PKEY_verify (verify = 1) ctx for a digest of n
// bytes, with the Ed25519ph key it builds into *ph. It returns NULL, having pushed an error, for a key the
// digest shims do not serve.
static EVP_PKEY_CTX *digest_init(EVP_PKEY *key, const awslc_sign_opts *o, size_t n, int verify, EVP_PKEY **ph) {
  EVP_PKEY *k = key;
  if (o->prehash && EVP_PKEY_id(key) == EVP_PKEY_ED25519) {
    if ((*ph = ph_key(key, !verify)) == NULL) {
      return NULL;
    }
    k = *ph;
  }
  if (!digest_key_ok(k)) {
    return NULL;
  }
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(k, NULL);
  int id = EVP_PKEY_id(k);
  int ok = pctx != NULL && (verify ? EVP_PKEY_verify_init(pctx) : EVP_PKEY_sign_init(pctx));
  if (ok && (id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS || id == EVP_PKEY_EC)) {
    const EVP_MD *dg = awslc_digest(o->digest);
    ok = dg != NULL && EVP_MD_size(dg) == n && EVP_PKEY_CTX_set_signature_md(pctx, dg);
    if (dg != NULL && EVP_MD_size(dg) != n) {
      OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_BUFFER_SIZE);
    }
  } else if (ok && id == EVP_PKEY_ED25519PH && n != 64) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_INVALID_BUFFER_SIZE);
    ok = 0;
  }
  // No other key type gets here: digest_key_ok above is the only thing between it and EVP_PKEY_sign.
  if (!ok || !apply_sign_opts(pctx, id, o)) {
    EVP_PKEY_CTX_free(pctx);
    return NULL;
  }
  return pctx;
}

awslc_res awslc_sign_digest(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *dg, size_t n, uint8_t *out,
                            size_t cap) {
  AWSLC_BEGIN(res);
  EVP_PKEY *ph = NULL;
  uint8_t der[AWSLC_MAX_ECDSA_DER];
  res.rc = AWSLC_FAIL;
  EVP_PKEY_CTX *pctx = digest_init(key, o, n, 0, &ph);
  if (pctx == NULL) {
    goto out;
  }
  // The key type is checked once more right at the call (R27), so no edit of digest_init can route another
  // key type to EVP_PKEY_sign.
  if (!digest_key_ok(EVP_PKEY_CTX_get0_pkey(pctx))) {
    goto out;
  }
  uint8_t *dst = o->p1363 ? der : out;
  size_t len = o->p1363 ? sizeof(der) : cap;
  int rc;
  AWSLC_SERVICE(res, rc, EVP_PKEY_sign(pctx, dst, &len, dg, n));
  if (rc != 1) {
    goto out;
  }
  if (o->p1363 && !der_to_p1363(der, len, o->coord, out, cap, &len)) {
    goto out;
  }
  res.outlen = len;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
    res.outlen = 0;
  }
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(ph);
  AWSLC_END(res);
}

awslc_res awslc_verify_digest(EVP_PKEY *key, const awslc_sign_opts *o, const uint8_t *dg, size_t n,
                              const uint8_t *sig, size_t siglen) {
  AWSLC_BEGIN(res);
  EVP_PKEY *ph = NULL;
  uint8_t *der = NULL;
  size_t derlen = 0;
  res.rc = AWSLC_FAIL;
  EVP_PKEY_CTX *pctx = digest_init(key, o, n, 1, &ph);
  if (pctx == NULL || !digest_key_ok(EVP_PKEY_CTX_get0_pkey(pctx))) {
    goto out;
  }
  if (o->p1363) {
    if (!p1363_to_der(sig, siglen, o->coord, &der, &derlen)) {
      res.rc = AWSLC_VERIFY_FAIL;
      goto out;
    }
    sig = der;
    siglen = derlen;
  }
  int rc;
  AWSLC_SERVICE(res, rc, EVP_PKEY_verify(pctx, sig, siglen, dg, n));
  res.rc = rc == 1 ? AWSLC_OK : AWSLC_VERIFY_FAIL;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  OPENSSL_free(der);
  EVP_PKEY_CTX_free(pctx);
  EVP_PKEY_free(ph);
  AWSLC_END(res);
}

// ---- Streaming Signer and Verifier ----

awslc_res awslc_stream_new(EVP_PKEY *key, const awslc_sign_opts *o, int verify, EVP_MD_CTX **out, EVP_PKEY **owned) {
  AWSLC_BEGIN(res);
  EVP_MD_CTX *md = NULL;
  EVP_PKEY *ph = NULL;
  *out = NULL;
  *owned = NULL;
  res.rc = AWSLC_FAIL;
  int id = EVP_PKEY_id(key);
  if ((id != EVP_PKEY_RSA && id != EVP_PKEY_EC) || o->prehash) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);  // one-shot key types: Key.Sign
    goto out;
  }
  md = EVP_MD_CTX_new();
  if (md == NULL || !sign_init(md, key, o, verify, &ph) || !EVP_PKEY_up_ref(key)) {
    goto out;
  }
  *owned = key;
  *out = md;
  md = NULL;
  res.rc = AWSLC_OK;
out:
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(ph);
  AWSLC_END(res);
}

awslc_res awslc_stream_update(EVP_MD_CTX *md, int verify, const uint8_t *p, size_t n) {
  AWSLC_BEGIN(res);
  int ok = verify ? EVP_DigestVerifyUpdate(md, p, n) : EVP_DigestSignUpdate(md, p, n);
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

awslc_res awslc_stream_sign_final(EVP_MD_CTX *md, const awslc_sign_opts *o, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  uint8_t der[AWSLC_MAX_ECDSA_DER];
  uint8_t *dst = o->p1363 ? der : out;
  size_t len = o->p1363 ? sizeof(der) : cap;
  int rc;
  res.rc = AWSLC_FAIL;
  AWSLC_SERVICE(res, rc, EVP_DigestSignFinal(md, dst, &len));
  if (rc != 1 || (o->p1363 && !der_to_p1363(der, len, o->coord, out, cap, &len))) {
    res.approved = 0;
    goto out;
  }
  res.outlen = len;
  res.rc = AWSLC_OK;
out:
  AWSLC_END(res);
}

awslc_res awslc_stream_verify_final(EVP_MD_CTX *md, const awslc_sign_opts *o, const uint8_t *sig, size_t siglen) {
  AWSLC_BEGIN(res);
  uint8_t *der = NULL;
  size_t derlen = 0;
  res.rc = AWSLC_VERIFY_FAIL;
  if (o->p1363) {
    if (!p1363_to_der(sig, siglen, o->coord, &der, &derlen)) {
      goto out;
    }
    sig = der;
    siglen = derlen;
  }
  int rc;
  AWSLC_SERVICE(res, rc, EVP_DigestVerifyFinal(md, sig, siglen));
  res.rc = rc == 1 ? AWSLC_OK : AWSLC_VERIFY_FAIL;
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
out:
  OPENSSL_free(der);
  AWSLC_END(res);
}

void awslc_stream_free(EVP_MD_CTX *md, EVP_PKEY *owned) {
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(owned);
}

// ---- Digests ----

awslc_res awslc_hash_new(int id, EVP_MD_CTX **out, size_t *size, size_t *block) {
  AWSLC_BEGIN(res);
  *out = NULL;
  const EVP_MD *md = awslc_digest(id);
  EVP_MD_CTX *ctx = NULL;
  res.rc = AWSLC_FAIL;
  if (md == NULL) {
    goto out;
  }
  ctx = EVP_MD_CTX_new();
  if (ctx == NULL || !EVP_DigestInit_ex(ctx, md, NULL)) {
    goto out;
  }
  *size = EVP_MD_size(md);
  *block = EVP_MD_block_size(md);
  *out = ctx;
  ctx = NULL;
  res.rc = AWSLC_OK;
out:
  EVP_MD_CTX_free(ctx);
  AWSLC_END(res);
}

awslc_res awslc_hash_update(EVP_MD_CTX *ctx, const uint8_t *p, size_t n) {
  AWSLC_BEGIN(res);
  res.rc = EVP_DigestUpdate(ctx, p, n) ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

// hash_final finalises a stack copy of ctx: n == 0 for a fixed-length digest into out (cap bytes), else n
// bytes of XOF output. The copy is wiped whatever happens, and ctx is not changed.
static awslc_res hash_final(const EVP_MD_CTX *ctx, uint8_t *out, size_t cap, size_t n) {
  AWSLC_BEGIN(res);
  EVP_MD_CTX tmp;
  EVP_MD_CTX_init(&tmp);
  res.rc = AWSLC_FAIL;
  int ok;
  if (!EVP_MD_CTX_copy_ex(&tmp, ctx)) {
    goto out;
  }
  // Class service: the bracket holds the final, where the module rates the digest (sha*.c, sha3.c).
  if (n == 0) {
    unsigned int len = 0;
    if (cap < EVP_MAX_MD_SIZE) {
      goto out;
    }
    AWSLC_SERVICE(res, ok, EVP_DigestFinal_ex(&tmp, out, &len));
    if (!ok) {
      goto out;
    }
    res.outlen = len;
  } else {
    AWSLC_SERVICE(res, ok, EVP_DigestFinalXOF(&tmp, out, n));
    if (!ok) {
      goto out;
    }
    res.outlen = n;
  }
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_MD_CTX_cleanse(&tmp);
  EVP_MD_CTX_cleanup(&tmp);
  AWSLC_END(res);
}

awslc_res awslc_hash_sum(const EVP_MD_CTX *ctx, uint8_t *out, size_t cap) { return hash_final(ctx, out, cap, 0); }

awslc_res awslc_hash_xof(const EVP_MD_CTX *ctx, uint8_t *out, size_t n) {
  if (n == 0) {
    AWSLC_BEGIN(res);
    res.rc = AWSLC_FAIL;
    AWSLC_END(res);
  }
  return hash_final(ctx, out, 0, n);
}

awslc_res awslc_hash_reset(EVP_MD_CTX *ctx, int id) {
  AWSLC_BEGIN(res);
  const EVP_MD *md = awslc_digest(id);
  res.rc = AWSLC_FAIL;
  if (md == NULL) {
    goto out;
  }
  // Wipe and free the old state first (EVP_MD_CTX_cleanse leaves ctx freshly initialised), so nothing of
  // the previous message is left in memory the new one does not overwrite.
  EVP_MD_CTX_cleanse(ctx);
  res.rc = EVP_DigestInit_ex(ctx, md, NULL) ? AWSLC_OK : AWSLC_FAIL;
out:
  AWSLC_END(res);
}

void awslc_hash_free(EVP_MD_CTX *ctx) {
  if (ctx == NULL) {
    return;
  }
  EVP_MD_CTX_cleanse(ctx);
  EVP_MD_CTX_free(ctx);
}

awslc_res awslc_digest_oneshot(int id, const uint8_t *p, size_t n, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  const EVP_MD *md = awslc_digest(id);
  EVP_MD_CTX ctx;
  EVP_MD_CTX_init(&ctx);
  unsigned int len = 0;
  res.rc = AWSLC_FAIL;
  int ok;
  if (md == NULL || (EVP_MD_flags(md) & EVP_MD_FLAG_XOF) || cap < EVP_MAX_MD_SIZE) {
    goto out;
  }
  AWSLC_SERVICE(res, ok,
                EVP_DigestInit_ex(&ctx, md, NULL) && EVP_DigestUpdate(&ctx, p, n) && EVP_DigestFinal_ex(&ctx, out, &len));
  if (!ok) {
    goto out;
  }
  res.outlen = len;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_MD_CTX_cleanse(&ctx);
  EVP_MD_CTX_cleanup(&ctx);
  AWSLC_END(res);
}

awslc_res awslc_digest_xof_oneshot(int id, const uint8_t *p, size_t n, uint8_t *out, size_t outn) {
  AWSLC_BEGIN(res);
  const EVP_MD *md = awslc_digest(id);
  EVP_MD_CTX ctx;
  EVP_MD_CTX_init(&ctx);
  res.rc = AWSLC_FAIL;
  int ok;
  if (md == NULL || !(EVP_MD_flags(md) & EVP_MD_FLAG_XOF) || outn == 0) {
    goto out;
  }
  AWSLC_SERVICE(res, ok,
                EVP_DigestInit_ex(&ctx, md, NULL) && EVP_DigestUpdate(&ctx, p, n) && EVP_DigestFinalXOF(&ctx, out, outn));
  if (!ok) {
    goto out;
  }
  res.outlen = outn;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_MD_CTX_cleanse(&ctx);
  EVP_MD_CTX_cleanup(&ctx);
  AWSLC_END(res);
}

// ---- MACs ----

// mac_cmac_cipher is the CBC cipher CMAC_Init takes for a CMAC over cipher id alg: AES-128/192/256-CBC.
static const EVP_CIPHER *mac_cmac_cipher(int alg) {
  switch (alg) {
    case 7: return EVP_aes_128_cbc();
    case 8: return EVP_aes_192_cbc();
    case 9: return EVP_aes_256_cbc();
    default: return NULL;
  }
}

// cmac_free wipes a CMAC context's AES key schedule and frees the context. CMAC_CTX_free cleanses the
// subkeys and the partial block, but the key schedule sits in the inner cipher ctx's cipher_data, which
// AWS-LC frees without a cleanse of its own (EVP_CIPHER_CTX_cleanup), relying on OPENSSL_free's wipe (F-06,
// open). An AES-256 schedule begins with the raw key, so the shim overwrites it first, through the public API:
// keying the same cipher again with an all-zero key rewrites the schedule in place. With AWS-LC's free made
// a plain free, TestResidueMACKeyAfterClose found two copies of the key's tail without this (the MAC's and
// Sum's copy) and none with it.
static void cmac_free(CMAC_CTX *c) {
  if (c == NULL) {
    return;
  }
  EVP_CIPHER_CTX *cc = CMAC_CTX_get0_cipher_ctx(c);
  if (cc != NULL && EVP_CIPHER_CTX_cipher(cc) != NULL) {
    static const uint8_t zero[EVP_MAX_KEY_LENGTH] = {0};
    ERR_set_mark();
    if (!EVP_EncryptInit_ex(cc, NULL, NULL, zero, NULL)) {
      ERR_pop_to_mark();  // cannot fail for an initialised AES ctx; drop only what this call may have added
    }
  }
  CMAC_CTX_free(c);
}

// awslc_hmac is the C object behind an HMAC MAC (D-18 item 5): work takes the message; tmpl is keyed once in
// awslc_mac_new and never written to again, and Reset copies it over work. Neither the module nor v5.18.0 can
// re-key an HMAC_CTX from a NULL key in every state (the FIPS module keys it from an empty key once data has
// been added), so Reset never calls HMAC_Init_ex. Go keeps no copy of the key: tmpl holds only the pads.
typedef struct {
  HMAC_CTX work;
  HMAC_CTX tmpl;
} awslc_hmac;

static void hmac_free(awslc_hmac *h) {
  if (h == NULL) {
    return;
  }
  HMAC_CTX_cleanup(&h->work);  // cleanses the whole struct: key pads and state
  HMAC_CTX_cleanup(&h->tmpl);
  OPENSSL_cleanse(h, sizeof(*h));
  OPENSSL_free(h);
}

awslc_res awslc_mac_new(int kind, int alg, const uint8_t *key, size_t keylen, void **out, size_t *size,
                        size_t *block) {
  AWSLC_BEGIN(res);
  *out = NULL;
  res.rc = AWSLC_FAIL;
  if (kind == AWSLC_MAC_HMAC) {
    const EVP_MD *md = awslc_digest(alg);
    awslc_hmac *h = NULL;
    if (md == NULL || (EVP_MD_flags(md) & EVP_MD_FLAG_XOF)) {
      goto out;
    }
    h = OPENSSL_malloc(sizeof(*h));
    if (h == NULL) {
      goto out;
    }
    HMAC_CTX_init(&h->work);
    HMAC_CTX_init(&h->tmpl);
    // A zero-length key is passed as a non-NULL pointer: HMAC_Init_ex reads NULL as "reuse the old key".
    static const uint8_t empty = 0;
    if (!HMAC_Init_ex(&h->tmpl, keylen > 0 ? key : &empty, keylen, md, NULL) ||
        !HMAC_CTX_copy_ex(&h->work, &h->tmpl)) {
      hmac_free(h);
      goto out;
    }
    *size = EVP_MD_size(md);
    *block = EVP_MD_block_size(md);
    *out = h;
  } else if (kind == AWSLC_MAC_CMAC) {
    const EVP_CIPHER *c = mac_cmac_cipher(alg);
    CMAC_CTX *ctx = NULL;
    if (c == NULL || keylen != EVP_CIPHER_key_length(c)) {
      goto out;
    }
    ctx = CMAC_CTX_new();
    if (ctx == NULL || !CMAC_Init(ctx, key, keylen, c, NULL)) {
      cmac_free(ctx);
      goto out;
    }
    *size = 16;
    *block = 16;
    *out = ctx;
  } else {
    goto out;
  }
  res.rc = AWSLC_OK;
out:
  AWSLC_END(res);
}

awslc_res awslc_mac_update(int kind, void *ctx, const uint8_t *p, size_t n) {
  AWSLC_BEGIN(res);
  int ok = 0;
  if (kind == AWSLC_MAC_HMAC) {
    ok = HMAC_Update(&((awslc_hmac *)ctx)->work, p, n);
  } else if (kind == AWSLC_MAC_CMAC) {
    ok = CMAC_Update((CMAC_CTX *)ctx, p, n);
  }
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

awslc_res awslc_mac_sum(int kind, const void *ctx, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  res.rc = AWSLC_FAIL;
  if (cap < EVP_MAX_MD_SIZE) {
    goto out;
  }
  // Class service: the bracket holds the final, where the module rates the MAC (hmac.c, cmac.c); the copy
  // of the state is made before it.
  int ok = 0;
  if (kind == AWSLC_MAC_HMAC) {
    HMAC_CTX tmp;
    HMAC_CTX_init(&tmp);
    unsigned int len = 0;
    if (HMAC_CTX_copy_ex(&tmp, &((const awslc_hmac *)ctx)->work)) {
      AWSLC_SERVICE(res, ok, HMAC_Final(&tmp, out, &len));
    }
    if (ok) {
      res.outlen = len;
      res.rc = AWSLC_OK;
    }
    HMAC_CTX_cleanup(&tmp);  // cleanses the whole struct: key pads and state
  } else if (kind == AWSLC_MAC_CMAC) {
    CMAC_CTX *tmp = CMAC_CTX_new();
    size_t len = 0;
    if (tmp != NULL && CMAC_CTX_copy(tmp, (const CMAC_CTX *)ctx)) {
      AWSLC_SERVICE(res, ok, CMAC_Final(tmp, out, &len));
    }
    if (ok) {
      res.outlen = len;
      res.rc = AWSLC_OK;
    }
    cmac_free(tmp);  // the copy holds the key schedule too
  }
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  AWSLC_END(res);
}

awslc_res awslc_mac_reset(int kind, void *ctx) {
  AWSLC_BEGIN(res);
  int ok = 0;
  if (kind == AWSLC_MAC_HMAC) {
    // D-18 item 5, both flavours: copy the keyed template over the working ctx (HMAC_CTX_copy_ex, the call
    // Sum uses), never HMAC_Init_ex with a NULL key; TestMACResetKeepsKey checks it against RFC 4231 (F-70).
    awslc_hmac *h = (awslc_hmac *)ctx;
    ok = HMAC_CTX_copy_ex(&h->work, &h->tmpl);
  } else if (kind == AWSLC_MAC_CMAC) {
    ok = CMAC_Reset((CMAC_CTX *)ctx);
  }
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

void awslc_mac_free(int kind, void *ctx) {
  if (ctx == NULL) {
    return;
  }
  if (kind == AWSLC_MAC_HMAC) {
    hmac_free((awslc_hmac *)ctx);  // cleanses both ctxs
  } else if (kind == AWSLC_MAC_CMAC) {
    cmac_free((CMAC_CTX *)ctx);  // overwrites the AES key schedule, then CMAC_CTX_free
  }
}

// ---- KDFs ----

// kdf_md is the digest for a KDF: any non-XOF digest id.
static const EVP_MD *kdf_md(int id) {
  const EVP_MD *md = awslc_digest(id);
  if (md == NULL || (EVP_MD_flags(md) & EVP_MD_FLAG_XOF)) {
    return NULL;
  }
  return md;
}

#define KDF_FINISH(res, ok, out, n) \
  do {                              \
    if (ok) {                       \
      (res).rc = AWSLC_OK;          \
      (res).outlen = (n);           \
    } else {                        \
      (res).rc = AWSLC_FAIL;        \
      (res).approved = 0;           \
      OPENSSL_cleanse((out), (n));  \
    }                               \
  } while (0)

// KDF_SERVICE runs the one KDF call in the service bracket (class service), after the digest lookup.
#define KDF_SERVICE(res, ok, m, call) \
  do {                                \
    (ok) = 0;                         \
    if ((m) != NULL) {                \
      AWSLC_SERVICE(res, ok, call);   \
    }                                 \
  } while (0)

awslc_res awslc_hkdf(int md, const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                     const uint8_t *info, size_t info_len, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m, HKDF(out, n, m, secret, secret_len, salt, salt_len, info, info_len));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

awslc_res awslc_hkdf_expand(int md, const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
                            uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m, HKDF_expand(out, n, m, prk, prk_len, info, info_len));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

awslc_res awslc_pbkdf2(int md, const uint8_t *password, size_t password_len, const uint8_t *salt,
                       size_t salt_len, uint32_t iterations, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m,
              PKCS5_PBKDF2_HMAC((const char *)password, password_len, salt, salt_len, iterations, m, n, out));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

// scrypt is not an approved service of the module: its bracket moves the counter by the inner PBKDF2
// passes' count or not at all, and a strict context refuses it either way unless the move is exactly 1.
awslc_res awslc_scrypt(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                       uint64_t N, uint64_t r, uint64_t p, size_t max_mem, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  int ok;
  AWSLC_SERVICE(res, ok, EVP_PBE_scrypt((const char *)password, password_len, salt, salt_len, N, r, p, max_mem, out, n));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

awslc_res awslc_sskdf_digest(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                             size_t info_len, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m, SSKDF_digest(out, n, m, secret, secret_len, info, info_len));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

awslc_res awslc_sskdf_hmac(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                           size_t info_len, const uint8_t *salt, size_t salt_len, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m, SSKDF_hmac(out, n, m, secret, secret_len, info, info_len, salt, salt_len));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

awslc_res awslc_kbkdf_ctr_hmac(int md, const uint8_t *secret, size_t secret_len, const uint8_t *info,
                               size_t info_len, uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = kdf_md(md);
  int ok;
  KDF_SERVICE(res, ok, m, KBKDF_ctr_hmac(out, n, m, secret, secret_len, info, info_len));
  KDF_FINISH(res, ok, out, n);
  AWSLC_END(res);
}

// ---- AEAD, Cipher, KeyWrap ----


static const uint8_t awslc_zero_key[EVP_MAX_KEY_LENGTH];

// cipher_ctx_wipe overwrites the key schedule in c's cipher_data by keying c again with zeros (the struct
// that gives the data's size is internal to AWS-LC, so it cannot be cleansed directly), then cleans c up:
// EVP_CIPHER_CTX_cleanup frees cipher_data and zeroes the public struct, its IV and buffered block included.
// The error mark keeps a failure here (there is none for an initialised AES ctx) off the caller's queue.
static void cipher_ctx_wipe(EVP_CIPHER_CTX *c) {
  if (EVP_CIPHER_CTX_cipher(c) != NULL) {
    ERR_set_mark();
    (void)EVP_CipherInit_ex(c, NULL, NULL, awslc_zero_key, NULL, -1);
    ERR_pop_to_mark();
  }
  EVP_CIPHER_CTX_cleanup(c);
}

void awslc_cipher_ctx_free(EVP_CIPHER_CTX *t) {
  if (t == NULL) {
    return;
  }
  cipher_ctx_wipe(t);
  EVP_CIPHER_CTX_free(t);
  // The re-keying in cipher_ctx_wipe ran AES key-schedule code, which leaves the key in vector registers;
  // this free is a direct call, not a shim, so AWSLC_END does not clear them (awslc_clear_vector_regs).
  awslc_clear_vector_regs();
}

awslc_res awslc_aead_init(EVP_AEAD_CTX *ctx, int id, const uint8_t *key, size_t keylen, size_t taglen) {
  AWSLC_BEGIN(res);
  const EVP_AEAD *a = awslc_aead(id);
  EVP_AEAD_CTX_zero(ctx);
  res.rc = a != NULL && EVP_AEAD_CTX_init(ctx, a, key, keylen, taglen, NULL) ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

awslc_res awslc_aead_init_randnonce(EVP_AEAD_CTX *ctx, int id, const uint8_t *key, size_t keylen) {
  AWSLC_BEGIN(res);
  const EVP_AEAD *a = id == 1 ? EVP_aead_aes_128_gcm_randnonce() : id == 3 ? EVP_aead_aes_256_gcm_randnonce() : NULL;
  EVP_AEAD_CTX_zero(ctx);
  res.rc = a != NULL && EVP_AEAD_CTX_init(ctx, a, key, keylen, EVP_AEAD_DEFAULT_TAG_LENGTH, NULL) ? AWSLC_OK
                                                                                                 : AWSLC_FAIL;
  AWSLC_END(res);
}

void awslc_aead_cleanup(EVP_AEAD_CTX *ctx) { EVP_AEAD_CTX_cleanup(ctx); }

// Seal and open, class service: the bracket holds the one EVP_AEAD_CTX_seal or EVP_AEAD_CTX_open. A
// caller-nonce AES-GCM seal is not approved by the module (F-10); the _randnonce one is.
awslc_res awslc_aead_seal(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t cap, const uint8_t *nonce, size_t nlen,
                          const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen) {
  AWSLC_BEGIN(res);
  size_t n = 0;
  int ok;
  AWSLC_SERVICE(res, ok, EVP_AEAD_CTX_seal(ctx, out, &n, cap, nonce, nlen, in, inlen, ad, adlen));
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
  if (!ok) {
    res.approved = 0;
  }
  res.outlen = n;
  AWSLC_END(res);
}

awslc_res awslc_aead_open(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t cap, const uint8_t *nonce, size_t nlen,
                          const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen) {
  AWSLC_BEGIN(res);
  size_t n = 0;
  int ok;
  // EVP_AEAD_CTX_open zeroes out (all cap bytes) on any failure. Sizes were checked in Go, so a failure is a
  // ciphertext that does not authenticate.
  AWSLC_SERVICE(res, ok, EVP_AEAD_CTX_open(ctx, out, &n, cap, nonce, nlen, in, inlen, ad, adlen));
  res.rc = ok ? AWSLC_OK : AWSLC_VERIFY_FAIL;
  if (!ok) {
    res.approved = 0;
  }
  res.outlen = n;
  AWSLC_END(res);
}

awslc_res awslc_ccm_new(int id, const uint8_t *key, size_t keylen, EVP_CIPHER_CTX **out) {
  AWSLC_BEGIN(res);
  const EVP_CIPHER *c = awslc_cipher(id);
  EVP_CIPHER_CTX *t = NULL;
  *out = NULL;
  res.rc = AWSLC_FAIL;
  if (c == NULL || EVP_CIPHER_mode(c) != EVP_CIPH_CCM_MODE || keylen != EVP_CIPHER_key_length(c)) {
    goto out;
  }
  t = EVP_CIPHER_CTX_new();
  if (t == NULL || !EVP_EncryptInit_ex(t, c, NULL, key, NULL)) {
    goto out;
  }
  *out = t;
  t = NULL;
  res.rc = AWSLC_OK;
out:
  awslc_cipher_ctx_free(t);
  AWSLC_END(res);
}

// ccm_setup makes c a copy of template t for one message: direction, nonce length (L = 15 - nlen), tag length
// (and, when decrypting, the tag to check), the nonce, the message length, and the AAD. The binding always
// sets both sizes: AWS-LC's own default tag is 14 bytes (F-18).
static int ccm_setup(EVP_CIPHER_CTX *c, const EVP_CIPHER_CTX *t, int enc, size_t taglen, const uint8_t *tag,
                     const uint8_t *nonce, size_t nlen, size_t inlen, const uint8_t *ad, size_t adlen) {
  int l = 0;
  return EVP_CIPHER_CTX_copy(c, t) && EVP_CipherInit_ex(c, NULL, NULL, NULL, NULL, enc) &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, (int)nlen, NULL) &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, (int)taglen, (void *)tag) &&
         EVP_CipherInit_ex(c, NULL, NULL, NULL, nonce, enc) && EVP_CipherUpdate(c, NULL, &l, NULL, (int)inlen) &&
         (adlen == 0 || EVP_CipherUpdate(c, NULL, &l, ad, (int)adlen));
}

awslc_res awslc_ccm_seal(const EVP_CIPHER_CTX *t, size_t taglen, const uint8_t *nonce, size_t nlen,
                         const uint8_t *in, size_t inlen, const uint8_t *ad, size_t adlen, uint8_t *out) {
  AWSLC_BEGIN(res);
  EVP_CIPHER_CTX c;
  EVP_CIPHER_CTX_init(&c);
  uint8_t dummy = 0;  // CCM reads a NULL input as "finish", so an empty message passes a dummy pointer
  int l = 0;
  res.rc = AWSLC_FAIL;
  // Class service: the bracket holds the CCM encryption, which AWS-LC's EVP_CIPHER runs as several calls on
  // one copied context (the template copy, the sizes, the nonce, the data, the tag); no key is parsed here.
  int ok;
  AWSLC_SERVICE(res, ok,
                ccm_setup(&c, t, 1, taglen, NULL, nonce, nlen, inlen, ad, adlen) &&
                    EVP_CipherUpdate(&c, out, &l, inlen > 0 ? in : &dummy, (int)inlen) &&
                    EVP_CIPHER_CTX_ctrl(&c, EVP_CTRL_AEAD_GET_TAG, (int)taglen, out + inlen));
  if (!ok) {
    res.approved = 0;
    OPENSSL_cleanse(out, inlen + taglen);
    goto out;
  }
  res.outlen = inlen + taglen;
  res.rc = AWSLC_OK;
out:
  cipher_ctx_wipe(&c);
  AWSLC_END(res);
}

awslc_res awslc_ccm_open(const EVP_CIPHER_CTX *t, size_t taglen, const uint8_t *nonce, size_t nlen,
                         const uint8_t *in, size_t inlen, const uint8_t *tag, const uint8_t *ad, size_t adlen,
                         uint8_t *out) {
  AWSLC_BEGIN(res);
  EVP_CIPHER_CTX c;
  EVP_CIPHER_CTX_init(&c);
  uint8_t dummy = 0;
  int l = 0;
  // The payload update decrypts, recomputes the tag and compares it; on a mismatch AWS-LC cleanses out
  // itself, and the shim does it again for every failure. Sizes were checked in Go, so every failure here
  // is a ciphertext that does not authenticate. Class service: the bracket holds the CCM decryption, as in
  // awslc_ccm_seal.
  int ok;
  AWSLC_SERVICE(res, ok,
                ccm_setup(&c, t, 0, taglen, tag, nonce, nlen, inlen, ad, adlen) &&
                    EVP_CipherUpdate(&c, inlen > 0 ? out : &dummy, &l, inlen > 0 ? in : &dummy, (int)inlen));
  if (!ok) {
    res.approved = 0;
    if (inlen > 0) {
      OPENSSL_cleanse(out, inlen);
    }
    res.rc = AWSLC_VERIFY_FAIL;
    goto out;
  }
  res.outlen = inlen;
  res.rc = AWSLC_OK;
out:
  cipher_ctx_wipe(&c);
  AWSLC_END(res);
}

awslc_res awslc_cipher_new(int id, const uint8_t *key, size_t keylen, int nopad, EVP_CIPHER_CTX **enc,
                           EVP_CIPHER_CTX **dec) {
  AWSLC_BEGIN(res);
  const EVP_CIPHER *c = awslc_cipher(id);
  EVP_CIPHER_CTX *e = NULL, *d = NULL;
  *enc = NULL;
  *dec = NULL;
  res.rc = AWSLC_FAIL;
  if (c == NULL || keylen != EVP_CIPHER_key_length(c)) {
    goto out;
  }
  int mode = EVP_CIPHER_mode(c);
  if (mode != EVP_CIPH_CBC_MODE && mode != EVP_CIPH_CTR_MODE) {
    goto out;
  }
  e = EVP_CIPHER_CTX_new();
  if (e == NULL || !EVP_EncryptInit_ex(e, c, NULL, key, NULL) || !EVP_CIPHER_CTX_set_padding(e, !nopad)) {
    goto out;
  }
  if (mode == EVP_CIPH_CBC_MODE) {
    d = EVP_CIPHER_CTX_new();
    if (d == NULL || !EVP_DecryptInit_ex(d, c, NULL, key, NULL) || !EVP_CIPHER_CTX_set_padding(d, !nopad)) {
      goto out;
    }
  }
  *enc = e;
  *dec = d;
  e = d = NULL;
  res.rc = AWSLC_OK;
out:
  awslc_cipher_ctx_free(e);
  awslc_cipher_ctx_free(d);
  AWSLC_END(res);
}

awslc_res awslc_cipher_run(const EVP_CIPHER_CTX *t, int decrypt, const uint8_t *iv, const uint8_t *in,
                           size_t inlen, uint8_t *out) {
  AWSLC_BEGIN(res);
  EVP_CIPHER_CTX c;
  EVP_CIPHER_CTX_init(&c);
  int n = 0, m = 0, ok = 0;
  // Class service: the bracket holds Update and Final, where the module rates AES-CBC and AES-CTR (cipher.c,
  // EVP_Cipher_verify_service_indicator); the template copy and the IV are set before it.
  if (EVP_CIPHER_CTX_copy(&c, t) && EVP_CipherInit_ex(&c, NULL, NULL, NULL, iv, -1)) {
    AWSLC_SERVICE(res, ok, EVP_CipherUpdate(&c, out, &n, in, (int)inlen) && EVP_CipherFinal_ex(&c, out + n, &m));
  }
  if (!ok) {
    res.approved = 0;
    if (decrypt) {
      // Update has already written the decrypted blocks into out; none of them may stay. Lengths were
      // checked in Go, so the failure is bad padding.
      OPENSSL_cleanse(out, inlen);
      res.rc = AWSLC_VERIFY_FAIL;
    } else {
      res.rc = AWSLC_FAIL;
    }
    goto out;
  }
  res.outlen = (size_t)n + (size_t)m;
  if (decrypt && res.outlen < inlen) {
    OPENSSL_cleanse(out + res.outlen, inlen - res.outlen);  // the padding Update wrote and Final dropped
  }
  res.rc = AWSLC_OK;
out:
  cipher_ctx_wipe(&c);
  AWSLC_END(res);
}

#define AWSLC_KW_SLOT ((sizeof(AES_KEY) + 15) & ~(size_t)15)

size_t awslc_keywrap_size(void) { return 2 * AWSLC_KW_SLOT; }

awslc_res awslc_keywrap_init(uint8_t *ks, const uint8_t *kek, size_t keklen) {
  AWSLC_BEGIN(res);
  AES_KEY *e = (AES_KEY *)ks, *d = (AES_KEY *)(ks + AWSLC_KW_SLOT);
  unsigned bits = (unsigned)(keklen * 8);
  int ok = (keklen == 16 || keklen == 24 || keklen == 32) && AES_set_encrypt_key(kek, bits, e) == 0 &&
           AES_set_decrypt_key(kek, bits, d) == 0;
  if (!ok) {
    OPENSSL_cleanse(ks, awslc_keywrap_size());
  }
  res.rc = ok ? AWSLC_OK : AWSLC_FAIL;
  AWSLC_END(res);
}

// kwp_wrap is RFC 5649 §4.1 wrap with the padding done here, in out, instead of by AES_wrap_key_padded. For an
// input of more than 8 bytes, AES_wrap_key_padded copies it into a buffer of its own from OPENSSL_malloc and
// frees that with OPENSSL_free, which wipes only under AWS-LC's default allocator (crypto/fipsmodule/aes/
// key_wrap.c, crypto/mem.c): the payload, a key, would stay in freed memory under any other. Here the padded
// payload is built at out + 8, the caller's Go buffer of padded_len + 8 bytes, and AES_wrap_key runs on it in
// place (it moves its input with memmove first, key_wrap.c), so no copy of the payload is left that the shim
// does not own. Inputs of 1 to 8 bytes, which AES_wrap_key_padded encrypts as one block on its stack, and
// therefore without an allocation, go to it unchanged. Returns 1 and sets *outlen on success.
static int kwp_wrap(const AES_KEY *key, uint8_t *out, size_t cap, size_t *outlen, const uint8_t *in,
                    size_t inlen) {
  if (inlen <= 8) {
    return AES_wrap_key_padded(key, out, outlen, cap, in, inlen);
  }
  // Go checked 8 < inlen <= MaxInt32 - 16 and cap == padded_len + 8.
  const size_t padded_len = (inlen + 7) & ~(size_t)7;
  if (inlen > 0xffffffffu || cap != padded_len + 8) {
    return 0;
  }
  // The alternative initial value: 0xA65959A6, then the payload length as 32 bits big-endian (RFC 5649 §3).
  const uint8_t aiv[8] = {0xa6, 0x59, 0x59, 0xa6, (uint8_t)(inlen >> 24), (uint8_t)(inlen >> 16),
                          (uint8_t)(inlen >> 8), (uint8_t)inlen};
  memset(out + 8 + padded_len - 8, 0, 8);  // the zero padding (at least the last block's tail)
  memcpy(out + 8, in, inlen);
  int n = AES_wrap_key(key, aiv, out, out + 8, padded_len);
  if (n < 0) {
    return 0;
  }
  *outlen = (size_t)n;
  return 1;
}

awslc_res awslc_keywrap_run(const uint8_t *ks, int padded, int wrap, const uint8_t *in, size_t inlen, uint8_t *out,
                            size_t cap) {
  AWSLC_BEGIN(res);
  const AES_KEY *e = (const AES_KEY *)ks, *d = (const AES_KEY *)(ks + AWSLC_KW_SLOT);
  size_t n = 0;
  int ok;
  // Class service: the bracket holds the one wrap or unwrap (key_wrap.c updates the indicator on success).
  if (!padded) {
    int r;
    AWSLC_SERVICE(res, r, wrap ? AES_wrap_key(e, NULL, out, in, inlen) : AES_unwrap_key(d, NULL, out, in, inlen));
    ok = r > 0;
    n = ok ? (size_t)r : 0;
  } else {
    AWSLC_SERVICE(res, ok,
                  wrap ? kwp_wrap(e, out, cap, &n, in, inlen) : AES_unwrap_key_padded(d, out, &n, cap, in, inlen));
  }
  if (!ok || n > cap) {
    res.approved = 0;
    // An unwrap writes the candidate key before it checks the integrity value: wipe it. Sizes were checked
    // in Go, so a failed unwrap is input that does not authenticate.
    OPENSSL_cleanse(out, cap);
    res.rc = wrap ? AWSLC_FAIL : AWSLC_VERIFY_FAIL;
    goto out;
  }
  if (n < cap) {
    OPENSSL_cleanse(out + n, cap - n);
  }
  res.outlen = n;
  res.rc = AWSLC_OK;
out:
  AWSLC_END(res);
}

// ---- RSA-OAEP, KEM, key agreement ----
//
// Class service: each bracket holds the one EVP_PKEY_encrypt, EVP_PKEY_decrypt, EVP_PKEY_encapsulate,
// EVP_PKEY_decapsulate or EVP_PKEY_derive call; the ctx is set up before it and freed after. Outputs go
// straight into the caller's buffer and are wiped on failure.

awslc_res awslc_oaep(EVP_PKEY *key, int decrypt, int md, int mgf1, uint8_t *label, size_t label_len,
                     int *label_taken, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  const EVP_MD *m = awslc_digest(md), *g = awslc_digest(mgf1);
  EVP_PKEY_CTX *ctx = NULL;
  size_t n = cap;
  int rc = 0;
  *label_taken = 0;
  res.rc = AWSLC_FAIL;
  if (m == NULL || g == NULL || EVP_PKEY_id(key) != EVP_PKEY_RSA) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    goto out;
  }
  ctx = EVP_PKEY_CTX_new(key, NULL);
  if (ctx == NULL || !(decrypt ? EVP_PKEY_decrypt_init(ctx) : EVP_PKEY_encrypt_init(ctx)) ||
      !EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) || !EVP_PKEY_CTX_set_rsa_oaep_md(ctx, m) ||
      !EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, g)) {
    goto out;
  }
  if (label != NULL) {
    if (!EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, label, label_len)) {
      goto out;  // ownership stays with the caller's arena
    }
    *label_taken = 1;  // the ctx frees it now
  }
  if (decrypt) {
    AWSLC_SERVICE(res, rc, EVP_PKEY_decrypt(ctx, out, &n, in, inlen));
  } else {
    AWSLC_SERVICE(res, rc, EVP_PKEY_encrypt(ctx, out, &n, in, inlen));
  }
  if (rc != 1 || n > cap) {
    OPENSSL_cleanse(out, cap);
    if (decrypt) {
      // R15: a decryption failure carries no detail, so no entry can tell a bad padding from a wrong label.
      ERR_clear_error();
      res.rc = AWSLC_VERIFY_FAIL;
    }
    goto out;
  }
  res.outlen = n;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  AWSLC_END(res);
}

awslc_res awslc_kem_encapsulate(EVP_PKEY *key, uint8_t *ct, size_t ctcap, uint8_t *ss, size_t sscap,
                                size_t *sslen) {
  AWSLC_BEGIN(res);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  size_t ctlen = ctcap;
  int rc = 0;
  *sslen = sscap;
  res.rc = AWSLC_FAIL;
  if (ctx == NULL) {
    goto out;
  }
  AWSLC_SERVICE(res, rc, EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, sslen));
  if (rc != 1 || ctlen > ctcap || *sslen > sscap) {
    OPENSSL_cleanse(ct, ctcap);
    OPENSSL_cleanse(ss, sscap);
    *sslen = 0;
    goto out;
  }
  res.outlen = ctlen;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  AWSLC_END(res);
}

awslc_res awslc_kem_decapsulate(EVP_PKEY *key, const uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sscap) {
  AWSLC_BEGIN(res);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  size_t n = sscap;
  int rc = 0;
  res.rc = AWSLC_FAIL;
  if (ctx == NULL) {
    goto out;
  }
  AWSLC_SERVICE(res, rc, EVP_PKEY_decapsulate(ctx, ss, &n, ct, ctlen));
  if (rc != 1 || n > sscap) {
    OPENSSL_cleanse(ss, sscap);
    goto out;
  }
  // sscap is the whole SecureBuffer for DecapsulateInto: the rest of it is zeroed (D-17 item 1), so what a
  // reused buffer held before does not stay next to the new secret.
  if (n < sscap) {
    OPENSSL_cleanse(ss + n, sscap - n);
  }
  res.outlen = n;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  AWSLC_END(res);
}

awslc_res awslc_derive(EVP_PKEY *key, EVP_PKEY *peer, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  size_t n = cap;
  int rc = 0;
  res.rc = AWSLC_FAIL;
  // set_peer checks the peer's type and parameters (the curve) against the key; an EC peer key was checked
  // on the curve when it was parsed.
  if (ctx == NULL || !EVP_PKEY_derive_init(ctx) || !EVP_PKEY_derive_set_peer(ctx, peer)) {
    goto out;
  }
  AWSLC_SERVICE(res, rc, EVP_PKEY_derive(ctx, out, &n));
  if (rc != 1 || n != cap) {
    OPENSSL_cleanse(out, cap);
    goto out;
  }
  res.outlen = n;
  res.rc = AWSLC_OK;
out:
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  AWSLC_END(res);
}

// ---- Secure export ----

#include <openssl/rand.h>

awslc_res awslc_rand_into(uint8_t *out, size_t n) {
  AWSLC_BEGIN(res);
  int rc;
  AWSLC_SERVICE(res, rc, RAND_bytes(out, n));
  res.rc = rc == 1 ? AWSLC_OK : AWSLC_FAIL;
  if (res.rc != AWSLC_OK) {
    res.approved = 0;
    OPENSSL_cleanse(out, n);
  } else {
    res.outlen = n;
  }
  AWSLC_END(res);
}

// pkcs8_on_stack writes the PKCS#8 awslc_marshal_pkcs8 makes for key into buf (AWSLC_MARSHAL_CAP bytes, the
// caller's stack) through a fixed CBB, which never allocates, and returns its length, or 0 with buf wiped.
static size_t pkcs8_on_stack(const EVP_PKEY *key, uint8_t *buf) {
  CBB cbb;
  size_t len = 0;
  int ok = CBB_init_fixed(&cbb, buf, AWSLC_MARSHAL_CAP);
  ok = ok && (EVP_PKEY_id(key) == EVP_PKEY_PQDSA ? marshal_mldsa(&cbb, key) : EVP_marshal_private_key(&cbb, key));
  ok = ok && CBB_finish(&cbb, NULL, &len);
  if (!ok || len == 0) {
    CBB_cleanup(&cbb);
    OPENSSL_cleanse(buf, AWSLC_MARSHAL_CAP);
    return 0;
  }
  return len;
}

awslc_res awslc_marshal_pkcs8_into(const EVP_PKEY *key, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  uint8_t buf[AWSLC_MARSHAL_CAP];
  size_t len = pkcs8_on_stack(key, buf);
  res.rc = AWSLC_FAIL;
  if (len == 0) {
    goto out;
  }
  if (len > cap) {
    OPENSSL_PUT_ERROR(EVP, EVP_R_BUFFER_TOO_SMALL);  // nothing written to out
    goto out;
  }
  // A byte at a time through volatile pointers, not memcpy, as awslc_arena_copy: memcpy leaves its last bytes
  // in a vector register (AWSLC_END clears them too).
  const volatile uint8_t *s = buf;
  volatile uint8_t *d = out;
  for (size_t i = 0; i < len; i++) {
    d[i] = s[i];
  }
  // cap is the whole SecureBuffer: the rest of it is zeroed (D-17 item 3), so what a reused buffer held
  // before (another key's DER) does not stay after this one.
  if (len < cap) {
    OPENSSL_cleanse(out + len, cap - len);
  }
  res.outlen = len;
  res.rc = AWSLC_OK;
out:
  OPENSSL_cleanse(buf, sizeof(buf));
  AWSLC_END(res);
}

awslc_res awslc_marshal_pkcs8_wrapped(const EVP_PKEY *key, const uint8_t *ks, uint8_t *out, size_t cap) {
  AWSLC_BEGIN(res);
  uint8_t buf[AWSLC_MARSHAL_CAP];
  size_t len = pkcs8_on_stack(key, buf), n = 0;
  res.rc = AWSLC_FAIL;
  if (len == 0) {
    goto out;
  }
  // RFC 5649: the DER padded to whole 8-byte blocks, plus the 8-byte integrity block. kwp_wrap builds the
  // padded payload in out itself (no allocation) and wraps it in place.
  size_t wrapped = ((len + 7) & ~(size_t)7) + 8;
  int ok = 0;
  // Class service: the bracket holds the key wrap only; the marshal above is passthrough (D-12).
  if (wrapped <= cap) {
    AWSLC_SERVICE(res, ok, kwp_wrap((const AES_KEY *)ks, out, wrapped, &n, buf, len));
  }
  if (!ok || n != wrapped) {
    res.approved = 0;
    OPENSSL_cleanse(out, cap);
    goto out;
  }
  res.outlen = n;
  res.rc = AWSLC_OK;
out:
  OPENSSL_cleanse(buf, sizeof(buf));
  AWSLC_END(res);
}
