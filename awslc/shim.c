//go:build cgo

// shim.c: the C shims of package awslc. See shim.h for the contract every shim follows.

#include "shim.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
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
      *nid = EVP_CIPHER_nid(c);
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
      switch (EVP_PKEY_pqdsa_get_type(key)) {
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
  if (finish_key(&k, out, info)) {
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
static int marshal_mldsa(CBB *out, const EVP_PKEY *key) {
  size_t seedlen = 0, privlen = 0;
  int have_seed = EVP_PKEY_get_private_seed(key, NULL, &seedlen) == 1;
  ERR_clear_error();
  if (EVP_PKEY_get_raw_private_key(key, NULL, &privlen) != 1) {
    return 0;
  }
  CBB pkcs8, algorithm, pk, seq, oct;
  uint8_t *dst;
  size_t n;
  if (!CBB_add_asn1(out, &pkcs8, CBS_ASN1_SEQUENCE) || !CBB_add_asn1_uint64(&pkcs8, 0) ||
      !CBB_add_asn1(&pkcs8, &algorithm, CBS_ASN1_SEQUENCE) ||
      !OBJ_nid2cbb(&algorithm, EVP_PKEY_pqdsa_get_type(key)) ||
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
    if (EVP_PKEY_get_private_seed(key, dst, &n) != 1 || n != seedlen) {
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

#define AWSLC_MARSHAL_CAP 12288  // > PKCS#8 of RSA-16384 (about 9.4 KiB) and of ML-DSA-87 (4962 bytes)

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
