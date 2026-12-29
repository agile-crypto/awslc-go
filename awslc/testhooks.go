//go:build cgo

package awslc

// Test hooks. cgo is not allowed in _test.go files, so the C side of the tests lives here, in unexported
// functions whose names start with test. Nothing in the package's API calls them.

/*
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/aes.h>
#include <openssl/mem.h>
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

// ---- Arena free log ----
//
// The log is kept in C and filled by the hook awslc_arena_free calls just before each destructor, after any
// wipe; Go reads it after the free. No Go code runs inside awslc_arena_free, so free stays one cgo call.

#define AWSLC_TEST_LOG_MAX 64
typedef struct { void *p; int kind; size_t len; size_t nonzero; } awslc_test_free_entry;
static awslc_test_free_entry awslc_test_log[AWSLC_TEST_LOG_MAX];
static size_t awslc_test_log_n;

static void awslc_test_free_hook(void *p, int kind, size_t len) {
  if (awslc_test_log_n == AWSLC_TEST_LOG_MAX) return;
  size_t nz = 0;
  if (kind == AWSLC_OWN_BYTES || kind == AWSLC_OWN_SECRET || kind == AWSLC_OWN_OSSLBUF) {
    const uint8_t *b = p;
    for (size_t i = 0; i < len; i++) nz += b[i] != 0;
  }
  awslc_test_free_entry e = {p, kind, len, nz};
  awslc_test_log[awslc_test_log_n++] = e;
}

static void awslc_test_log_start(void) {
  awslc_test_log_n = 0;
  awslc_arena_set_free_hook(awslc_test_free_hook);
}

static size_t awslc_test_log_stop(void) {
  awslc_arena_set_free_hook(NULL);
  return awslc_test_log_n;
}

static void awslc_test_log_entry(size_t i, void **p, int *kind, size_t *len, size_t *nonzero) {
  *p = awslc_test_log[i].p;
  *kind = awslc_test_log[i].kind;
  *len = awslc_test_log[i].len;
  *nonzero = awslc_test_log[i].nonzero;
}

// A library-style output buffer (OPENSSL_malloc), for the OSSLBUF kind.
static void *awslc_test_new_osslbuf(size_t n, int fill) {
  void *p = OPENSSL_malloc(n);
  if (p != NULL) memset(p, fill, n);
  return p;
}
static int awslc_test_osslbuf_byte(const void *p, size_t i) { return ((const uint8_t *)p)[i]; }
static void awslc_test_free_ossl(void *p) { OPENSSL_free(p); }

// awslc_test_plant_plain_free copies n bytes into a malloc'd buffer and frees it with plain free(), with no
// wipe: the leak the residue scanner must be able to see.
static void awslc_test_plant_plain_free(const uint8_t *src, size_t n) {
  uint8_t *p = malloc(n);
  if (p == NULL) abort();
  memcpy(p, src, n);
  __asm__ __volatile__("" : : "r"(p) : "memory");  // keep the copy from being optimised away
  free(p);
}

// AWS-LC's own OPENSSL_free wipes every allocation (crypto/mem.c, OPENSSL_free), which hides whether the
// arena wiped first. awslc_test_plain_mem replaces OPENSSL_malloc, realloc and free with plain libc calls
// that do not wipe (CRYPTO_set_mem_functions), so that a residue test measures the arena's own wipe. It
// can be set once per process, before anything allocated with the default is freed: residue children only.
static void *awslc_test_malloc(size_t n, const char *f, int l) { (void)f, (void)l; return malloc(n); }
static void *awslc_test_realloc(void *p, size_t n, const char *f, int l) { (void)f, (void)l; return realloc(p, n); }
static void awslc_test_free(void *p, const char *f, int l) { (void)f, (void)l; free(p); }
static int awslc_test_plain_mem(void) {
  return CRYPTO_set_mem_functions(awslc_test_malloc, awslc_test_realloc, awslc_test_free);
}

// awslc_test_signal_self sends SIGURG (the Go runtime's preemption signal, which it takes and ignores when
// it did not ask for it) to the calling thread. The kernel saves the thread's registers in a signal frame on
// its signal stack, a Go heap mapping the residue scanner reads: whatever a C call left in a register lands
// in scanned memory, as it does when the runtime preempts the thread by chance.
#include <pthread.h>
#include <signal.h>
static void awslc_test_signal_self(void) { pthread_kill(pthread_self(), SIGURG); }

// awslc_test_abort calls abort(), as AWS-LC does on the paths F-08 lists: the control of
// TestHostileInputsInChildProcess, which must see the child die.
static void awslc_test_abort(void) { abort(); }

// ---- Counting allocator (TestAllocationBalance) ----
//
// AWS-LC's allocator hook, CRYPTO_set_mem_functions, routes every OPENSSL_malloc, OPENSSL_realloc and
// OPENSSL_free through three functions; it can be set once per process, before memory from the default
// allocator is freed, so only a child process installs it. These count the live allocations and bytes, and
// keep what the default allocator does: an 8-byte size prefix (OPENSSL_MALLOC_PREFIX, so a block the default
// allocated before the switch is still freed correctly) and a wipe before the free (crypto/mem.c,
// OPENSSL_free), so the code under test sees no difference. Such a block is not told apart from ours, though:
// freeing or reallocating it subtracts 1 and its size from live and bytes, which never counted it (a tag in a
// wider prefix of our own could not be read safely in front of the default's 8-byte prefix). The test reads
// differences, never absolutes, over loops run after a warm-up: a pre-switch block freed inside a measured
// loop shows as an imbalance, or could offset a leak of exactly as many blocks and bytes.
#include <stdatomic.h>
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#include <sanitizer/asan_interface.h>
#endif
#endif
#define AWSLC_COUNT_PREFIX 8
static atomic_llong awslc_count_live, awslc_count_bytes, awslc_count_total;
static void *awslc_count_malloc(size_t n, const char *f, int l) {
  (void)f, (void)l;
  if (n + AWSLC_COUNT_PREFIX < n) return NULL;
  uint8_t *p = malloc(n + AWSLC_COUNT_PREFIX);
  if (p == NULL) return NULL;
  *(size_t *)p = n;
  atomic_fetch_add(&awslc_count_live, 1);
  atomic_fetch_add(&awslc_count_bytes, (long long)n);
  atomic_fetch_add(&awslc_count_total, 1);
  return p + AWSLC_COUNT_PREFIX;
}
static void awslc_count_free(void *q, const char *f, int l) {
  (void)f, (void)l;
  if (q == NULL) return;
  uint8_t *p = (uint8_t *)q - AWSLC_COUNT_PREFIX;
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
  __asan_unpoison_memory_region(p, AWSLC_COUNT_PREFIX);  // the default allocator poisons its prefix
#endif
#endif
  size_t n = *(size_t *)p;
  OPENSSL_cleanse(p, n + AWSLC_COUNT_PREFIX);
  free(p);
  atomic_fetch_sub(&awslc_count_live, 1);
  atomic_fetch_sub(&awslc_count_bytes, (long long)n);
}
static void *awslc_count_realloc(void *q, size_t n, const char *f, int l) {
  if (q == NULL) return awslc_count_malloc(n, f, l);
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
  __asan_unpoison_memory_region((uint8_t *)q - AWSLC_COUNT_PREFIX, AWSLC_COUNT_PREFIX);
#endif
#endif
  size_t old = *(size_t *)((uint8_t *)q - AWSLC_COUNT_PREFIX);
  void *r = awslc_count_malloc(n, f, l);
  if (r == NULL) return NULL;
  memcpy(r, q, old < n ? old : n);
  awslc_count_free(q, f, l);
  return r;
}
static int awslc_test_count_mem(void) {
  return CRYPTO_set_mem_functions(awslc_count_malloc, awslc_count_realloc, awslc_count_free);
}
static void awslc_test_count_read(long long *live, long long *bytes, long long *total) {
  *live = atomic_load(&awslc_count_live);
  *bytes = atomic_load(&awslc_count_bytes);
  *total = atomic_load(&awslc_count_total);
}

// awslc_test_leave_vregs is a shim (AWSLC_BEGIN ... AWSLC_END) whose operation loads the 64 bytes at p into
// vector registers and leaves them there, as AWS-LC's SHA, AES and ChaCha20 assembly leaves key material:
// xmm12-xmm15 on x86-64, and zmm31 too where AVX-512 is present; v28-v31 on arm64. None of them is used by
// what AWSLC_END runs before its clear (the drain: ERR_* and snprintf). awslc_test_vregs_after_shim calls
// the shim and stores the same registers into dump (128 bytes) right after it returns, with nothing in
// between that uses a vector register, so dump holds what a signal frame would have saved at that moment.
// awslc_test_vregs_no_clear is the control: the same load and store with no shim, so no AWSLC_END.
#if defined(__x86_64__)
__attribute__((noinline, target("avx512f"))) static void test_load_zmm31(const uint8_t *p) {
  __asm__ volatile("vmovdqu64 (%0), %%zmm31" ::"r"(p) : "xmm31", "memory");
}
__attribute__((noinline, target("avx512f"))) static void test_store_zmm31(uint8_t *d) {
  __asm__ volatile("vmovdqu64 %%zmm31, (%0)" ::"r"(d) : "memory");
}
__attribute__((noinline)) static void test_load_xmm12_15(const uint8_t *p) {
  __asm__ volatile("movdqu (%0), %%xmm12\n\tmovdqu 16(%0), %%xmm13\n\tmovdqu 32(%0), %%xmm14\n\tmovdqu 48(%0), %%xmm15"
                   ::"r"(p) : "xmm12", "xmm13", "xmm14", "xmm15", "memory");
}
__attribute__((noinline)) static void test_store_xmm12_15(uint8_t *d) {
  __asm__ volatile("movdqu %%xmm12, (%0)\n\tmovdqu %%xmm13, 16(%0)\n\tmovdqu %%xmm14, 32(%0)\n\tmovdqu %%xmm15, 48(%0)"
                   ::"r"(d) : "memory");
}
static void test_load_vregs(const uint8_t *p) {
  test_load_xmm12_15(p);
  if (__builtin_cpu_supports("avx512f")) {
    test_load_zmm31(p);
  }
}
static void test_store_vregs(uint8_t *d) {
  test_store_xmm12_15(d);
  if (__builtin_cpu_supports("avx512f")) {
    test_store_zmm31(d + 64);
  }
}
#elif defined(__aarch64__)
__attribute__((noinline)) static void test_load_vregs(const uint8_t *p) {
  __asm__ volatile("ld1 {v28.16b, v29.16b, v30.16b, v31.16b}, [%0]" ::"r"(p) : "v28", "v29", "v30", "v31", "memory");
}
__attribute__((noinline)) static void test_store_vregs(uint8_t *d) {
  __asm__ volatile("st1 {v28.16b, v29.16b, v30.16b, v31.16b}, [%0]" ::"r"(d) : "memory");
}
#else
static void test_load_vregs(const uint8_t *p) { (void)p; }
static void test_store_vregs(uint8_t *d) { (void)d; }
#endif
__attribute__((noinline)) static awslc_res awslc_test_leave_vregs(const uint8_t *p) {
  AWSLC_BEGIN(res);
  test_load_vregs(p);
  res.rc = AWSLC_OK;
  AWSLC_END(res);
}
static int awslc_test_vregs_after_shim(const uint8_t *p, uint8_t *dump) {
  awslc_res r = awslc_test_leave_vregs(p);
  test_store_vregs(dump);
  return r.rc;
}
static void awslc_test_vregs_no_clear(const uint8_t *p, uint8_t *dump) {
  test_load_vregs(p);
  test_store_vregs(dump);
}

// awslc_test_kwp_ref wraps in with AES_wrap_key_padded under a 32-byte KEK: AWS-LC's own RFC 5649 wrap,
// the reference TestKeyWrapPaddedMatchesAWSLC compares the shim's KWP Wrap with. Tests only.
static int awslc_test_kwp_ref(const uint8_t *kek, const uint8_t *in, size_t inlen, uint8_t *out, size_t cap,
                              size_t *outlen) {
  AES_KEY k;
  int ok = AES_set_encrypt_key(kek, 256, &k) == 0 && AES_wrap_key_padded(&k, out, outlen, cap, in, inlen);
  OPENSSL_cleanse(&k, sizeof(k));
  return ok;
}

// ---- Lazy binding ----
//
// glibc binds a PLT entry the first time it is called, unless the binary was linked with -z now. Its
// resolver (_dl_runtime_resolve_xsave/xsavec on x86-64, _dl_runtime_resolve on arm64) saves the vector
// registers on the calling thread's stack and returns without wiping them: all of them on x86-64, q0-q7 on
// arm64. AWS-LC's code calls libc (memcpy, memset, calloc...) with key material still in vector registers,
// so a first call left a copy of it in dead stack, out of reach of AWSLC_END's register clear.
// awslc_test_first_plt_stack loads 64 bytes from p into the registers that resolver saves, makes the first
// call of a libc function nothing else in the binary calls (getsid), and then scans the dead stack below
// its own frame for bytes 16-63 of p, in the same C call. It returns the number of copies found. Linked
// with -z now (link.go), no PLT entry is bound lazily and it finds none. Run it once per process.
#include <unistd.h>
#if defined(__x86_64__)
#define test_load_saved_vregs test_load_vregs
#elif defined(__aarch64__)
__attribute__((noinline)) static void test_load_saved_vregs(const uint8_t *p) {
  __asm__ volatile("ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%0]" ::"r"(p) : "v0", "v1", "v2", "v3", "memory");
}
#else
static void test_load_saved_vregs(const uint8_t *p) { (void)p; }
#endif
__attribute__((noinline)) static int test_scan_dead_stack(const uint8_t *needle, size_t n) {
  volatile uint8_t marker = 0;
  const uint8_t *sp = (const uint8_t *)&marker;
  int hits = 0;
  for (const uint8_t *q = sp - 32768; q + n <= sp - 64; q++) {
    if (q[0] == needle[0] && memcmp(q, needle, n) == 0) hits++;
  }
  return hits;
}
__attribute__((noinline)) static void test_first_plt(const uint8_t *p) {
  test_load_saved_vregs(p);
  (void)getsid(0);
}
static int awslc_test_first_plt_stack(const uint8_t *p) {
  test_first_plt(p);
  return test_scan_dead_stack(p + 16, 48);
}

// ---- SecureBuffer ----

#if defined(__linux__)
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#endif

// awslc_test_secure_write writes one byte at data[off]. It first restores the default SIGSEGV action and
// disables core files, so that a write into a guard page kills the process with SIGSEGV instead of entering
// the Go runtime's signal handler.
static void awslc_test_secure_write(uint8_t *data, long off) {
#if defined(__linux__)
  struct rlimit nocore = {0, 0};
  setrlimit(RLIMIT_CORE, &nocore);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);  // no core, even when core_pattern pipes to a handler
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_DFL;
  sigaction(SIGSEGV, &sa, NULL);
  sigaction(SIGBUS, &sa, NULL);
#endif
  volatile uint8_t *v = data;
  v[off] = 0x5A;
}

static int awslc_test_set_memlock(unsigned long bytes) {
#if defined(__linux__)
  struct rlimit r = {bytes, bytes};
  if (setrlimit(RLIMIT_MEMLOCK, &r) != 0) return errno;
  return 0;
#else
  (void)bytes;
  return -1;
#endif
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

// ---- Keys ----

#include <openssl/bytestring.h>
#include <openssl/evp.h>

// awslc_test_i2d_private writes i2d_PrivateKey(key) (SEC1 for an EC key) into out (cap bytes) and returns
// its length, or -1. It is the reference F-55 compares MarshalSEC1 with.
static int awslc_test_i2d_private(const EVP_PKEY *key, uint8_t *out, size_t cap) {
  uint8_t *der = NULL;
  int n = i2d_PrivateKey(key, &der);
  ERR_clear_error();
  if (n < 0 || (size_t)n > cap) {
    OPENSSL_free(der);
    return -1;
  }
  memcpy(out, der, (size_t)n);
  OPENSSL_free(der);
  return n;
}

// awslc_test_native_pkcs8 writes AWS-LC's own EVP_marshal_private_key output into out (cap bytes) and
// returns its length, or -1: for ML-DSA the form MarshalPKCS8 does not emit (F-20).
static int awslc_test_native_pkcs8(const EVP_PKEY *key, uint8_t *out, size_t cap) {
  CBB cbb;
  uint8_t *der = NULL;
  size_t n = 0;
  int ret = -1;
  if (CBB_init(&cbb, 0) && EVP_marshal_private_key(&cbb, key) && CBB_finish(&cbb, &der, &n) && n <= cap) {
    memcpy(out, der, n);
    ret = (int)n;
  } else {
    CBB_cleanup(&cbb);
  }
  OPENSSL_free(der);
  ERR_clear_error();
  return ret;
}

// awslc_test_plant_openssl_free copies n bytes into an OPENSSL_malloc'd buffer, a byte at a time (no vector
// register keeps them), and frees it with OPENSSL_free only: the F-06 probe.
static void awslc_test_plant_openssl_free(const uint8_t *src, size_t n) {
  volatile uint8_t *p = OPENSSL_malloc(n);
  if (p == NULL) abort();
  for (size_t i = 0; i < n; i++) p[i] = src[i];
  OPENSSL_free((void *)p);
}

// ---- Signatures ----

#include <openssl/ec_key.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>

// awslc_test_pqsetter runs R18's check on a ctx made for key type id (EC with a P-256 key, or RSA keygen):
// awslc_pctx_pqdsa_set_params must fail, and the ctx must still work: for EC, an ECDSA signature over a
// SHA-256 digest from that ctx is written to sig (*siglen) for Go to verify; for RSA, keygen of rsabits on
// that ctx must succeed. *setter is the setter's return, *raw that of AWS-LC's own unchecked setter on a
// second ctx of the same kind, and *used_ok whether the ctx worked after the checked setter.
static awslc_res awslc_test_pqsetter(int id, EVP_PKEY *eckey, const uint8_t *dg, size_t dglen, uint8_t *sig,
                                     size_t *siglen, int *setter, int *raw, int *used_ok) {
  AWSLC_BEGIN(res);
  awslc_pctx p = {NULL, 0};
  EVP_PKEY_CTX *other = NULL;
  EVP_PKEY *k = NULL;
  *setter = *raw = *used_ok = -1;
  res.rc = AWSLC_FAIL;
  if (id == EVP_PKEY_EC) {
    if (!awslc_pctx_new_key(&p, eckey) || !EVP_PKEY_sign_init(p.ctx) ||
        !EVP_PKEY_CTX_set_signature_md(p.ctx, EVP_sha256())) goto out;
    other = EVP_PKEY_CTX_new(eckey, NULL);
    if (other == NULL || !EVP_PKEY_sign_init(other)) goto out;
  } else {
    if (!awslc_pctx_new_id(&p, EVP_PKEY_RSA) || !EVP_PKEY_keygen_init(p.ctx) ||
        !EVP_PKEY_CTX_set_rsa_keygen_bits(p.ctx, 2048)) goto out;
    other = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (other == NULL || !EVP_PKEY_keygen_init(other)) goto out;
  }
  *setter = awslc_pctx_pqdsa_set_params(&p, NID_MLDSA65);
  ERR_clear_error();
  *raw = EVP_PKEY_CTX_pqdsa_set_params(other, NID_MLDSA65);  // F-08: on a keyless ctx, 1 and ctx->data overwritten
  ERR_clear_error();
  if (*setter == 1) {
    // The setter let the call through: the ctx may be overwritten, and using it (an RSA keygen whose size is
    // now a pointer) may not end. Report it unused.
    *used_ok = 0;
  } else if (id == EVP_PKEY_EC) {
    *used_ok = EVP_PKEY_sign(p.ctx, sig, siglen, dg, dglen);
  } else {
    *used_ok = EVP_PKEY_keygen(p.ctx, &k) == 1 && EVP_PKEY_bits(k) == 2048;
  }
  res.rc = AWSLC_OK;
out:
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(other);
  awslc_pctx_free(&p);
  AWSLC_END(res);
}

// awslc_test_secp256k1 generates a secp256k1 key and signs and verifies msg with ECDSA-SHA256 through
// EVP_PKEY_EC (F-17). Returns 1 when all three succeed.
static int awslc_test_secp256k1(const uint8_t *msg, size_t n) {
  EC_KEY *ec = EC_KEY_new_by_curve_name(NID_secp256k1);
  EVP_PKEY *k = EVP_PKEY_new();
  EVP_MD_CTX *md = EVP_MD_CTX_new();
  uint8_t sig[128];
  size_t sl = sizeof(sig);
  int ok = ec != NULL && k != NULL && md != NULL && EC_KEY_generate_key(ec) && EVP_PKEY_assign_EC_KEY(k, ec);
  if (ok) ec = NULL;
  ok = ok && EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, k) && EVP_DigestSign(md, sig, &sl, msg, n);
  EVP_MD_CTX_free(md);
  md = EVP_MD_CTX_new();
  ok = ok && md != NULL && EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, k) &&
       EVP_DigestVerify(md, sig, sl, msg, n) == 1;
  EVP_MD_CTX_free(md);
  EC_KEY_free(ec);
  EVP_PKEY_free(k);
  ERR_clear_error();
  return ok;
}

// awslc_test_new_id reports whether EVP_PKEY_CTX_new_id(id) gives a ctx (F-39: Ed448, X448).
static int awslc_test_new_id(int id) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL);
  int ok = c != NULL;
  EVP_PKEY_CTX_free(c);
  ERR_clear_error();
  return ok;
}

static int awslc_test_id_ed448(void) { return EVP_PKEY_ED448; }
static int awslc_test_id_x448(void) { return EVP_PKEY_X448; }
static int awslc_test_id_ec(void) { return EVP_PKEY_EC; }
static int awslc_test_id_rsa(void) { return EVP_PKEY_RSA; }

// ---- KEM (asym.go) ----

#include <openssl/experimental/kem_deterministic_api.h>

// awslc_test_kemsetter is awslc_test_pqsetter for the KEM setter (R18, F-08): awslc_pctx_kem_set_params on
// an EC P-256 sign ctx or an RSA keygen ctx must fail and leave the ctx working; *raw is AWS-LC's unchecked
// EVP_PKEY_CTX_kem_set_params on a second ctx of the same kind.
static awslc_res awslc_test_kemsetter(int id, EVP_PKEY *eckey, const uint8_t *dg, size_t dglen, uint8_t *sig,
                                      size_t *siglen, int *setter, int *raw, int *used_ok) {
  AWSLC_BEGIN(res);
  awslc_pctx p = {NULL, 0};
  EVP_PKEY_CTX *other = NULL;
  EVP_PKEY *k = NULL;
  *setter = *raw = *used_ok = -1;
  res.rc = AWSLC_FAIL;
  if (id == EVP_PKEY_EC) {
    if (!awslc_pctx_new_key(&p, eckey) || !EVP_PKEY_sign_init(p.ctx) ||
        !EVP_PKEY_CTX_set_signature_md(p.ctx, EVP_sha256())) goto out;
    other = EVP_PKEY_CTX_new(eckey, NULL);
    if (other == NULL || !EVP_PKEY_sign_init(other)) goto out;
  } else {
    if (!awslc_pctx_new_id(&p, EVP_PKEY_RSA) || !EVP_PKEY_keygen_init(p.ctx) ||
        !EVP_PKEY_CTX_set_rsa_keygen_bits(p.ctx, 2048)) goto out;
    other = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (other == NULL || !EVP_PKEY_keygen_init(other)) goto out;
  }
  *setter = awslc_pctx_kem_set_params(&p, NID_MLKEM768);
  ERR_clear_error();
  *raw = EVP_PKEY_CTX_kem_set_params(other, NID_MLKEM768);  // F-08: on a keyless ctx, 1 and ctx->data overwritten
  ERR_clear_error();
  if (*setter == 1) {
    *used_ok = 0;  // the ctx may be overwritten; using it may not end
  } else if (id == EVP_PKEY_EC) {
    *used_ok = EVP_PKEY_sign(p.ctx, sig, siglen, dg, dglen);
  } else {
    *used_ok = EVP_PKEY_keygen(p.ctx, &k) == 1 && EVP_PKEY_bits(k) == 2048;
  }
  res.rc = AWSLC_OK;
out:
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(other);
  awslc_pctx_free(&p);
  AWSLC_END(res);
}

// awslc_test_mlkem_keygen generates ML-KEM key nid deterministically from the 64-byte seed d||z (FIPS 203
// ML-KEM.KeyGen_internal) and writes its encapsulation key to ek, its decapsulation key to dk and its PKCS#8
// (AWS-LC's seed form) to der, with their lengths.
static awslc_res awslc_test_mlkem_keygen(int nid, const uint8_t *seed, size_t seedlen, uint8_t *ek, size_t *eklen,
                                         uint8_t *dk, size_t *dklen, uint8_t *der, size_t *derlen) {
  AWSLC_BEGIN(res);
  awslc_pctx p = {NULL, 0};
  EVP_PKEY *k = NULL;
  CBB cbb;
  uint8_t *buf = NULL;
  size_t n = 0;
  CBB_zero(&cbb);
  res.rc = AWSLC_FAIL;
  if (!awslc_pctx_new_id(&p, EVP_PKEY_KEM) || !EVP_PKEY_keygen_init(p.ctx) || !awslc_pctx_kem_set_params(&p, nid) ||
      !EVP_PKEY_keygen_deterministic(p.ctx, &k, seed, &seedlen) || !EVP_PKEY_get_raw_public_key(k, ek, eklen) ||
      !EVP_PKEY_get_raw_private_key(k, dk, dklen) || !CBB_init(&cbb, 128) || !EVP_marshal_private_key(&cbb, k) ||
      !CBB_finish(&cbb, &buf, &n) || n > *derlen) {
    goto out;
  }
  memcpy(der, buf, n);
  *derlen = n;
  res.rc = AWSLC_OK;
out:
  CBB_cleanup(&cbb);
  OPENSSL_free(buf);
  EVP_PKEY_free(k);
  awslc_pctx_free(&p);
  AWSLC_END(res);
}

// awslc_test_mlkem_encaps encapsulates under key deterministically with the 32-byte m (FIPS 203
// ML-KEM.Encaps_internal).
static awslc_res awslc_test_mlkem_encaps(EVP_PKEY *key, const uint8_t *m, size_t mlen, uint8_t *ct, size_t *ctlen,
                                         uint8_t *ss, size_t *sslen) {
  AWSLC_BEGIN(res);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  res.rc = AWSLC_FAIL;
  if (ctx != NULL && EVP_PKEY_encapsulate_deterministic(ctx, ct, ctlen, ss, sslen, m, &mlen)) {
    res.rc = AWSLC_OK;
  }
  EVP_PKEY_CTX_free(ctx);
  AWSLC_END(res);
}
*/
import "C"

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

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

// testFreeEntry is one item awslc_arena_free released, as the C hook saw it just before the destructor.
type testFreeEntry struct {
	ptr     unsafe.Pointer
	kind    int
	len     int
	nonzero int // non-zero bytes left in a buffer kind
}

// testArenaLogStart and testArenaLogStop record what every arena free releases in between. Not for
// concurrent use: the arena tests do not run in parallel.
func testArenaLogStart() { C.awslc_test_log_start() }

func testArenaLogStop() []testFreeEntry {
	n := int(C.awslc_test_log_stop())
	out := make([]testFreeEntry, n)
	for i := range out {
		var p unsafe.Pointer
		var kind C.int
		var l, nz C.size_t
		C.awslc_test_log_entry(C.size_t(i), &p, &kind, &l, &nz)
		out[i] = testFreeEntry{p, int(kind), int(l), int(nz)}
	}
	return out
}

// testNewOSSLBuf returns an OPENSSL_malloc'd buffer of n bytes filled with fill, as a library output.
func testNewOSSLBuf(n int, fill byte) unsafe.Pointer {
	p := C.awslc_test_new_osslbuf(C.size_t(n), C.int(fill))
	if p == nil {
		panic("awslc: OPENSSL_malloc failed")
	}
	return p
}

func testOSSLBufByte(p unsafe.Pointer, i int) byte {
	return byte(C.awslc_test_osslbuf_byte(p, C.size_t(i)))
}

func testFreeOSSL(p unsafe.Pointer) { C.awslc_test_free_ossl(p) }

// testPlantPlainFree copies secret into C memory and frees it with plain free(), without a wipe.
func testPlantPlainFree(secret []byte) {
	C.awslc_test_plant_plain_free((*C.uint8_t)(unsafe.Pointer(&secret[0])), C.size_t(len(secret)))
}

// testPlainOpenSSLMem makes OPENSSL_malloc and OPENSSL_free plain malloc and free, without AWS-LC's wipe on
// free, for the rest of the process. Only for residue tests, in their child process; false when AWS-LC
// refused (the functions were already set).
func testPlainOpenSSLMem() bool { return C.awslc_test_plain_mem() == 1 }

// testCountingOpenSSLMem routes OPENSSL_malloc, realloc and free through a counting allocator that keeps the
// default's size prefix and wipe, for the rest of the process. Only in a child process; false when AWS-LC
// refused (an allocator was set already, or the OPENSSL_memory_* symbols are defined).
func testCountingOpenSSLMem() bool { return C.awslc_test_count_mem() == 1 }

// testOpenSSLMemCount reads the counting allocator: allocations live now, their bytes, and allocations made.
func testOpenSSLMemCount() (live, bytes, total int64) {
	var l, b, n C.longlong
	C.awslc_test_count_read(&l, &b, &n)
	return int64(l), int64(b), int64(n)
}

// testAbort calls C abort(): it does not return.
func testAbort() { C.awslc_test_abort() }

// testCleanupCounts returns how many AddCleanup nets ran, in total and per type.
func testCleanupCounts() (int, []string) { return cleanupCounts() }

// testResetCleanupCounts forgets the cleanups counted so far: for a control test that leaks on purpose.
func testResetCleanupCounts() {
	cleanupsRan.mu.Lock()
	cleanupsRan.by = nil
	cleanupsRan.mu.Unlock()
}

// testSignalSelf sends SIGURG to the calling thread, so that its registers are saved on its signal stack.
// The caller locks the goroutine to its thread to make that the thread of its previous cgo call.
func testSignalSelf() { C.awslc_test_signal_self() }

// testVectorRegsAfterShim runs a shim that leaves secret's 64 bytes in vector registers and returns what
// those registers hold right after the shim returned, as a signal frame would have saved them then
// (awslc_test_vregs_after_shim). ok is the shim's rc == AWSLC_OK. The dump is C memory the caller frees with
// the returned function, which wipes it first.
func testVectorRegsAfterShim(secret []byte) (dump []byte, ok bool, free func()) {
	return testVectorRegsDump(secret, true)
}

// testVectorRegsNoClear is testVectorRegsAfterShim without the shim, so without AWSLC_END's clear: the
// control that shows the dump holds what a missing clear leaves.
func testVectorRegsNoClear(secret []byte) (dump []byte, free func()) {
	dump, _, free = testVectorRegsDump(secret, false)
	return dump, free
}

// testFirstPLTStackCopies runs awslc_test_first_plt_stack on a 64-byte secret: the copies of it a first,
// lazily bound libc call left in dead stack. Meaningful once per process.
func testFirstPLTStackCopies(secret []byte) int {
	if len(secret) != 64 {
		panic("testFirstPLTStackCopies: want exactly 64 bytes")
	}
	return int(C.awslc_test_first_plt_stack((*C.uint8_t)(unsafe.Pointer(&secret[0]))))
}

func testVectorRegsDump(secret []byte, shim bool) ([]byte, bool, func()) {
	if len(secret) != 64 {
		panic("testVectorRegs: want exactly 64 bytes")
	}
	d := (*C.uint8_t)(C.calloc(128, 1))
	if d == nil {
		panic("testVectorRegs: calloc")
	}
	ok := true
	if shim {
		ok = C.awslc_test_vregs_after_shim((*C.uint8_t)(unsafe.Pointer(&secret[0])), d) == C.AWSLC_OK
	} else {
		C.awslc_test_vregs_no_clear((*C.uint8_t)(unsafe.Pointer(&secret[0])), d)
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(d)), 128), ok, func() {
		C.awslc_cleanse(unsafe.Pointer(d), 128)
		C.free(unsafe.Pointer(d))
	}
}

// testKWPWrapAWSLC wraps in (1 byte or more) under the 32-byte kek with AWS-LC's AES_wrap_key_padded.
func testKWPWrapAWSLC(kek, in []byte) []byte {
	out := make([]byte, (len(in)+7)/8*8+8)
	var n C.size_t
	if C.awslc_test_kwp_ref((*C.uint8_t)(unsafe.Pointer(&kek[0])), (*C.uint8_t)(unsafe.Pointer(&in[0])),
		C.size_t(len(in)), (*C.uint8_t)(unsafe.Pointer(&out[0])), C.size_t(len(out)), &n) != 1 {
		return nil
	}
	return out[:n]
}

// testSecureLive returns the balance counter: SecureBuffers made and not released.
func testSecureLive() int64 { return secureLive.Load() }

// testSecureWrite writes one byte at offset off from the buffer's first byte, with SIGSEGV set to its
// default action: a write into a guard page kills the process.
func testSecureWrite(b *SecureBuffer, off int) {
	b.mu.Lock()
	data := b.data
	b.mu.Unlock()
	C.awslc_test_secure_write(data, C.long(off))
}

// testSecureCloseKeepMapped closes b as Close does (wipe, unlock, counter) but leaves the data pages mapped.
// It returns a read-only view of them and a function that unmaps them; the caller must call it.
func testSecureCloseKeepMapped(b *SecureBuffer) (view []byte, unmap func()) {
	b.mu.Lock()
	data, n := b.data, b.n
	b.mu.Unlock()
	if err := b.close(true); err != nil {
		panic(err)
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(data)), testSecureDataLen(n)), func() {
		C.awslc_secure_unmap(data, C.size_t(n))
	}
}

// testSecureDataLen is the size of a buffer's data mapping: n rounded up to whole pages.
func testSecureDataLen(n int) int {
	pg := os.Getpagesize()
	return (n + pg - 1) / pg * pg
}

// testSetMemlockLimit sets RLIMIT_MEMLOCK of this process.
func testSetMemlockLimit(bytes uint64) error {
	if e := C.awslc_test_set_memlock(C.ulong(bytes)); e != 0 {
		return syscall.Errno(e)
	}
	return nil
}

// Kinds of name for testNameInfo: AWSLC_NAME_* in shim.h.
const (
	nameKindDigest = int(C.AWSLC_NAME_DIGEST)
	nameKindCipher = int(C.AWSLC_NAME_CIPHER)
	nameKindMAC    = int(C.AWSLC_NAME_MAC)
	nameKindKey    = int(C.AWSLC_NAME_KEY)
	nameKindCurve  = int(C.AWSLC_NAME_CURVE)
)

// testNameInfo resolves (kind, id) through the C switch: NID, size, short name, known.
func testNameInfo(kind, id int) (nid, size int, sn string, ok bool) {
	var n, s C.int
	var p *C.char
	ok = C.awslc_name_info(C.int(kind), C.int(id), &n, &s, &p) == 1
	if p != nil {
		sn = C.GoString(p)
	}
	return int(n), int(s), sn, ok
}

// testKeyBytes runs a C hook that writes up to 16 KiB about k and returns what it wrote, or nil.
func testKeyBytes(k *Key, f func(p *C.EVP_PKEY, out *C.uint8_t, cap C.size_t) C.int) []byte {
	buf := make([]byte, 16384)
	var n C.int
	if err := k.use(func(p *C.EVP_PKEY) error {
		n = f(p, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
		return nil
	}); err != nil || n < 0 {
		return nil
	}
	return buf[:n]
}

// testI2DPrivateKey returns i2d_PrivateKey of k: SEC1 for an EC key (the F-55 reference).
func testI2DPrivateKey(k *Key) []byte {
	return testKeyBytes(k, func(p *C.EVP_PKEY, out *C.uint8_t, cap C.size_t) C.int {
		return C.awslc_test_i2d_private(p, out, cap)
	})
}

// testNativePKCS8 returns AWS-LC's own EVP_marshal_private_key output for k (F-20).
func testNativePKCS8(k *Key) []byte {
	return testKeyBytes(k, func(p *C.EVP_PKEY, out *C.uint8_t, cap C.size_t) C.int {
		return C.awslc_test_native_pkcs8(p, out, cap)
	})
}

// testPlantOpenSSLFree copies secret into an OPENSSL_malloc'd buffer, a byte at a time, and frees it with
// OPENSSL_free and nothing else: whether AWS-LC's own free wipes it is F-06.
func testPlantOpenSSLFree(secret []byte) {
	C.awslc_test_plant_openssl_free((*C.uint8_t)(unsafe.Pointer(&secret[0])), C.size_t(len(secret)))
}

// testDigestShim calls the digest-sign or digest-verify shim directly with k and a zero-option set (no
// prehash), skipping Go's checkDigestOptions: what C does with a key Go would refuse (R27). It returns the
// shim's rc and outlen, and the output buffer (sign) as the shim left it.
func testDigestShim(k *Key, verify bool, digest []byte) (rc int, outlen int, out []byte) {
	out = make([]byte, 8192)
	_ = k.use(func(p *C.EVP_PKEY) error {
		var o C.awslc_sign_opts
		o.digest = C.int(SHA512)
		var res C.awslc_res
		if verify {
			res = C.awslc_verify_digest(p, &o, cbytes(digest), C.size_t(len(digest)), cbytes(out), C.size_t(64))
		} else {
			res = C.awslc_sign_digest(p, &o, cbytes(digest), C.size_t(len(digest)), cbytes(out), C.size_t(len(out)))
		}
		rc, outlen = int(res.rc), int(res.outlen)
		return nil
	})
	return rc, outlen, out
}

// testPQSetter runs awslc_test_pqsetter for an EC P-256 key (ec != nil, with a SHA-256 digest dg) or an RSA
// keygen ctx (ec == nil).
func testPQSetter(ec *Key, dg []byte) (setter, raw, usedOK int, sig []byte, err error) {
	var s, r, u C.int
	buf := make([]byte, 256)
	n := C.size_t(len(buf))
	run := func(id C.int, p *C.EVP_PKEY, d *C.uint8_t, dn C.size_t) {
		res := C.awslc_test_pqsetter(id, p, d, dn, cbytes(buf), &n, &s, &r, &u)
		err = resultError("testPQSetter", &res)
	}
	if ec != nil {
		_ = ec.use(func(p *C.EVP_PKEY) error {
			run(C.awslc_test_id_ec(), p, cbytes(dg), C.size_t(len(dg)))
			return nil
		})
	} else {
		run(C.awslc_test_id_rsa(), nil, nil, 0)
	}
	return int(s), int(r), int(u), buf[:n], err
}

// testSecp256k1 reports whether secp256k1 ECDSA works through EVP_PKEY_EC (F-17).
func testSecp256k1(msg []byte) bool {
	return C.awslc_test_secp256k1(cbytes(msg), C.size_t(len(msg))) == 1
}

// testEd448X448 reports whether EVP_PKEY_CTX_new_id gives a ctx for Ed448 and for X448 (F-39).
func testEd448X448() (ed448, x448 bool) {
	return C.awslc_test_new_id(C.awslc_test_id_ed448()) == 1, C.awslc_test_new_id(C.awslc_test_id_x448()) == 1
}

// testKEMSetter runs awslc_test_kemsetter for an EC P-256 key (ec != nil, with a SHA-256 digest dg) or an
// RSA keygen ctx (ec == nil).
func testKEMSetter(ec *Key, dg []byte) (setter, raw, usedOK int, sig []byte, err error) {
	var s, r, u C.int
	buf := make([]byte, 256)
	n := C.size_t(len(buf))
	run := func(id C.int, p *C.EVP_PKEY, d *C.uint8_t, dn C.size_t) {
		res := C.awslc_test_kemsetter(id, p, d, dn, cbytes(buf), &n, &s, &r, &u)
		err = resultError("testKEMSetter", &res)
	}
	if ec != nil {
		_ = ec.use(func(p *C.EVP_PKEY) error {
			run(C.awslc_test_id_ec(), p, cbytes(dg), C.size_t(len(dg)))
			return nil
		})
	} else {
		run(C.awslc_test_id_rsa(), nil, nil, 0)
	}
	return int(s), int(r), int(u), buf[:n], err
}

// kemShimResult is what testKEMShims saw: each shim's error and outlen, and whether either wrote output.
type kemShimResult struct {
	encErr, decErr error
	encOut, decOut int
	wrote          bool
}

// testKEMShims calls the encapsulate and decapsulate shims on k directly, skipping Go's key-type check
// (F-67), into buffers filled with 0xAA.
func testKEMShims(k *Key) (r kemShimResult) {
	ct := bytes.Repeat([]byte{0xAA}, 2048)
	ss := bytes.Repeat([]byte{0xAA}, 64)
	ss2 := bytes.Repeat([]byte{0xAA}, 64)
	_ = k.use(func(p *C.EVP_PKEY) error {
		var sslen C.size_t
		res := C.awslc_kem_encapsulate(p, cbytes(ct), C.size_t(len(ct)), cbytes(ss), C.size_t(len(ss)), &sslen)
		r.encErr, r.encOut = resultError("testKEMShims(encapsulate)", &res), int(res.outlen)
		in := make([]byte, 32)
		res = C.awslc_kem_decapsulate(p, cbytes(in), C.size_t(len(in)), cbytes(ss2), C.size_t(len(ss2)))
		r.decErr, r.decOut = resultError("testKEMShims(decapsulate)", &res), int(res.outlen)
		return nil
	})
	// A failed shim leaves each buffer as it was (all 0xAA) or wipes all of it (all zeros); anything else is
	// output it wrote.
	for _, b := range [][]byte{ct, ss, ss2} {
		if !bytes.Equal(b, bytes.Repeat([]byte{0xAA}, len(b))) && !bytes.Equal(b, make([]byte, len(b))) {
			r.wrote = true
		}
	}
	return
}

// testMLKEMKeygenDeterministic generates an ML-KEM key of alg from the 64-byte seed d||z through
// EVP_PKEY_keygen_deterministic and returns its ek, dk and PKCS#8.
func testMLKEMKeygenDeterministic(alg KeyAlgorithm, seed []byte) (ek, dk, der []byte, err error) {
	nid := map[KeyAlgorithm]C.int{MLKEM512: C.NID_MLKEM512, MLKEM768: C.NID_MLKEM768, MLKEM1024: C.NID_MLKEM1024}[alg]
	ek, dk, der = make([]byte, 1568), make([]byte, 3168), make([]byte, 4096)
	ekl, dkl, derl := C.size_t(len(ek)), C.size_t(len(dk)), C.size_t(len(der))
	res := C.awslc_test_mlkem_keygen(nid, cbytes(seed), C.size_t(len(seed)), cbytes(ek), &ekl, cbytes(dk), &dkl,
		cbytes(der), &derl)
	if err = resultError("testMLKEMKeygenDeterministic", &res); err != nil {
		return nil, nil, nil, err
	}
	return ek[:ekl], dk[:dkl], der[:derl], nil
}

// testMLKEMEncapsulateDeterministic encapsulates under k with the 32-byte m through
// EVP_PKEY_encapsulate_deterministic.
func testMLKEMEncapsulateDeterministic(k *Key, m []byte) (ct, ss []byte, err error) {
	ct, ss = make([]byte, 1568), make([]byte, 32)
	ctl, ssl := C.size_t(len(ct)), C.size_t(len(ss))
	if uerr := k.use(func(p *C.EVP_PKEY) error {
		res := C.awslc_test_mlkem_encaps(p, cbytes(m), C.size_t(len(m)), cbytes(ct), &ctl, cbytes(ss), &ssl)
		return resultError("testMLKEMEncapsulateDeterministic", &res)
	}); uerr != nil {
		return nil, nil, uerr
	}
	return ct[:ctl], ss[:ssl], nil
}
