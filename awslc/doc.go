// Package awslc is a Go binding for AWS-LC, the cryptographic library, built from source at the release
// AWSLC_VERSION pins and linked statically, with every symbol prefixed so that it can share a process with
// OpenSSL (ossl-go).
//
// # Build
//
// scripts/build-awslc.sh builds the archive and an awslc-go.pc pkg-config file; put its directory first on
// PKG_CONFIG_PATH. The default flavour is the non-FIPS, prefixed build. The FIPS flavour (build tag
// awslc_fips, see "FIPS flavour" below) links the AWS-LC FIPS 4.0.0 module instead. A build without cgo
// (CGO_ENABLED=0) compiles the same API, and every operation returns ErrUnavailable.
//
// # Rules the binding follows
//
//   - One operation is one cgo call. Each is one C function in shim.c that clears the thread's error queue,
//     runs, and drains the queue into its result, so errors are read on the thread that made them and a
//     goroutine that moves between threads cannot lose or misattribute them. Go never calls ERR_* and
//     never pins a thread.
//   - Errors are decoded in C: an *Error carries the operation and each queue entry's library and reason
//     code and text (Has matches them). A failed verification returns ErrVerification with no detail.
//   - Every C allocation on a Go path has one owner: the typed arena for one operation's inputs, or an
//     owning Go type with Close. Library objects (EVP_MD, EVP_CIPHER, EVP_AEAD) are static and are never
//     freed; keys are reference counted.
//   - Every C buffer that held a secret is wiped before it is freed.
//   - Closed is closed: every method of a closed object, a closed Context included, returns ErrClosed;
//     nothing falls back to a default.
//
// # Ownership and Close
//
// Close is the contract, as for *os.File: call it when you are done. As a safety net, objects that own C
// memory register runtime.AddCleanup, which frees what a forgotten Close leaves; Close stops it, so nothing
// is freed twice. SecureBuffer is the exception: it has no net, because its Bytes view does not keep it
// reachable, so only Close releases it.
//
// # Contexts
//
// A Context is a policy (General or RequireApproved) and owns no C object. Default is General and cannot be
// closed. RequireApproved needs the FIPS flavour; NewContext refuses it in any other build. Under
// RequireApproved, every service the module rates (digests, MACs, KDFs, random, key generation, AEAD,
// cipher, key wrap, signatures, OAEP, KEM, key agreement) reads the FIPS service indicator around its one
// module call, and a result the indicator does not approve is wiped and returns ErrNotApproved. Key parse,
// marshal, export and introspection pass through. So a strict context refuses a caller-nonce AES-GCM seal
// (use NewAEADRandomNonce and SealRandom) and an RSA or EC SignDigest (use Sign over the message), and
// serves Ed25519ph SignDigest.
//
// # Secrets in memory
//
// The binding keeps no Go copy of key material. Keys the caller holds are its own []byte by default; Go may
// still leave unwiped copies of them (a slice that grew, a stack copy, marshalling), so Zero them when done
// and use SecureBuffer where that is not enough.
//
// SecureBuffer is memory outside the Go heap: its own mapping between two guard pages, locked into RAM,
// excluded from core dumps and from forked children, wiped on Close. It is Linux only: macOS has mlock but
// no MADV_DONTDUMP, and there NewSecureBuffer returns ErrUnavailable. Locked memory is limited by
// RLIMIT_MEMLOCK; a buffer that cannot be locked is an error, never a weaker buffer. Bytes is a view that
// is valid until Close. A SecureBuffer dropped without Close stays locked, and its secret unwiped, until the
// process exits: always Close it.
//
// # Names
//
// Algorithm names are closed enums (DigestName, CipherName, MACName, KeyAlgorithm, Curve) with ossl-go's
// constant names; Parse*Name reads them from configuration and refuses names this AWS-LC release does not
// have.
//
// # Keys and encodings
//
// A Key is RSA (2048 to 16384 bits), EC (P-224, P-256, P-384, P-521), Ed25519, X25519, ML-KEM-512/768/1024
// or ML-DSA-44/65/87. Key encodings are byte-identical to ossl-go's and
// OpenSSL 3.5's for the same key: PKCS#8 (EVP_marshal_private_key), SEC1 (EC_KEY_marshal_private_key with
// the key's own encoding flags, so a key parsed without publicKey is re-emitted without it, as ossl-go
// does), SPKI and raw. An ML-DSA key is written in OpenSSL 3.5's default PKCS#8 form, seed and expanded key
// (AWS-LC's own form is the seed only); one parsed without its seed is written with the expanded key only,
// as OpenSSL does. Every ML-DSA form OpenSSL writes is read. Parsed DER is read in place, and private-key
// output is wiped in C after its one copy into the returned slice. The PEM parsers read the block
// themselves (not through encoding/pem) and wipe the base64 and DER they decode on every path, a refused
// input included; the PEM text the caller passes, and the text the PEM marshallers return, hold the key:
// Zero them when done.
//
// The parsers differ from ossl-go's in four ways, all deliberate:
//
//  1. A public key that does not match the private key is rejected (Ed25519 PKCS#8 v2 with its public
//     key, EC SEC1 with publicKey); ossl-go accepts it.
//  2. A key parsed from SEC1 with explicit curve parameters is re-emitted with the named curve (121 bytes
//     for P-256); ossl-go re-emits it with the explicit parameters (364 bytes).
//  3. ParsePKCS8PrivateKey rejects SEC1 bytes; ossl-go's accepts them.
//  4. ParseSEC1PrivateKey rejects PKCS#8 bytes; ossl-go's accepts them.
//
// SEC1 without curve parameters, which only AWS-LC writes, is rejected, as ossl-go and OpenSSL reject it.
// Trailing bytes after a DER structure are an error.
//
// # Signatures
//
// Sign and Verify go through EVP_DigestSign and EVP_DigestVerify, which hash the message themselves, for
// every key type; ML-DSA signs the message (pure ML-DSA, with an optional context). The defaults are
// ossl-go's: RSA signs with RSASSA-PSS (salt as long as the digest), and the digest follows the key's
// security level (SHA2-256 below 192 bits, SHA2-384 at or above). Options a key type cannot honour are
// errors.
//
// SignDigest and VerifyDigest sign a digest the caller computed, without hashing it again, with
// EVP_PKEY_sign: RSA and EC keys (the digest must be as long as the one SignOptions.Digest names), and
// Ed25519 keys with Prehash (Ed25519ph over a 64-byte SHA-512 prehash). On an ML-DSA key or a pure Ed25519
// key they return ErrUnavailable: AWS-LC's EVP_PKEY_sign on ML-DSA signs an external mu, not a digest, so
// the binding never passes an ML-DSA key to it (checked in Go and again in C).
//
// Differences from ossl-go: SignOptions.Deterministic (RFC 6979 ECDSA, deterministic ML-DSA) and
// Ed25519ctx (a Context on Ed25519 without Prehash) return ErrUnavailable, because AWS-LC's EVP interface
// offers neither; Ed448 is not available.
//
// NewSigner and NewVerifier stream a message for RSA and EC keys; Ed25519 and ML-DSA sign in one pass and
// refuse a stream, as in ossl-go. A Signer or Verifier holds its own reference to the key and keeps working
// after the Key is closed.
//
// # Encryption, KEMs and key agreement
//
// Encrypt and Decrypt are RSA-OAEP. Nil options mean SHA2-256 with an empty label, and the MGF1 digest
// follows the OAEP digest unless MGF1Hash is set, as in ossl-go. MaxOAEPPlaintext gives the exact limit.
// Every decryption failure is ErrVerification with no detail. PKCS#1 v1.5 encryption is not offered.
//
// Encapsulate, Decapsulate and DecapsulateInto are ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203).
// DecapsulateInto writes the 32-byte secret into a SecureBuffer instead of the Go heap. A corrupted
// ciphertext decapsulates without an error to a different secret (implicit rejection), so a protocol must
// confirm the key one layer up. Derive is ECDH on P-224, P-256, P-384 and P-521 and X25519; the peer must be
// of the same type and curve, which is checked before any call into AWS-LC. DeriveSharedKey turns a raw
// secret into key material with HKDF-SHA2-256.
//
// Differences from ossl-go, all because AWS-LC lacks the operation:
//
//  1. Encapsulate, Decapsulate and DecapsulateInto on an RSA key return ErrUnavailable: AWS-LC has no RSA
//     KEM (RSASVE), where ossl-go selects RSASVE automatically. RSASVE is not built from raw RSA here.
//  2. Encapsulate, Decapsulate and DecapsulateInto on an X25519 key return ErrUnavailable: AWS-LC's X25519
//     has no KEM, where ossl-go runs OpenSSL's DHKEM. Use Derive for X25519.
//  3. DeriveOptions.CofactorMode returns ErrUnavailable for every key type: AWS-LC has no cofactor ECDH,
//     where ossl-go sets it on EC keys.
//  4. There is no composed hybrid KEM: X25519MLKEM768 is not a KeyAlgorithm, and ParseKeyAlgorithmName
//     refuses the name (AWS-LC has it in TLS only, not at the EVP level).
//
// Each refusal happens in Go, before any call into AWS-LC, and writes nothing.
//
// # FIPS flavour
//
// Built with -tags awslc_fips, the package links the AWS-LC 4 Cryptographic Module (static), FIPS 140-3
// certificate #5596, that `AWSLC_FLAVOUR=fips scripts/build-awslc.sh` builds exactly as its Security Policy
// says: AWS-LC FIPS 4.0.0, commit 1276fc7d of the fips-2025-09-12-lts branch, unprefixed. FIPS reports
// true, and Version and BuildVersion are "AWS-LC FIPS 4.0.0". Its symbols are not prefixed, so a binary of
// this flavour must not also link ossl-go or OpenSSL. One flavour per binary.
//
// The API is the same in both flavours. It differs in these places:
//
//  1. ML-DSA signatures take no context. Sign, Verify, NewSigner and NewVerifier on an ML-DSA key with a
//     non-empty SignOptions.Context return ErrUnavailable: the module signs ML-DSA with an empty context
//     only. A context longer than 255 bytes keeps its own error, and Ed25519ph keeps its context.
//  2. ML-DSA PKCS#8 is the expanded-key-only form. MarshalPKCS8, MarshalPKCS8PEM, MarshalPrivateKeyInto and
//     MarshalPrivateKeyWrapped of an ML-DSA key write a privateKey that holds the expanded key only (OpenSSL
//     3.5 reads this form, and re-emits it for a key that has no seed), 38 bytes shorter than the default
//     flavour's seed and expanded key form: the module has no seed getter. The parsers still take all
//     three forms.
//  3. ChaCha20-Poly1305 is not offered. NewAEAD and NewAEADFromSecure return ErrUnavailable for it: the
//     module does not approve it.
//
// Each refusal happens in Go, before any call into the module.
package awslc
