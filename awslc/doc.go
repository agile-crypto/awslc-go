// Package awslc is a Go binding for AWS-LC, the cryptographic library, built from source at the release
// AWSLC_VERSION pins and linked statically, with every symbol prefixed so that it can share a process with
// OpenSSL (ossl-go).
//
// # Build
//
// scripts/build-awslc.sh builds the archive and an awslc-go.pc pkg-config file; put its directory first on
// PKG_CONFIG_PATH. The default flavour is the non-FIPS, prefixed build. A build without cgo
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
// closed. RequireApproved needs the FIPS flavour; NewContext refuses it in any other build.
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
package awslc
