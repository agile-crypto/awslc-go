# Changelog

All notable changes to awslc-go. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/), and before 1.0 a minor version may break the API.

## [v0.1.0] - unreleased

The first release: a Go binding for AWS-LC in two flavours, one per binary.

### Added

- Package `awslc`: digests and XOFs, HMAC and CMAC, HKDF, PBKDF2, scrypt, SSKDF and KBKDF; AES-GCM, AES-CCM
  and ChaCha20-Poly1305 AEADs (with the module-generated nonce for AES-GCM), AES-CBC and AES-CTR ciphers,
  AES key wrap (RFC 3394 and RFC 5649); RSA, ECDSA, Ed25519 and Ed25519ph and ML-DSA signatures, digest
  signing, streaming signers; RSA-OAEP, ML-KEM and ECDH and X25519 key agreement; key encodings (PKCS#8,
  SEC1, SPKI, raw, PEM); `SecureBuffer` (locked, guarded, excluded from core dumps) and the export forms
  that keep key bytes in it; capability tables and `Context.Supports`.
- Default flavour: AWS-LC v5.18.0, static and symbol-prefixed, so it links next to OpenSSL and ossl-go.
- FIPS flavour (build tag `awslc_fips`): the AWS-LC FIPS 4.0.0 module, certificate #5596, built as its
  Security Policy says; `RequireApproved` contexts refuse and wipe what the service indicator does not
  approve.
- `scripts/build-awslc.sh` builds either archive from the pinned source; `RELEASING.md` says how a consumer
  uses it.
- Hardening: a leak check (`make leakcheck`), an ASan run (`make asan`), fuzz targets (`make fuzz`), ported
  abuse tests, hostile inputs in child processes, a check that each operation is one cgo call, and
  benchmarks against ossl-go (`make bench`).

[v0.1.0]: https://github.com/agile-crypto/awslc-go/releases/tag/v0.1.0
