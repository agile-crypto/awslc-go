# Key encoding fixtures

Public test keys only: no fixture holds a secret.

## F-44 fixtures (`*.der`)

The RFC 8032 section 7.1 test 1 Ed25519 key and the RFC 6979 A.2.5 P-256 key, in every form AWS-LC v5.18.0,
OpenSSL 3.5 (C API and CLI) and ossl-go v0.1.0 emit, plus four negative forms (`neg-*`). Each file is the
"DER hex" listing of the F-44 encoding evidence of the awslc-go design, written byte for byte; every length
and sha256 prefix was checked against that listing's table when the files were written (29 of 29).

| Prefix | Made by |
|---|---|
| `awslc-*` | AWS-LC v5.18.0: `EVP_marshal_private_key`, `EVP_marshal_private_key_v2`, `i2d_PrivateKey`, `EC_KEY_marshal_private_key` with `enc_flags` 0..3 (`f0`..`f3`) |
| `openssl-*` | OpenSSL 3.5 C API: `OSSL_ENCODER` (`include-public=0` for `-nopub`), `i2d_PrivateKey` |
| `cli-*` | OpenSSL 3.5 CLI: `openssl pkey`, `openssl ec` (`-no_public`, `-param_enc explicit`) |
| `osslgo-*` | ossl-go v0.1.0 `MarshalPKCS8`, `MarshalSEC1` |
| `neg-*` | hand-made: a truncated PKCS#8, a SEC1 point off the curve, a SEC1 whose public key is the generator, an Ed25519 v2 with a wrong public key |

## ML-DSA fixtures (`mldsa/`)

One fixed key per parameter set, made with OpenSSL 3.5.10, and the three PKCS#8 forms it writes for it:

```sh
for p in 44 65 87; do
  seed=$(printf '%064x' $p | sed 's/0/a/g' | cut -c1-64)
  openssl genpkey -algorithm ML-DSA-$p -pkeyopt hexseed:$seed -out k$p.pem
  for f in seed-only priv-only seed-priv; do
    openssl pkey -in k$p.pem -provparam ml-dsa.output_formats=$f -outform DER -out mldsa$p-$f.der
  done
  openssl pkey -in k$p.pem -pubout -outform DER -out mldsa$p-spki.der
done
```

`seed-priv` is OpenSSL's default form. `openssl pkey` re-emits `seed-only` as `seed-priv` and `priv-only`
as `priv-only`.

| File | Bytes | sha256 (first 16 hex) |
|---|---|---|
| `mldsa44-priv-only.der` | 2588 | `e0dbc8124fee61da` |
| `mldsa44-seed-only.der` | 54 | `c0102107b0bba9ba` |
| `mldsa44-seed-priv.der` | 2626 | `73f24d3e70deb881` |
| `mldsa44-spki.der` | 1334 | `208ba55d77dfbc33` |
| `mldsa65-priv-only.der` | 4060 | `41f959b32c9f8267` |
| `mldsa65-seed-only.der` | 54 | `4bb4e4e177b186e7` |
| `mldsa65-seed-priv.der` | 4098 | `6f3384eb4dfa7b0b` |
| `mldsa65-spki.der` | 1974 | `6a28894b6ce91baf` |
| `mldsa87-priv-only.der` | 4924 | `c93f74cce362d6f0` |
| `mldsa87-seed-only.der` | 54 | `8ea9abebc9ebcab1` |
| `mldsa87-seed-priv.der` | 4962 | `27df0721a585b996` |
| `mldsa87-spki.der` | 2614 | `80b1f1f1eba462a8` |
