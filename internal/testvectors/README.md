# Test vectors

Vendored unchanged from their sources; nothing here is generated or edited. Each family's step adds its own
directory and a section below with the source and its commit or download.

## cavp/: FIPS 180-4 (SHA-1, SHA-2) and FIPS 202 (SHA-3, SHAKE)

NIST CAVP response files, byte-oriented, downloaded 2026-12-23 from
`https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/`:

| Archive | sha256 | Files kept |
|---|---|---|
| `shs/shabytetestvectors.zip` | `929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8` | `SHA1ShortMsg.rsp`, `SHA224ShortMsg.rsp`, `SHA256ShortMsg.rsp`, `SHA384ShortMsg.rsp`, `SHA512ShortMsg.rsp`, `SHA512_224ShortMsg.rsp`, `SHA512_256ShortMsg.rsp` |
| `sha3/sha-3bytetestvectors.zip` | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` | `SHA3_224ShortMsg.rsp`, `SHA3_256ShortMsg.rsp`, `SHA3_384ShortMsg.rsp`, `SHA3_512ShortMsg.rsp` |
| `sha3/shakebytetestvectors.zip` | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` | `SHAKE128ShortMsg.rsp`, `SHAKE128VariableOut.rsp`, `SHAKE256ShortMsg.rsp`, `SHAKE256VariableOut.rsp` |

The LongMsg and Monte Carlo files are left out (size); the ShortMsg files cover every message length from 0
to one block and more, and the VariableOut files every output length the CAVP tests.

## rfc/: RFC test vectors (MAC and KDF, step 2)

Written out as FileTest blocks from the RFC texts at `https://www.rfc-editor.org/rfc/rfcNNNN.txt`, fetched
2026-12-23, and each value checked against Python's `hashlib`/`hmac` (except CMAC, which it lacks):

| File | Source | sha256 of the RFC text |
|---|---|---|
| `hmac_rfc4231.txt` | RFC 4231 §4.2-4.8, HMAC-SHA-224/256/384/512 (test case 5 truncated to 128 bits) | `72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b` |
| `cmac_rfc4493.txt` | RFC 4493 §4, AES-CMAC examples 1-4 | `252850ac038a44e931fdce6cb02b444a18ed1da0c9e212bfdd1da0ed3366fc1c` |
| `hkdf_rfc5869.txt` | RFC 5869 appendix A.1-A.3 | `7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c` |
| `pbkdf2_rfc6070_rfc7914.txt` | RFC 6070 §2 (SHA-1), RFC 7914 §11 (SHA-256) | `e8cb0810032ad90f0fbd2001e7a42a079b6551064225e12b2a1ad4a7cb9105ea`, `df55932f8b6a5d271f36a634d91a25903724e189ba6c120bf7257cd47f10b197` |
| `scrypt_rfc7914.txt` | RFC 7914 §12 | `df55932f8b6a5d271f36a634d91a25903724e189ba6c120bf7257cd47f10b197` |

Two cases are left out on purpose, as each file says: RFC 6070's 16,777,216-iteration PBKDF2 and RFC 7914's
N = 1,048,576 scrypt are above the binding's cost bounds, which `TestKDFCostBounds` checks instead.

## awslc/: AWS-LC v5.18.0 test data (SSKDF and KBKDF)

Copied unchanged from the pinned release (`AWSLC_VERSION`: tag v5.18.0, commit
`aab3ef02096e74352532e22ed1664588d65aad90`):

| File | Path in AWS-LC | sha256 |
|---|---|---|
| `sskdf.txt` | `crypto/fipsmodule/kdf/test/sskdf.txt` | `e627b8a75b44ece9808cb6de8c30b65ebe054a51a8a66f9ca6713ff0ff20444c` |
| `kbkdf_counter.txt` | `crypto/fipsmodule/kdf/test/kbkdf_counter.txt` | `9561e0350e4fe2b81dca3a0fbb86ed5aa2b207cb72ada747814662f8661e995e` |

## wycheproof/: Project Wycheproof

Copied unchanged from AWS-LC v5.18.0's `third_party/wycheproof_testvectors/` (its `METADATA`: Wycheproof
commit `eb35c25e05d17dc05fdf42f40ff4cbb3a959c096`), with Wycheproof's `LICENSE` (Apache 2.0):

| File | sha256 |
|---|---|
| `aes_cmac_test.json` | `1a2b0738dd0c84190d665a43762002d48186391ab2f3c67e454b3d5e07b3969f` |
| `hmac_sha256_test.json` | `38f4cae1be5726d0af0c3e8967d4124157c0855736dccc6a7d0b40b8739bf93c` |
| `hkdf_sha256_test.json` | `8b41311d8d185d482d43a4c7f6cbd1de535ecd0d191d4fe6854fe1a63d267fb4` |

## rfc/keywrap_rfc3394_rfc5649.txt: AES key wrap (step 3)

RFC 3394 §4.1-4.6 (sha256 of the RFC text `faa400c69c22e5f4a911222dc19c17091931a4b8c0658adc7011163e63b253ff`)
and RFC 5649 §6 (`5555b0a3a22543985d56c2136c8ad3c5c3bf30835638006d56096b84ffb63a91`), written out as
FileTest blocks.

## wycheproof/v1/: Project Wycheproof, current schema (AEAD, CBC, key wrap; step 3)

Downloaded unchanged from `https://github.com/C2SP/wycheproof` at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/`, with its `LICENSE` (Apache 2.0):

| File | sha256 |
|---|---|
| `aes_gcm_test.json` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` |
| `aes_ccm_test.json` | `e713a981df1f261098245f4a1031a34a611df93e0d83f4a6a2c1a13e9ba62d7b` |
| `chacha20_poly1305_test.json` | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| `aes_cbc_pkcs5_test.json` | `e45234427e10cf91f27324e52afe8c00906f294dbae061535e2ae13dd300a46a` |
| `aes_wrap_test.json` | `2fdb3661fd8823d1ec50e03886b24066415018975677dff83d83e77f5a51562d` |
| `aes_kwp_test.json` | `e89624734deeba8bb937acba5381a5cb137c7050bf8bfd0bd70bd8438170b436` |

## wycheproof/v1/: RSA-OAEP, X25519 and ECDH (E1-4 step 1)

Downloaded unchanged from the same commit, `https://github.com/C2SP/wycheproof` at
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, `testvectors_v1/`:

| File | sha256 |
|---|---|
| `ecdh_secp224r1_test.json` | `8663b33953788be6af01d523735b35f59cb8848d213c8fa99d509f4328c6b61b` |
| `ecdh_secp256r1_test.json` | `cdb8bd5d1206fddb6618c69ffa18f303b4752caba321d348d4aacae3f20cbec4` |
| `ecdh_secp384r1_test.json` | `25a9c41573dbea97c5b4be2dd00369fa68dc37ac8f41807d8e16226d188ec6a7` |
| `ecdh_secp521r1_test.json` | `b5e379919833afa94ef6cb7e085367408a5ea63cf486ad008ad36ef9be4bebf0` |
| `rsa_oaep_2048_sha1_mgf1sha1_test.json` | `2c7b3694cd9265eb88ddb586ca29aefcea02938bde772e19a71a4fa601fc71c5` |
| `rsa_oaep_2048_sha224_mgf1sha1_test.json` | `de52321ae1088869603ed0226a0e9456e436282d2a173a0e954c38dabd7abc41` |
| `rsa_oaep_2048_sha224_mgf1sha224_test.json` | `0a3d5c4da6a7a1d70a555e07511410d3540207f6057bfcb9b722f028e535e81b` |
| `rsa_oaep_2048_sha256_mgf1sha1_test.json` | `d3f25242297957b3663ab5c9a7ff3fe7e34f8171ed1ff275842a0cfaccb5104d` |
| `rsa_oaep_2048_sha256_mgf1sha256_test.json` | `83dce701e3d8640ac56e6d7bf37a5a8f9bd6a336e1e932a1e9bfe4ba9c5ea3a9` |
| `rsa_oaep_2048_sha384_mgf1sha1_test.json` | `88f1c87ba2ec53c4d6b091535480eceabd4c7e26993346566642da8d012889bd` |
| `rsa_oaep_2048_sha384_mgf1sha384_test.json` | `b789151c90035789b5760f3c3bc3cb2338604b482362a31b22a0fdedce73b21c` |
| `rsa_oaep_2048_sha512_224_mgf1sha1_test.json` | `8602158e55507e1938a524153bf0178eae3d93500de771f00df404abf7761e6e` |
| `rsa_oaep_2048_sha512_224_mgf1sha512_224_test.json` | `dc5ef81233688d0bbfd1831902f5fc389579667861f98a12442bf1d273e560d4` |
| `rsa_oaep_2048_sha512_mgf1sha1_test.json` | `59e7a7e6f287dfee584cbe2169ce849fc0e8b9ebc286e8f5847a6dfa32e1e106` |
| `rsa_oaep_2048_sha512_mgf1sha512_test.json` | `37aa37a21910b59fcca10c29ffc726ff2f437938455457314d30587c1ebeee86` |
| `rsa_oaep_3072_sha256_mgf1sha1_test.json` | `c5cbfc3fccf45efcaaecb520abb3c61e95f85f7fceafdea982a9e55c74bde98c` |
| `rsa_oaep_3072_sha256_mgf1sha256_test.json` | `c8122302f522bfd539650c71c4aa966bd1f89acb50c6f4c190030fdb9b2684a4` |
| `rsa_oaep_3072_sha512_256_mgf1sha1_test.json` | `3d7d210a05338402c411606b7ae6b2a8497a8621f175f072f091704fdf449686` |
| `rsa_oaep_3072_sha512_256_mgf1sha512_256_test.json` | `fff874a24fd1a925be3213c490cca505b69247b11aa04e141d7fe2cc0a685d2d` |
| `rsa_oaep_3072_sha512_mgf1sha1_test.json` | `bae6e423e1bbbed93f828490e609a84dd524fac31f597512ba92add889014f66` |
| `rsa_oaep_3072_sha512_mgf1sha512_test.json` | `ddef1a4ad4be281f49a8be85ed11adbe69a03d667530cc7638739d5c7f519fc9` |
| `rsa_oaep_4096_sha256_mgf1sha1_test.json` | `d826b470b7c4f76d9dfe1135e446f9654d559dc71629475a83f7f7524c92409a` |
| `rsa_oaep_4096_sha256_mgf1sha256_test.json` | `e0eb85bcd6d66a85941ee3d98e44f7d1ffb0cf870ba6550e1ed3bec4174c60a9` |
| `rsa_oaep_4096_sha512_mgf1sha1_test.json` | `0d0f90964bd91e2f58d7b4d3dfc95352a38866bf9ec97f5dfbdf62072fc0a141` |
| `rsa_oaep_4096_sha512_mgf1sha512_test.json` | `5b5a83d2071b8aeb4aa8463adb8150bb0422ee1c461e4ab33f7e3dd63c79c0d6` |
| `x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |

`rsa_oaep_misc_test.json` is not vendored: most of its keys are below the 2048 bits the binding parses. The
ECDH files are the `encoding: asn` ones (SPKI public keys); the `_ecpoint`, `_pem` and `_webcrypto` variants are
not vendored.

## fips203/: FIPS 203 ML-KEM (E1-4 step 1)

NIST ACVP vectors, `usnistgov/ACVP-Server` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (the commit of
`fips204/`), each file `gen-val/json-files/<dir>/internalProjection.json` renamed to `<dir>.json`, unchanged:

| File | sha256 |
|---|---|
| `ML-KEM-keyGen-FIPS203.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

Every case of both files runs: 75 keyGen (AFT), 75 encapsulation (AFT), 30 decapsulation, 30
decapsulationKeyCheck and 30 encapsulationKeyCheck (VAL).
