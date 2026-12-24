# Signature test vectors

Public test vectors only.

## `rfc8032/ed25519.json`

RFC 8032 section 7.1 (Ed25519 TEST 1, TEST 2, TEST 3 and TEST SHA(abc)) and section 7.3 (Ed25519ph TEST
abc), copied from https://www.rfc-editor.org/rfc/rfc8032.txt (sha256
`ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3`): the 32-byte seed, the public key, the
message and the signature, in hex.

## `fips204/mldsa-pure-external.json`

FIPS 204 ML-DSA vectors from NIST's ACVP server, `usnistgov/ACVP-Server` at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, files
`gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json` (sha256
`ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6`) and
`gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` (sha256
`4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`).

Only the groups of the interface awslc serves are kept: `signatureInterface` `external`, `preHash` `pure`,
no external mu. That is every sigVer case of those groups (45: ML-DSA-44/65/87, 15 each, valid and invalid
signatures) and the first 3 cases of each sigGen group (18: deterministic and hedged, for each parameter
set), with the key pair, message, context and expected signature. The extraction kept every field of each
case unchanged.
