//go:build cgo

package awslc

// fipsTable is the subset of the catalogue templates the FIPS module approves, as the binding serves them
// (R23, DESIGN 6.7), filled from the probe run on 1276fc7d that the step 3 PR shows: every entry's trial ran
// under RequireApproved and every service call in it was approved (TestFIPSTableIsApproved re-runs it). The
// AES-GCM entries are the module-generated-nonce form (NewAEADRandomNonce, Q-3), the only approved AES-GCM
// encryption (F-10); AES-192-GCM has none (F-53) and is absent (R19). ChaCha20-Poly1305 is not approved
// (D-18 item 7), nor is X25519 key generation. The table has no build tag: the default flavour compiles it
// too, so both tables are in one binary (TestStrictSupportsMatchesFIPSTable).
var fipsTable = []tableEntry{
	{"ml-dsa-44", SignatureCapability{Key: MLDSA44}},
	{"ml-dsa-65", SignatureCapability{Key: MLDSA65}},
	{"ml-dsa-87", SignatureCapability{Key: MLDSA87}},
	{"ecdsa-p256-sha256-der", SignatureCapability{Key: EC, Curve: P256, Digest: SHA256}},
	{"ecdsa-p384-sha384-der", SignatureCapability{Key: EC, Curve: P384, Digest: SHA384}},
	{"ecdsa-p521-sha512-der", SignatureCapability{Key: EC, Curve: P521, Digest: SHA512}},
	{"ed25519", SignatureCapability{Key: Ed25519}},
	{"ed25519ph", SignatureCapability{Key: Ed25519, Prehash: true}},
	{"rsa-pss-sha256-mgf1-32-2048", SignatureCapability{Key: RSA, Digest: SHA256, RSABits: 2048}},
	{"rsa-pss-sha256-mgf1-32-3072", SignatureCapability{Key: RSA, Digest: SHA256, RSABits: 3072}},
	{"rsa-pss-sha384-mgf1-48-4096", SignatureCapability{Key: RSA, Digest: SHA384, RSABits: 4096}},
	{"rsa-pkcs1v15-sha256-2048", SignatureCapability{Key: RSA, Digest: SHA256, Padding: RSAPKCS1v15, RSABits: 2048}},
	{"aes-128-gcm-128-96", AEADCapability{Cipher: AES128GCM, RandomNonce: true}},
	{"aes-256-gcm-128-96", AEADCapability{Cipher: AES256GCM, RandomNonce: true}},
	{"aes-128-cbc-pkcs7-128", CipherCapability{Cipher: AES128CBC}},
	{"aes-192-cbc-pkcs7-128", CipherCapability{Cipher: AES192CBC}},
	{"aes-256-cbc-pkcs7-128", CipherCapability{Cipher: AES256CBC}},
	{"aes-128-ctr", CipherCapability{Cipher: AES128CTR}},
	{"aes-192-ctr", CipherCapability{Cipher: AES192CTR}},
	{"aes-256-ctr", CipherCapability{Cipher: AES256CTR}},
	{"ml-kem-512", KEMCapability{Key: MLKEM512}},
	{"ml-kem-768", KEMCapability{Key: MLKEM768}},
	{"ml-kem-1024", KEMCapability{Key: MLKEM1024}},
}
