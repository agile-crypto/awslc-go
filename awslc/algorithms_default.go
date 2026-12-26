//go:build cgo

package awslc

// tableEntry is one row of a capability table: a catalogue template id (api/proto/standard_algorithms.json)
// and the capability that serves it.
type tableEntry struct {
	id  string
	cap Capability
}

// defaultTable is what this binding does for the catalogue's templates, measured (DESIGN 6.7): every entry
// passes VerifyCapability under General in the default flavour (TestTablesMatchLibrary re-runs each one in
// both flavours). Templates it does not serve are absent: the never-list (Ed448, X448, SLH-DSA, Argon2, the
// hybrids, RSA and X25519 KEMs; F-11, F-12, F-13, D-8, D-10, D-17), Ed25519ctx (AWS-LC's EVP interface has
// none), secp256k1 (the binding has no Curve for it), XChaCha20-Poly1305 and KMAC (F-14), and the families
// that have no capability type (KDF, MAC, key wrap and the prehashed digest-signing templates, which
// Key.SignDigest serves).
var defaultTable = []tableEntry{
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
	{"aes-128-gcm-128-96", AEADCapability{Cipher: AES128GCM}},
	{"aes-192-gcm-128-96", AEADCapability{Cipher: AES192GCM}},
	{"aes-256-gcm-128-96", AEADCapability{Cipher: AES256GCM}},
	{"chacha20-poly1305", AEADCapability{Cipher: ChaCha20Poly1305}},
	{"aes-128-cbc-pkcs7-128", CipherCapability{Cipher: AES128CBC}},
	{"aes-192-cbc-pkcs7-128", CipherCapability{Cipher: AES192CBC}},
	{"aes-256-cbc-pkcs7-128", CipherCapability{Cipher: AES256CBC}},
	{"aes-128-ctr", CipherCapability{Cipher: AES128CTR}},
	{"aes-192-ctr", CipherCapability{Cipher: AES192CTR}},
	{"aes-256-ctr", CipherCapability{Cipher: AES256CTR}},
	{"ml-kem-512", KEMCapability{Key: MLKEM512}},
	{"ml-kem-768", KEMCapability{Key: MLKEM768}},
	{"ml-kem-1024", KEMCapability{Key: MLKEM1024}},
	{"x25519", AgreementCapability{Key: X25519}},
}
