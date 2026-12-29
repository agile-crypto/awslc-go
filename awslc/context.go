package awslc

import (
	"errors"
	"fmt"
	"sync"
)

// Policy is what a Context allows. Objects copy their Context's policy when they are built and never read
// the Context again, so closing a Context does not change what its objects do.
type Policy int

const (
	// General allows every algorithm this build implements.
	General Policy = iota + 1
	// RequireApproved allows only what the FIPS service indicator approves. It needs the FIPS flavour
	// (build tag awslc_fips): NewContext refuses it in any other build.
	RequireApproved
)

func (p Policy) String() string {
	switch p {
	case General:
		return "General"
	case RequireApproved:
		return "RequireApproved"
	default:
		return fmt.Sprintf("Policy(%d)", int(p))
	}
}

// Context is a policy. It owns no C object. After Close every method returns ErrClosed, and nothing falls
// back to another context. A nil *Context behaves as a closed one.
type Context struct {
	mu        sync.RWMutex
	policy    Policy
	closed    bool
	isDefault bool
}

// Default is the General context. It cannot be closed.
var Default = &Context{policy: General, isDefault: true}

// errDefaultClose is returned by Default.Close.
var errDefaultClose = errors.New("awslc: Default cannot be closed")

// NewContext returns a Context with policy p. RequireApproved is refused, with an error that wraps
// ErrUnavailable, in a build that does not link the FIPS module.
func NewContext(p Policy) (*Context, error) {
	switch p {
	case General:
	case RequireApproved:
		if !fipsBuild {
			return nil, fmt.Errorf("awslc: NewContext(RequireApproved): %w: this build does not link the FIPS module (build tag awslc_fips)", ErrUnavailable)
		}
	default:
		return nil, fmt.Errorf("awslc: NewContext: unknown policy %v", p)
	}
	return &Context{policy: p}, nil
}

// open runs f under the read lock when c is open, and returns ErrClosed otherwise.
func (c *Context) open(f func() error) error {
	if c == nil {
		return ErrClosed
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return ErrClosed
	}
	return f()
}

// Policy returns the context's policy.
func (c *Context) Policy() (Policy, error) {
	var p Policy
	err := c.open(func() error { p = c.policy; return nil })
	return p, err
}

// FIPS reports whether this process runs the FIPS module (see the package function FIPS).
func (c *Context) FIPS() (bool, error) {
	var f bool
	err := c.open(func() error { f = FIPS(); return nil })
	return f, err
}

// SelfTest runs AWS-LC's self tests (see the package function SelfTest).
func (c *Context) SelfTest() error {
	return c.open(SelfTest)
}

// Close closes the context. It is idempotent. Default cannot be closed: Default.Close returns an error and
// Default stays usable.
func (c *Context) Close() error {
	if c == nil {
		return ErrClosed
	}
	if c.isDefault {
		return errDefaultClose
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

// shimClassKind is a shim's class (D-12): what a RequireApproved context does with its result.
type shimClassKind int

const (
	// classService: an operation the module's Security Policy lists as a service (#5596 Table 14). The shim
	// reads the indicator around its one service call (AWSLC_SERVICE), and under RequireApproved a result the
	// indicator does not approve is wiped and refused with ErrNotApproved (R11).
	classService shimClassKind = iota + 1
	// classPassthrough: key parse, marshal, export and introspection, object setup, free, version, FIPS
	// status and self-test. Never gated; the shim reads no indicator.
	classPassthrough
)

func (k shimClassKind) String() string {
	switch k {
	case classService:
		return "service"
	case classPassthrough:
		return "passthrough"
	default:
		return fmt.Sprintf("shimClassKind(%d)", int(k))
	}
}

// shimClass is the class of every result-returning function of shim.h (D-12, DESIGN 6.3). Each name has
// exactly one class; TestEveryShimHasAClass reads shim.h and checks the table against it in both flavours.
// The Go caller of each service shim passes its result through gate.
var shimClass = map[string]shimClassKind{
	// Version, FIPS status and self-test; SecureBuffer's allocator.
	"awslc_self_test":    classPassthrough,
	"awslc_secure_alloc": classPassthrough,

	// Keys: generation is a service; parse, public-key derivation, marshal and raw export pass through.
	"awslc_key_generate":       classService,
	"awslc_parse_pkcs8":        classPassthrough,
	"awslc_parse_sec1":         classPassthrough,
	"awslc_parse_spki":         classPassthrough,
	"awslc_parse_raw_private":  classPassthrough,
	"awslc_parse_raw_public":   classPassthrough,
	"awslc_key_public":         classPassthrough,
	"awslc_marshal_pkcs8":      classPassthrough,
	"awslc_marshal_sec1":       classPassthrough,
	"awslc_marshal_spki":       classPassthrough,
	"awslc_raw_private":        classPassthrough,
	"awslc_raw_public":         classPassthrough,
	"awslc_marshal_pkcs8_into": classPassthrough,

	// Signatures, message and digest (D-13), and the streaming finals; the stream's setup and its message
	// updates are object setup and hashing the input, not the signature service.
	"awslc_sign":                classService,
	"awslc_verify":              classService,
	"awslc_sign_digest":         classService,
	"awslc_verify_digest":       classService,
	"awslc_stream_new":          classPassthrough,
	"awslc_stream_update":       classPassthrough,
	"awslc_stream_sign_final":   classService,
	"awslc_stream_verify_final": classService,

	// Digests: the finals and one-shots are the service; setup, update and reset are not.
	"awslc_hash_new":           classPassthrough,
	"awslc_hash_update":        classPassthrough,
	"awslc_hash_reset":         classPassthrough,
	"awslc_hash_sum":           classService,
	"awslc_hash_xof":           classService,
	"awslc_digest_oneshot":     classService,
	"awslc_digest_xof_oneshot": classService,

	// MACs: keying is object setup; Sum is the service.
	"awslc_mac_new":    classPassthrough,
	"awslc_mac_update": classPassthrough,
	"awslc_mac_reset":  classPassthrough,
	"awslc_mac_sum":    classService,

	// KDFs.
	"awslc_hkdf":           classService,
	"awslc_hkdf_expand":    classService,
	"awslc_pbkdf2":         classService,
	"awslc_scrypt":         classService,
	"awslc_sskdf_digest":   classService,
	"awslc_sskdf_hmac":     classService,
	"awslc_kbkdf_ctr_hmac": classService,

	// AEAD, cipher, key wrap: the key schedules are object setup; seal, open, run and wrap are the service.
	"awslc_aead_init":           classPassthrough,
	"awslc_aead_init_randnonce": classPassthrough,
	"awslc_aead_seal":           classService,
	"awslc_aead_open":           classService,
	"awslc_ccm_new":             classPassthrough,
	"awslc_ccm_seal":            classService,
	"awslc_ccm_open":            classService,
	"awslc_cipher_new":          classPassthrough,
	"awslc_cipher_run":          classService,
	"awslc_keywrap_init":        classPassthrough,
	"awslc_keywrap_run":         classService,

	// RSA-OAEP, KEM, key agreement, random, and the wrapped export (its bracket holds the key wrap only).
	"awslc_oaep":                  classService,
	"awslc_kem_encapsulate":       classService,
	"awslc_kem_decapsulate":       classService,
	"awslc_derive":                classService,
	"awslc_rand_into":             classService,
	"awslc_marshal_pkcs8_wrapped": classService,
}

// gate is R11's strict check, applied in Go to a service shim's result that succeeded: under RequireApproved,
// a result of a service shim that the indicator did not approve is refused with ErrNotApproved, and every
// output buffer is wiped first. A passthrough shim, and every result under General, passes unchanged. A shim
// name that is not in shimClass is a bug in the binding: it is refused, never let through.
func gate(op, shim string, p Policy, approved bool, out ...[]byte) error {
	class, ok := shimClass[shim]
	if !ok {
		for _, b := range out {
			clear(b)
		}
		return fmt.Errorf("awslc: %s: shim %s has no class (shimClass)", op, shim)
	}
	if p != RequireApproved || class != classService || approved {
		return nil
	}
	for _, b := range out {
		clear(b)
	}
	return fmt.Errorf("awslc: %s: %w", op, ErrNotApproved)
}
