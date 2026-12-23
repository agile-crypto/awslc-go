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
