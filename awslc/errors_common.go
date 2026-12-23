package awslc

import (
	"errors"
	"fmt"
	"strings"
)

// This file has no cgo: the error types and sentinels exist in every build, so code that handles this
// package's errors compiles with and without cgo.

// Error is an AWS-LC failure, with the entries that were on the calling thread's error queue when the
// operation failed. The entries are decoded in C, in the same call as the operation (ERR_GET_LIB,
// ERR_GET_REASON and the library's strings), so they always belong to this operation.
type Error struct {
	Op        string     // the Go operation that failed
	Entries   []ErrEntry // queue entries, oldest first; at most 8
	Truncated bool       // the queue held more entries than Entries
}

// ErrEntry is one decoded entry of AWS-LC's error queue.
type ErrEntry struct {
	Lib        int    // library code (ERR_GET_LIB), one of AWS-LC's ERR_LIB_* values
	Reason     int    // reason code (ERR_GET_REASON), specific to Lib
	LibName    string // ERR_lib_error_string
	ReasonText string // ERR_reason_error_string
}

func (e *Error) Error() string {
	if len(e.Entries) == 0 {
		return fmt.Sprintf("awslc: %s failed (no detail)", e.Op)
	}
	parts := make([]string, len(e.Entries))
	for i, en := range e.Entries {
		parts[i] = en.LibName + ": " + en.ReasonText
	}
	s := fmt.Sprintf("awslc: %s: %s", e.Op, strings.Join(parts, "; "))
	if e.Truncated {
		s += "; ..."
	}
	return s
}

// Has reports whether any entry has the given library and reason code.
func (e *Error) Has(lib, reason int) bool {
	for _, en := range e.Entries {
		if en.Lib == lib && en.Reason == reason {
			return true
		}
	}
	return false
}

// ErrVerification is returned when well-formed input does not verify or authenticate (a bad signature, an
// AEAD tag that does not match, bad padding). It carries no detail on purpose.
var ErrVerification = errors.New("awslc: verification failed")

// ErrClosed is returned by every method of a closed object, a closed Context included.
var ErrClosed = errors.New("awslc: closed")

// ErrUnavailable is returned by operations this build cannot perform: every operation of a build without
// cgo, and features this flavour or platform does not have.
var ErrUnavailable = errors.New("awslc: unavailable in this build")

// ErrNotApproved is returned under the RequireApproved policy when the FIPS service indicator does not
// approve an operation; its output is wiped.
var ErrNotApproved = errors.New("awslc: not approved by the FIPS service indicator")
