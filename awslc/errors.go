//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

// newError builds an *Error for op from the entries a shim decoded and drained in C. It reads only the
// result: Go never calls ERR_* (shim.h).
func newError(op string, res *C.awslc_res) *Error {
	n := int(res.nerr)
	if n > C.AWSLC_MAX_ERR {
		n = C.AWSLC_MAX_ERR
	}
	e := &Error{Op: op, Truncated: res.truncated != 0}
	if n > 0 {
		e.Entries = make([]ErrEntry, n)
	}
	for i := range n {
		e.Entries[i] = ErrEntry{
			Lib:        int(res.lib[i]),
			Reason:     int(res.reason[i]),
			LibName:    goStringOrEmpty(res.libstr[i]),
			ReasonText: C.GoString(&res.reasonstr[i][0]),
		}
	}
	return e
}

// resultError maps a shim result to the error op returns: nil for AWSLC_OK, ErrVerification for
// AWSLC_VERIFY_FAIL (no detail), and an *Error with the decoded entries for anything else.
func resultError(op string, res *C.awslc_res) error {
	switch res.rc {
	case C.AWSLC_OK:
		return nil
	case C.AWSLC_VERIFY_FAIL:
		return ErrVerification
	default:
		return newError(op, res)
	}
}

// serviceResult is resultError for a service shim (shimClass), followed by R11's gate: under RequireApproved,
// a result the indicator did not approve has its outputs wiped and returns ErrNotApproved.
func serviceResult(op, shim string, p Policy, res *C.awslc_res, out ...[]byte) error {
	if err := resultError(op, res); err != nil {
		return err
	}
	return gate(op, shim, p, res.approved != 0, out...)
}

func goStringOrEmpty(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}
