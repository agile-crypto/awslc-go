//go:build cgo

package awslc

/*
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"io"
	"runtime"
	"sync"
)

// Signer streams a message into a signature, for data too large to hold at once. It satisfies io.Writer:
//
//	s, err := awslc.NewSigner(key, nil)
//	defer s.Close()
//	io.Copy(s, f)
//	sig, err := s.Sign()
//
// RSA and EC keys only: Ed25519 and ML-DSA sign the whole message in one pass and refuse a stream (use
// Key.Sign), as in ossl-go. A Signer holds its own reference to the key, so it keeps working after the Key
// is closed. Write and Sign are not for concurrent use (interleaved writes would sign an undefined message);
// Close may be called at any time, and every later call returns ErrClosed.
type Signer struct{ s *stream }

// Verifier streams a message and checks a signature over it, as Signer does; the signature is given to
// Verify at the end.
type Verifier struct{ s *stream }

var (
	_ io.Writer = (*Signer)(nil)
	_ io.Writer = (*Verifier)(nil)
)

// streamC is the C state of a stream, released together.
type streamC struct {
	md   *C.EVP_MD_CTX
	pkey *C.EVP_PKEY
}

type stream struct {
	mu      sync.Mutex
	c       streamC
	opts    C.awslc_sign_opts // RSA and EC options: no Go pointer in it
	size    int
	alg     KeyAlgorithm
	policy  Policy // the key's policy, copied when the stream is made (R4)
	verify  bool
	done    bool
	cleanup runtime.Cleanup
}

func newStream(op string, k *Key, opts *SignOptions, verify bool) (*stream, error) {
	var s *stream
	err := k.use(func(p *C.EVP_PKEY) error {
		if k.alg != RSA && k.alg != EC {
			return fmt.Errorf("awslc: %s: %v signs the whole message in one pass and cannot be streamed; use Key.Sign or Key.Verify", op, k.alg)
		}
		if !verify && !k.priv {
			return fmt.Errorf("awslc: %s: the key has no private half", op)
		}
		var pin runtime.Pinner
		defer pin.Unpin()
		_, c, err := k.signOpts(opts, &pin) // RSA and EC refuse a context, so c holds no Go pointer
		if err != nil {
			return err
		}
		var sc streamC
		v := C.int(0)
		if verify {
			v = 1
		}
		res := C.awslc_stream_new(p, &c, v, &sc.md, &sc.pkey)
		if err := resultError(op, &res); err != nil {
			return err
		}
		s = &stream{c: sc, opts: c, size: k.size, alg: k.alg, policy: k.policy, verify: verify}
		s.cleanup = addCleanup(s, "Signer/Verifier", func(sc streamC) { C.awslc_stream_free(sc.md, sc.pkey) }, sc)
		return nil
	})
	return s, err
}

// NewSigner starts a streaming signature with k and opts (nil for the defaults, as Key.Sign).
func NewSigner(k *Key, opts *SignOptions) (*Signer, error) {
	s, err := newStream("NewSigner", k, opts, false)
	if err != nil {
		return nil, err
	}
	return &Signer{s}, nil
}

// NewVerifier starts a streaming verification with k and opts.
func NewVerifier(k *Key, opts *SignOptions) (*Verifier, error) {
	s, err := newStream("NewVerifier", k, opts, true)
	if err != nil {
		return nil, err
	}
	return &Verifier{s}, nil
}

// lock returns the stream locked when it is open and not finalised.
func (s *stream) lock(what string) error {
	if s == nil {
		return ErrClosed
	}
	s.mu.Lock()
	if s.c.md == nil {
		s.mu.Unlock()
		return ErrClosed
	}
	if s.done {
		s.mu.Unlock()
		return fmt.Errorf("awslc: %s already finalised", what)
	}
	return nil
}

func (s *stream) write(what string, p []byte) (int, error) {
	if err := s.lock(what); err != nil {
		return 0, err
	}
	defer s.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	v := C.int(0)
	if s.verify {
		v = 1
	}
	res := C.awslc_stream_update(s.c.md, v, cbytes(p), C.size_t(len(p)))
	if err := resultError(what+".Write", &res); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *stream) close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c.md == nil {
		return nil
	}
	s.cleanup.Stop()
	C.awslc_stream_free(s.c.md, s.c.pkey)
	s.c = streamC{}
	return nil
}

// name returns the stream's key algorithm in every state but closed: a finalised stream still has one.
func (s *stream) name() (KeyAlgorithm, error) {
	if s == nil {
		return 0, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c.md == nil {
		return 0, ErrClosed
	}
	return s.alg, nil
}

// Name is the key algorithm of the signer's key, also after Sign; ErrClosed after Close.
func (s *Signer) Name() (KeyAlgorithm, error) { return s.stream().name() }

// Write adds p to the message.
func (s *Signer) Write(p []byte) (int, error) { return s.stream().write("Signer", p) }

// Sign finalises the stream and returns the signature. The Signer cannot be written to or signed with again.
func (s *Signer) Sign() ([]byte, error) {
	st := s.stream()
	if err := st.lock("Signer"); err != nil {
		return nil, err
	}
	defer st.mu.Unlock()
	buf := make([]byte, st.size)
	res := C.awslc_stream_sign_final(st.c.md, &st.opts, cbytes(buf), C.size_t(len(buf)))
	st.done = true
	if err := serviceResult("Signer.Sign", "awslc_stream_sign_final", st.policy, &res, buf); err != nil {
		return nil, err
	}
	return buf[:res.outlen], nil
}

// Close releases the signer and its reference to the key. It is idempotent.
func (s *Signer) Close() error { return s.stream().close() }

func (s *Signer) stream() *stream {
	if s == nil {
		return nil
	}
	return s.s
}

// Name is the key algorithm of the verifier's key, also after Verify; ErrClosed after Close.
func (v *Verifier) Name() (KeyAlgorithm, error) { return v.stream().name() }

// Write adds p to the message.
func (v *Verifier) Write(p []byte) (int, error) { return v.stream().write("Verifier", p) }

// Verify finalises the stream and checks sig over everything written: nil for a valid signature,
// ErrVerification for one that does not verify.
func (v *Verifier) Verify(sig []byte) error {
	st := v.stream()
	if err := st.lock("Verifier"); err != nil {
		return err
	}
	defer st.mu.Unlock()
	st.done = true
	if len(sig) == 0 {
		return ErrVerification
	}
	res := C.awslc_stream_verify_final(st.c.md, &st.opts, cbytes(sig), C.size_t(len(sig)))
	return serviceResult("Verifier.Verify", "awslc_stream_verify_final", st.policy, &res)
}

// Close releases the verifier and its reference to the key. It is idempotent.
func (v *Verifier) Close() error { return v.stream().close() }

func (v *Verifier) stream() *stream {
	if v == nil {
		return nil
	}
	return v.s
}
