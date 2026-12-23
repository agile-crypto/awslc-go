package awslc

import (
	"errors"
	"reflect"
	"testing"
)

// TestClosedContextReturnsErrClosed calls every exported method of a closed Context, and of a nil *Context,
// and expects ErrClosed from each. The method list is read with reflect, so a method added later is covered
// without editing this test. Default cannot be closed.
func TestClosedContextReturnsErrClosed(t *testing.T) {
	c, err := NewContext(General)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.Policy(); err != nil || p != General {
		t.Fatalf("open context Policy() = %v, %v", p, err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close() = %v, want nil", err)
	}

	typ := reflect.TypeOf(c)
	if typ.NumMethod() == 0 {
		t.Fatal("Context has no exported methods")
	}
	for _, ctx := range []struct {
		name string
		c    *Context
	}{{"closed", c}, {"nil", nil}} {
		for i := range typ.NumMethod() {
			m := typ.Method(i)
			if m.Name == "Close" {
				continue
			}
			mt := m.Type
			in := []reflect.Value{reflect.ValueOf(ctx.c)}
			for j := 1; j < mt.NumIn(); j++ {
				in = append(in, reflect.Zero(mt.In(j)))
			}
			out := m.Func.Call(in)
			last := out[len(out)-1]
			errV, ok := last.Interface().(error)
			if !ok || !errors.Is(errV, ErrClosed) {
				t.Errorf("%s Context.%s returned %v as its last result, want ErrClosed", ctx.name, m.Name, last.Interface())
			}
		}
	}
	var nilCtx *Context
	if err := nilCtx.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("nil Context.Close() = %v, want ErrClosed", err)
	}

	if err := Default.Close(); err == nil {
		t.Error("Default.Close() = nil, want an error: Default cannot be closed")
	}
	if p, err := Default.Policy(); err != nil || p != General {
		t.Errorf("Default after Close: Policy() = %v, %v; want General, nil", p, err)
	}
}

// TestRequireApprovedRefusedInNonFIPSBuild checks that a strict context is never built where the FIPS
// module is not linked: there is nothing to approve with.
func TestRequireApprovedRefusedInNonFIPSBuild(t *testing.T) {
	if fipsBuild {
		t.Skip("FIPS flavour")
	}
	c, err := NewContext(RequireApproved)
	if err == nil || c != nil {
		t.Fatalf("NewContext(RequireApproved) = %v, %v; want nil and an error", c, err)
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("error %v does not wrap ErrUnavailable", err)
	}
	if _, err := NewContext(Policy(99)); err == nil {
		t.Error("NewContext(Policy(99)) = nil error")
	}
}
