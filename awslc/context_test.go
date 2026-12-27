package awslc

import (
	"errors"
	"os"
	"reflect"
	"regexp"
	"sort"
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
			out := callMethod(m.Func, in, mt.IsVariadic()) // a variadic method (GenerateKey) takes its last argument as a slice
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

// callMethod calls f with in; for a variadic method the last value of in is the zero slice, passed as the
// variadic argument itself (reflect.Value.Call takes variadic arguments one by one).
func callMethod(f reflect.Value, in []reflect.Value, variadic bool) []reflect.Value {
	if variadic {
		return f.CallSlice(in)
	}
	return f.Call(in)
}

// TestNewContextRefusesUnknownPolicy checks that a policy value outside the enum is an error in every build.
func TestNewContextRefusesUnknownPolicy(t *testing.T) {
	if c, err := NewContext(Policy(99)); err == nil || c != nil {
		t.Errorf("NewContext(Policy(99)) = %v, %v; want nil and an error", c, err)
	}
}

// shimResultDecl matches a result-returning function of shim.h: a declaration whose return type is
// awslc_res, the shim result (DESIGN 6.3). The void, int and pointer helpers (frees, pctx, name_info) do not
// return a result and have no class.
var shimResultDecl = regexp.MustCompile(`(?m)^awslc_res\s+(awslc_[a-z0-9_]+)\s*\(`)

// TestEveryShimHasAClass reads shim.h and checks that every result-returning function it declares has
// exactly one entry in shimClass, and that every entry names a function shim.h declares (R11, D-12). It
// runs in both flavours, and in the build without cgo, which has the same table.
func TestEveryShimHasAClass(t *testing.T) {
	b, err := os.ReadFile("shim.h")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]int{}
	for _, m := range shimResultDecl.FindAllStringSubmatch(string(b), -1) {
		declared[m[1]]++
	}
	if len(declared) < 50 {
		t.Fatalf("shim.h declares %d result-returning functions; the regexp missed them", len(declared))
	}
	var service, passthrough []string
	for name, n := range declared {
		if n != 1 {
			t.Errorf("shim.h declares %s %d times", name, n)
		}
		class, ok := shimClass[name]
		switch {
		case !ok:
			t.Errorf("%s has no class in shimClass", name)
		case class == classService:
			service = append(service, name)
		case class == classPassthrough:
			passthrough = append(passthrough, name)
		default:
			t.Errorf("%s has class %v, neither service nor passthrough", name, class)
		}
	}
	for name := range shimClass {
		if declared[name] == 0 {
			t.Errorf("shimClass names %s, which shim.h does not declare", name)
		}
	}
	sort.Strings(service)
	sort.Strings(passthrough)
	t.Logf("D-12: %d shims: %d service %v; %d passthrough %v", len(declared), len(service), service,
		len(passthrough), passthrough)
}

// TestStrictRefusedInNonFIPSBuild checks that RequireApproved constructs exactly where the FIPS module is
// linked: in the default flavour (and without cgo) NewContext(RequireApproved) returns an error that wraps
// ErrUnavailable, and in the FIPS flavour it returns a context whose Policy is RequireApproved (R11).
func TestStrictRefusedInNonFIPSBuild(t *testing.T) {
	c, err := NewContext(RequireApproved)
	if !fipsBuild {
		if err == nil || c != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("NewContext(RequireApproved) in a non-FIPS build = %v, %v; want nil and ErrUnavailable", c, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("NewContext(RequireApproved) in the FIPS flavour = %v", err)
	}
	defer c.Close()
	if p, err := c.Policy(); err != nil || p != RequireApproved {
		t.Errorf("Policy() = %v, %v; want RequireApproved", p, err)
	}
}
