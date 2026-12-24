// Package testvectors holds the known-answer and Wycheproof vectors the awslc tests run, vendored unchanged
// from their sources (README.md names each source and its commit or download), and the readers for them.
// It is a test helper: nothing in package awslc's API uses it.
package testvectors

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed cavp rfc awslc wycheproof
var files embed.FS

// KV is one block of a FileTest-style file (AWS-LC's crypto/test/file_test format and the RFC vector files
// here): KEY = VALUE or KEY=VALUE lines, blocks separated by blank lines, # comments.
type KV struct {
	Line   int
	Fields map[string]string
}

// Hex returns field k decoded from hex (either case); "" decodes to an empty, non-nil slice. It panics on a
// missing or malformed field: a broken vector file, not a test result.
func (c KV) Hex(k string) []byte {
	v, ok := c.Fields[k]
	if !ok {
		panic(fmt.Sprintf("testvectors: line %d: no field %q", c.Line, k))
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		panic(fmt.Sprintf("testvectors: line %d: field %q: %v", c.Line, k, err))
	}
	return b
}

// Has reports whether the block has field k.
func (c KV) Has(k string) bool { _, ok := c.Fields[k]; return ok }

// ReadKV parses dir/name (dir rfc or awslc) into its blocks, in file order.
func ReadKV(path string) ([]KV, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []KV
	var cur *KV
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			if cur != nil {
				out = append(out, *cur)
				cur = nil
			}
		case strings.HasPrefix(line, "#"):
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("testvectors: %s:%d: bad line %q", path, n, line)
			}
			if cur == nil {
				cur = &KV{Line: n, Fields: map[string]string{}}
			}
			cur.Fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("testvectors: %s: no cases", path)
	}
	return out, nil
}

// WTest is one Wycheproof test case.
type WTest struct {
	TcID    int
	Comment string
	Result  string // valid, invalid or acceptable
	Flags   []string
	Raw     map[string]string // every other string field: key, msg, tag, iv, ct, ...
	Ints    map[string]int    // every other integer field: size, ...
}

// Hex returns the hex field k of the test decoded; it panics on a missing or malformed field.
func (w WTest) Hex(k string) []byte {
	v, ok := w.Raw[k]
	if !ok {
		panic(fmt.Sprintf("testvectors: tcId %d: no field %q", w.TcID, k))
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		panic(fmt.Sprintf("testvectors: tcId %d: field %q: %v", w.TcID, k, err))
	}
	return b
}

// ReadWycheproof parses wycheproof/<name> into its groups; each group's numeric fields are in Ints.
func ReadWycheproof(name string) ([]WGroupInts, int, error) {
	data, err := files.ReadFile("wycheproof/" + name)
	if err != nil {
		return nil, 0, err
	}
	var top struct {
		NumberOfTests int               `json:"numberOfTests"`
		TestGroups    []json.RawMessage `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, 0, err
	}
	var groups []WGroupInts
	total := 0
	for _, raw := range top.TestGroups {
		var g map[string]json.RawMessage
		if err := json.Unmarshal(raw, &g); err != nil {
			return nil, 0, err
		}
		wg := WGroupInts{Ints: map[string]int{}}
		for k, v := range g {
			var n int
			if json.Unmarshal(v, &n) == nil {
				wg.Ints[k] = n
			}
		}
		var tests []map[string]json.RawMessage
		if err := json.Unmarshal(g["tests"], &tests); err != nil {
			return nil, 0, err
		}
		for _, tr := range tests {
			t := WTest{Raw: map[string]string{}, Ints: map[string]int{}}
			for k, v := range tr {
				switch k {
				case "tcId":
					_ = json.Unmarshal(v, &t.TcID)
				case "comment":
					_ = json.Unmarshal(v, &t.Comment)
				case "result":
					_ = json.Unmarshal(v, &t.Result)
				case "flags":
					_ = json.Unmarshal(v, &t.Flags)
				default:
					var s string
					var i int
					if json.Unmarshal(v, &s) == nil {
						t.Raw[k] = s
					} else if json.Unmarshal(v, &i) == nil {
						t.Ints[k] = i
					}
				}
			}
			wg.Tests = append(wg.Tests, t)
			total++
		}
		groups = append(groups, wg)
	}
	if total != top.NumberOfTests {
		return nil, 0, fmt.Errorf("testvectors: %s: read %d tests, the file says %d", name, total, top.NumberOfTests)
	}
	return groups, total, nil
}

// WGroupInts is one Wycheproof test group: its integer fields (keySize, ivSize, tagSize) and its tests.
type WGroupInts struct {
	Ints  map[string]int
	Tests []WTest
}

// RSPCase is one test case of a NIST CAVP .rsp file: the fields of one blank-line separated block (Len, Msg,
// MD, Outputlen, Output, ...), and the bracketed section headers ([L = 256], [Input Length = 128]) in force
// where the block starts.
type RSPCase struct {
	Line    int               // line of the block's first field, for error messages
	Fields  map[string]string // "Msg" -> "616263", as written in the file
	Section map[string]string // "L" -> "256"
}

// Hex returns the field k decoded from hex; it panics on a field that is missing or is not hex, which is a
// broken vector file, not a test result.
func (c RSPCase) Hex(k string) []byte {
	v, ok := c.Fields[k]
	if !ok {
		panic(fmt.Sprintf("testvectors: line %d: no field %q", c.Line, k))
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		panic(fmt.Sprintf("testvectors: line %d: field %q: %v", c.Line, k, err))
	}
	return b
}

// ReadRSP parses the CAVP response file cavp/<name> into its cases, in file order.
func ReadRSP(name string) ([]RSPCase, error) {
	data, err := files.ReadFile("cavp/" + name)
	if err != nil {
		return nil, err
	}
	var (
		cases   []RSPCase
		cur     *RSPCase
		section = map[string]string{}
	)
	flush := func() {
		if cur != nil && len(cur.Fields) > 0 {
			cases = append(cases, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			flush()
			k, v, ok := strings.Cut(strings.Trim(line, "[]"), "=")
			if !ok {
				continue // a label such as [Tested for Output of byte-oriented messages]
			}
			section = copyMap(section)
			section[strings.TrimSpace(k)] = strings.TrimSpace(v)
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("testvectors: %s:%d: bad line %q", name, n, line)
			}
			if cur == nil {
				cur = &RSPCase{Line: n, Fields: map[string]string{}, Section: section}
			}
			cur.Fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("testvectors: %s: no cases", name)
	}
	return cases, nil
}

func copyMap(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
