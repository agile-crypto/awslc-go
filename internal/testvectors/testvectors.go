// Package testvectors holds the known-answer and Wycheproof vectors the awslc tests run, vendored unchanged
// from their sources (README.md names each source and its commit or download), and the readers for them.
// It is a test helper: nothing in package awslc's API uses it.
package testvectors

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/hex"
	"fmt"
	"strings"
)

//go:embed cavp
var files embed.FS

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
