// Package jsonx is the shared ordered-JSON helper for the Go
// port.
//
// Python's json.loads preserves object key order (dicts are
// insertion-ordered) and that order decides first-seen ID order in
// several modules; Go maps do not. Parse therefore decodes into an
// ordered Object (keys in document order, values in a map), with
// numbers kept as json.Number so integers and floats keep their
// literal form. Canonical renders a parsed value with sorted object
// keys and compact separators, matching Python's
// json.dumps(sort_keys=True, separators=(",", ":")).
package jsonx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Object is a JSON object that remembers its keys in document
// order (Go maps do not; Python dicts do).
type Object struct {
	Keys   []string
	Values map[string]any
}

// Parse decodes a JSON document preserving object key order;
// numbers stay json.Number.
// MaxDepth caps JSON nesting: a hostile target response
// of [[[[... must not drive unbounded recursion.
const MaxDepth = 1000

func Parse(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	// Trailing data after the first value is an error
	// (Python json.loads "Extra data" parity). A stray
	// closing delimiter is trailing data too: Token
	// reports it as a syntax error, not EOF, so only a
	// clean EOF proves the document ended (wave 38:
	// "{}]" and "[1]]" were silently accepted).
	if dec.More() {
		return nil, fmt.Errorf("extra data after JSON value")
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("extra data after JSON value: %v", tok)
		}
		return nil, fmt.Errorf("extra data after JSON value: %w", err)
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("JSON nesting deeper than %d", MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := &Object{Values: make(map[string]any)}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			// Unreachable by design: encoding/json only
			// ever returns a string token for an object
			// key. Kept as a defensive return, not faked
			// with a test.
			if !ok {
				return nil, fmt.Errorf("non-string object key %v", keyTok)
			}
			value, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			if _, seen := obj.Values[key]; !seen {
				obj.Keys = append(obj.Keys, key)
			}
			obj.Values[key] = value
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			value, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		// Unreachable by design: encoding/json reports
		// a stray '}' or ']' as a syntax error before
		// ever returning it as a token. Kept as a
		// defensive return, not faked with a test.
		return nil, fmt.Errorf("unexpected delimiter %v", delim)
	}
}

// Canonical renders a parsed JSON value with sorted object keys
// and compact separators.
// maxRenderDepth bounds Canonical/Dumps recursion on
// hand-built values (Parse output is already capped by
// MaxDepth): a cyclic structure must error/terminate,
// never recurse until the stack dies.
const maxRenderDepth = 2000

func Canonical(value any) ([]byte, error) {
	plain, err := toPlain(value, 0)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(plain); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Dumps renders a parsed JSON value the way Python's json.dumps
// does with default separators (", " and ": "), preserving object
// key order.
func Dumps(value any) string {
	var sb strings.Builder
	writePythonJSON(&sb, value, 0)
	return sb.String()
}

func writePythonJSON(sb *strings.Builder, value any, depth int) {
	if depth > maxRenderDepth {
		sb.WriteString("null")
		return
	}
	switch v := value.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if v {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case string:
		raw, _ := json.Marshal(v)
		sb.Write(raw)
	case json.Number:
		// A hand-built invalid Number must not emit
		// invalid JSON into a request body.
		if raw, err := json.Marshal(v); err == nil {
			sb.Write(raw)
		} else {
			sb.WriteString("null")
		}
	case *Object:
		if v == nil {
			sb.WriteString("null")
			return
		}
		sb.WriteString("{")
		seen := make(map[string]bool, len(v.Keys))
		first := true
		for _, key := range v.Keys {
			if seen[key] {
				continue // duplicate Keys render once
			}
			seen[key] = true
			if !first {
				sb.WriteString(", ")
			}
			first = false
			raw, _ := json.Marshal(key)
			sb.Write(raw)
			sb.WriteString(": ")
			writePythonJSON(sb, v.Values[key], depth+1)
		}
		sb.WriteString("}")
	case []any:
		sb.WriteString("[")
		for i, item := range v {
			if i > 0 {
				sb.WriteString(", ")
			}
			writePythonJSON(sb, item, depth+1)
		}
		sb.WriteString("]")
	default:
		// NaN/Inf/func/chan cannot be JSON: null, never
		// an empty hole that invalidates the document.
		if raw, err := json.Marshal(v); err == nil {
			sb.Write(raw)
		} else {
			sb.WriteString("null")
		}
	}
}

// toPlain converts an ordered Object to a plain map for canonical
// marshaling (encoding/json sorts map keys).
func toPlain(value any, depth int) (any, error) {
	if depth > maxRenderDepth {
		return nil, fmt.Errorf("JSON value nested deeper than %d (cyclic?)", maxRenderDepth)
	}
	switch v := value.(type) {
	case *Object:
		if v == nil {
			return nil, nil
		}
		m := make(map[string]any, len(v.Keys))
		for _, k := range v.Keys {
			plain, err := toPlain(v.Values[k], depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = plain
		}
		return m, nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			plain, err := toPlain(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = plain
		}
		return out, nil
	default:
		return value, nil
	}
}
