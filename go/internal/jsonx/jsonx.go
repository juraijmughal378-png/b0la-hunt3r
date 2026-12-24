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
	"sort"
	"strings"
	"unicode/utf8"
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
	// Direct renderer (2026-12-24 speed lane): the old
	// toPlain tree + reflect Encoder path was ~12% of
	// differ NormalizeBody alloc objects. Output is
	// byte-identical for Parse-shaped values (sorted keys,
	// compact, HTML escaping off); exotic hand-built types
	// fall back to the Encoder per subtree.
	var buf bytes.Buffer
	if err := writeCanonical(&buf, value, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, value any, depth int) error {
	if depth > maxRenderDepth {
		return fmt.Errorf("JSON value nested deeper than %d (cyclic?)", maxRenderDepth)
	}
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeJSONString(buf, v)
	case json.Number:
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(raw)
	case *Object:
		if v == nil {
			buf.WriteString("null")
			return nil
		}
		keys := make([]string, 0, len(v.Keys))
		seen := make(map[string]bool, len(v.Keys))
		for _, k := range v.Keys {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, v.Values[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case map[string]any:
		if v == nil {
			buf.WriteString("null")
			return nil
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, v[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		var tmp bytes.Buffer
		enc := json.NewEncoder(&tmp)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		buf.Write(bytes.TrimRight(tmp.Bytes(), "\n"))
	}
	return nil
}

// writeJSONString renders s exactly as encoding/json with
// HTML escaping off: quote/backslash/control escapes,
// invalid UTF-8 as \ufffd, U+2028/U+2029 escaped.
func writeJSONString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			buf.WriteString(s[start:i])
			switch b {
			case '\\', '"':
				buf.WriteByte('\\')
				buf.WriteByte(b)
			case '\n':
				buf.WriteString(`\n`)
			case '\r':
				buf.WriteString(`\r`)
			case '\t':
				buf.WriteString(`\t`)
			default:
				buf.WriteString(`\u00`)
				buf.WriteByte(hex[b>>4])
				buf.WriteByte(hex[b&0xf])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			buf.WriteString(s[start:i])
			buf.WriteString(`\ufffd`)
			i++
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			buf.WriteString(s[start:i])
			buf.WriteString(`\u202`)
			buf.WriteByte(hex[c&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	buf.WriteString(s[start:])
	buf.WriteByte('"')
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
