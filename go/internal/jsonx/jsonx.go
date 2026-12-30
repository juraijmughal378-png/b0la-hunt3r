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
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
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
	buf.Grow(sizeHint(value))
	if err := writeCanonical(&buf, value, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sizeHint estimates rendered size so the buffer
// allocates once instead of doubling (speed lane
// 2026-12-25). Capped: past the cap the buffer grows
// normally, and the cap also bounds the walk on shared
// or cyclic hand-built values (each node charges at
// least one byte before recursing).
func sizeHint(value any) int {
	const capHint = 256 << 10
	total := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if total >= capHint || depth > maxRenderDepth {
			return
		}
		switch t := v.(type) {
		case string:
			total += len(t) + 2
		case json.Number:
			total += len(t) + 1
		case *Object:
			if t == nil {
				total += 4
				return
			}
			total += 2
			for _, k := range t.Keys {
				total += len(k) + 3
				walk(t.Values[k], depth+1)
				if total >= capHint {
					return
				}
			}
		case map[string]any:
			total += 2
			for k, val := range t {
				total += len(k) + 3
				walk(val, depth+1)
				if total >= capHint {
					return
				}
			}
		case []any:
			total += 2
			for _, item := range t {
				walk(item, depth+1)
				if total >= capHint {
					return
				}
			}
		default:
			total += 8
		}
	}
	walk(value, 0)
	if total > capHint {
		return capHint
	}
	return total
}

// writeJSONNumber writes a json.Number exactly as
// encoding/json Marshal does — empty renders 0, a
// valid JSON number literal renders as-is, anything
// else errors — without Marshal's per-number alloc.
func writeJSONNumber(buf *bytes.Buffer, n json.Number) error {
	s := string(n)
	if s == "" {
		buf.WriteByte('0')
		return nil
	}
	if !validJSONNumber(s) {
		return fmt.Errorf("json: invalid number literal %q", s)
	}
	buf.WriteString(s)
	return nil
}

// validJSONNumber is the JSON number grammar:
// -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
func validJSONNumber(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) {
		return false
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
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
		writeJSONString(buf, v, false)
	case json.Number:
		if err := writeJSONNumber(buf, v); err != nil {
			return err
		}
	case Object:
		// A non-pointer Object is the same ordered
		// object, not its exported struct fields
		// (2026-12-29).
		return writeCanonical(buf, &v, depth)
	case *Object:
		if v == nil {
			buf.WriteString("null")
			return nil
		}
		// Sorted copy + adjacent dedupe replaces the
		// seen-map (one map alloc per object): same
		// sorted unique key set.
		keys := make([]string, len(v.Keys))
		copy(keys, v.Keys)
		sort.Strings(keys)
		buf.WriteByte('{')
		first := true
		for i, k := range keys {
			if i > 0 && k == keys[i-1] {
				continue
			}
			if !first {
				buf.WriteByte(',')
			}
			first = false
			writeJSONString(buf, k, false)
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
			writeJSONString(buf, k, false)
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
		if norm, ok := normalizeTyped(v, depth); ok {
			return writeCanonical(buf, norm, depth+1)
		}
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

// normalizeTyped converts a typed slice/array/map
// container (e.g. []*Object, map[string]*Object) into
// []any / map[string]any so nested *Object values render
// as objects, not exported struct fields (2026-12-28b).
// ok is false for non-containers, []byte (base64 in
// encoding/json) and non-string-keyed maps.
func normalizeTyped(value any, depth int) (any, bool) {
	if depth > maxRenderDepth {
		return nil, false
	}
	rv := reflect.ValueOf(value)
	// A struct (or pointer to one) carrying an Object
	// field must render the object, not its exported
	// Keys/Values fields (2026-12-29 second pass).
	// Object itself is excluded — the renderers handle
	// it directly. A Marshaler struct (time.Time)
	// renders by its own MarshalJSON.
	if rv.Kind() == reflect.Struct ||
		rv.Kind() == reflect.Pointer && !rv.IsNil() &&
			rv.Elem().Kind() == reflect.Struct {
		if _, isObject := value.(Object); isObject {
			return nil, false
		}
		if _, isObject := value.(*Object); isObject {
			return nil, false
		}
		if _, isMarshaler := value.(json.Marshaler); isMarshaler {
			raw, err := json.Marshal(value)
			if err != nil {
				return nil, false
			}
			parsed, err := Parse(raw)
			if err != nil {
				return nil, false
			}
			return parsed, true
		}
		return structToObject(rv, depth), true
	}
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil, false
		}
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			return nil, true
		}
		out := make([]any, rv.Len())
		for i := range out {
			item := rv.Index(i).Interface()
			if norm, ok := normalizeTyped(item, depth+1); ok {
				item = norm
			}
			out[i] = item
		}
		return out, true
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return nil, false
		}
		if rv.IsNil() {
			return nil, true
		}
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			item := iter.Value().Interface()
			if norm, ok := normalizeTyped(item, depth+1); ok {
				item = norm
			}
			out[iter.Key().String()] = item
		}
		return out, true
	}
	return nil, false
}

// structToObject renders a hand-built struct as an
// ordered Object by its json tags (field order kept,
// "-" skipped, omitempty and ",string" honoured with
// encoding/json semantics, embedded structs flattened),
// converting field values recursively so a
// nested Object stays an object instead of its exported
// Keys/Values fields (2026-12-29 second pass). Depth
// bounds cyclic hand-built values.
func structToObject(rv reflect.Value, depth int) *Object {
	obj := &Object{Values: make(map[string]any)}
	if depth > maxRenderDepth {
		return obj
	}
	// Duplicate keys follow encoding/json dominance
	// (2026-12-29 third pass): the shallowest field of a
	// name wins (an outer field beats an embedded one,
	// whatever the declaration order), and same-level
	// duplicates are dropped unless exactly one is
	// JSON-tagged. Candidates keep first-seen order.
	type candidate struct {
		name   string
		value  any
		depth  int
		tagged bool
		omit   bool // omitempty and empty: judged after dominance
	}
	var cands []candidate
	var collect func(rv reflect.Value, embedDepth int)
	collect = func(rv reflect.Value, embedDepth int) {
		if rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return
			}
			rv = rv.Elem()
		}
		if rv.Kind() != reflect.Struct {
			return
		}
		rt := rv.Type()
		for i := 0; i < rt.NumField(); i++ {
			field := rt.Field(i)
			if field.PkgPath != "" && !field.Anonymous {
				continue // unexported
			}
			tag := field.Tag.Get("json")
			name, opts := tag, ""
			for j := 0; j < len(tag); j++ {
				if tag[j] == ',' {
					name, opts = tag[:j], tag[j+1:]
					break
				}
			}
			if name == "-" {
				continue
			}
			fv := rv.Field(i)
			if !fv.CanInterface() {
				continue
			}
			if field.Anonymous && name == "" {
				inner := fv
				if inner.Kind() == reflect.Pointer {
					if inner.IsNil() {
						continue
					}
					inner = inner.Elem()
				}
				if inner.Kind() == reflect.Struct {
					if _, isObject := fv.Interface().(Object); !isObject {
						if _, isObject := fv.Interface().(*Object); !isObject {
							collect(fv, embedDepth+1)
							continue
						}
					}
				}
			}
			tagged := name != ""
			if name == "" {
				name = field.Name
			}
			omitEmpty, quoted := false, false
			for _, opt := range splitComma(opts) {
				switch opt {
				case "omitempty":
					omitEmpty = true
				case "string":
					quoted = true
				}
			}
			// Omitempty is not applied here: dominance
			// resolves first, and an omitted winner
			// must not resurrect the losing duplicate
			// (2026-12-30). Emptiness is encoding/json's
			// isEmptyValue, not IsZero: an empty slice
			// omits, a zero array/struct does not.
			omit := omitEmpty && isEmptyJSONValue(fv)
			value := fv.Interface()
			if quoted {
				if text, ok := quotedStringValue(fv); ok {
					value = text
				} else if norm, ok := normalizeTyped(value, depth+1); ok {
					value = norm
				}
			} else if norm, ok := normalizeTyped(value, depth+1); ok {
				value = norm
			}
			cands = append(cands, candidate{name, value, embedDepth, tagged, omit})
		}
	}
	collect(rv, 0)
	// Resolve dominance per name, keeping the position of
	// the name's first candidate.
	order := []string{}
	byName := map[string][]candidate{}
	for _, c := range cands {
		if _, seen := byName[c.name]; !seen {
			order = append(order, c.name)
		}
		byName[c.name] = append(byName[c.name], c)
	}
	for _, name := range order {
		group := byName[name]
		minDepth := group[0].depth
		for _, c := range group {
			if c.depth < minDepth {
				minDepth = c.depth
			}
		}
		var shallow []candidate
		for _, c := range group {
			if c.depth == minDepth {
				shallow = append(shallow, c)
			}
		}
		if len(shallow) > 1 {
			var tagged []candidate
			for _, c := range shallow {
				if c.tagged {
					tagged = append(tagged, c)
				}
			}
			if len(tagged) > 0 {
				shallow = tagged
			}
		}
		if len(shallow) != 1 {
			continue // ambiguous duplicate: dropped
		}
		if shallow[0].omit {
			continue // dominant field omitted as empty
		}
		obj.Keys = append(obj.Keys, name)
		obj.Values[name] = shallow[0].value
	}
	return obj
}

// isEmptyJSONValue mirrors encoding/json's omitempty
// emptiness: false, 0, a nil pointer/interface, or an
// empty array/slice/map/string. A zero struct or array
// of zeroes is not empty.
func isEmptyJSONValue(fv reflect.Value) bool {
	switch fv.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return fv.Len() == 0
	case reflect.Bool:
		return !fv.Bool()
	case reflect.Complex64, reflect.Complex128:
		return fv.Complex() == 0
	case reflect.Int, reflect.Int8, reflect.Int16,
		reflect.Int32, reflect.Int64:
		return fv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16,
		reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return fv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return fv.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return fv.IsNil()
	}
	return false
}

// quotedStringValue applies the ",string" tag option:
// a string/bool/number field (behind a pointer or
// interface) renders as a JSON string carrying its
// literal form, so 3 becomes "3" and "x" becomes
// "\"x\"", exactly as encoding/json marshals it. A
// Marshaler/TextMarshaler field renders by its own
// marshaling and the option does not apply; ok is
// false then, and for kinds the option ignores.
func quotedStringValue(fv reflect.Value) (string, bool) {
	value := fv
	for value.Kind() == reflect.Pointer ||
		value.Kind() == reflect.Interface {
		if value.IsNil() {
			return "", false
		}
		if _, isMarshaler := value.Interface().(json.Marshaler); isMarshaler {
			return "", false
		}
		if _, isText := value.Interface().(encoding.TextMarshaler); isText {
			return "", false
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16,
		reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16,
		reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
	default:
		return "", false
	}
	if !value.CanInterface() {
		return "", false
	}
	if _, isMarshaler := value.Interface().(json.Marshaler); isMarshaler {
		return "", false
	}
	if _, isText := value.Interface().(encoding.TextMarshaler); isText {
		return "", false
	}
	raw, err := json.Marshal(value.Interface())
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	parts := []string{}
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// writeJSONString renders s exactly as encoding/json:
// quote/backslash/control escapes, invalid UTF-8 as
// \ufffd, U+2028/U+2029 escaped, and <>& escaped as
// \u003c/\u003e/\u0026 only when html is set (Marshal
// default; Canonical renders with it off).
func writeJSONString(buf *bytes.Buffer, s string, html bool) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' &&
				!(html && (b == '<' || b == '>' || b == '&')) {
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
	var buf bytes.Buffer
	buf.Grow(sizeHint(value))
	writePythonJSON(&buf, value, 0)
	return buf.String()
}

func writePythonJSON(buf *bytes.Buffer, value any, depth int) {
	if depth > maxRenderDepth {
		buf.WriteString("null")
		return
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
		// Marshal-default HTML escaping, as before.
		writeJSONString(buf, v, true)
	case json.Number:
		// A hand-built invalid Number must not emit
		// invalid JSON into a request body.
		if err := writeJSONNumber(buf, v); err != nil {
			buf.WriteString("null")
		}
	case Object:
		// Non-pointer Object: render the object, not
		// its exported struct fields (2026-12-29).
		writePythonJSON(buf, &v, depth)
	case *Object:
		if v == nil {
			buf.WriteString("null")
			return
		}
		buf.WriteByte('{')
		// Duplicate Keys render once (first wins).
		// Small objects scan linearly instead of
		// allocating a seen-map per object.
		var seen map[string]bool
		if len(v.Keys) > 16 {
			seen = make(map[string]bool, len(v.Keys))
		}
		first := true
		for i, key := range v.Keys {
			if seen != nil {
				if seen[key] {
					continue
				}
				seen[key] = true
			} else {
				dup := false
				for _, prev := range v.Keys[:i] {
					if prev == key {
						dup = true
						break
					}
				}
				if dup {
					continue
				}
			}
			if !first {
				buf.WriteString(", ")
			}
			first = false
			writeJSONString(buf, key, true)
			buf.WriteString(": ")
			writePythonJSON(buf, v.Values[key], depth+1)
		}
		buf.WriteByte('}')
	case map[string]any:
		// Plain maps (Canonical already handles them)
		// render with Python separators and sorted keys
		// for determinism, not compact Marshal output
		// (2026-12-28).
		if v == nil {
			buf.WriteString("null")
			return
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeJSONString(buf, k, true)
			buf.WriteString(": ")
			writePythonJSON(buf, v[k], depth+1)
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteString(", ")
			}
			writePythonJSON(buf, item, depth+1)
		}
		buf.WriteByte(']')
	default:
		// NaN/Inf/func/chan cannot be JSON: null, never
		// an empty hole that invalidates the document.
		// Typed containers ([]string, map[string]int)
		// re-render through Parse so they carry Python
		// separators, not compact Marshal output
		// (2026-12-28).
		if norm, ok := normalizeTyped(v, depth); ok {
			writePythonJSON(buf, norm, depth+1)
			return
		}
		if raw, err := json.Marshal(v); err == nil {
			if parsed, perr := Parse(raw); perr == nil {
				writePythonJSON(buf, parsed, depth+1)
			} else {
				buf.Write(raw)
			}
		} else {
			buf.WriteString("null")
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
