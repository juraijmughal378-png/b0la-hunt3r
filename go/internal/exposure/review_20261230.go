package exposure

import (
	"bytes"
	"encoding/json"
	"io"
)

// Lane T wave3 2026-12-30: duplicate JSON keys in a
// response body were judged last-wins by the parser, so
// {"password":"<real>","password":"********"} — or a
// whole duplicate object branch carrying the field —
// produced no finding, although a first-wins consumer
// of the same body sees the real value. That is the
// parser differential jwtclaims refuses and jwtalg
// judges worst-first; here every key occurrence is
// walked from the raw body and judged on its own value,
// so the loudest occurrence wins. Values are judged for
// material only and never stored, as before.

// fieldEvent is one key occurrence in a response body:
// its matching pair, display path, raw name, and whether
// it is a sensitive-named field carrying material.
type fieldEvent struct {
	pair      FieldPair
	display   string
	rawName   string
	sensitive bool
}

// duplicateAwareFieldEvents walks the raw body token by
// token, returning one event per key occurrence in
// document order. It reports false when the raw body is
// not one JSON value the standard decoder accepts; the
// caller then falls back to the parsed-body walk.
func duplicateAwareFieldEvents(raw []byte) ([]fieldEvent, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	events := []fieldEvent{}
	if _, err := walkJSONValue(dec, "", "", 0, &events); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return events, true
}

// walkJSONValue consumes one JSON value, appending an
// event for every object key inside it, and reports
// whether the value carries material at any depth (see
// valueMaterial).
func walkJSONValue(dec *json.Decoder, path, display string, depth int, events *[]fieldEvent) (bool, error) {
	if depth > maxResponseDepth {
		var discard json.RawMessage
		if err := dec.Decode(&discard); err != nil {
			return false, err
		}
		return false, nil
	}
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return valueMaterial(tok, depth), nil
	}
	switch delim {
	case '{':
		material := false
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false, err
			}
			name, _ := keyTok.(string)
			child := joinFieldPath(path, name)
			childDisplay := escapePathComponent(redactFieldComponent(name))
			if display != "" {
				childDisplay = display + "." + childDisplay
			}
			idx := len(*events)
			*events = append(*events, fieldEvent{
				pair:    FieldPair{path, escapePathComponent(name)},
				display: childDisplay,
				rawName: name,
			})
			childMaterial, err := walkJSONValue(dec, child, childDisplay, depth+1, events)
			if err != nil {
				return false, err
			}
			// sensitiveMaterial judges the name's
			// exemptions plus whether the value
			// carries material; the sentinel stands
			// in for the already-judged value so no
			// real value is ever retained.
			var sentinel any
			if childMaterial {
				sentinel = "material"
			}
			(*events)[idx].sensitive = IsSensitiveName(name) &&
				sensitiveMaterial(name, sentinel)
			material = material || childMaterial
		}
		if _, err := dec.Token(); err != nil { // closing brace
			return false, err
		}
		return material, nil
	case '[':
		child := "[*]"
		if path != "" {
			child = path + "[*]"
		}
		childDisplay := "[*]"
		if display != "" {
			childDisplay = display + "[*]"
		}
		material := false
		for dec.More() {
			itemMaterial, err := walkJSONValue(dec, child, childDisplay, depth+1, events)
			if err != nil {
				return false, err
			}
			material = material || itemMaterial
		}
		if _, err := dec.Token(); err != nil { // closing bracket
			return false, err
		}
		return material, nil
	default:
		return false, io.ErrUnexpectedEOF
	}
}
