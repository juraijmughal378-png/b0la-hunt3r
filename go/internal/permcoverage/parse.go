package permcoverage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/permplan"
)

const maxInputBytes = 16 << 20

// ParsePlan decodes a permplan JSON plan strictly:
// unknown fields and duplicate keys are rejected, so a
// credential field pasted into the plan fails loudly
// instead of being carried, and the reviewed plan is
// the plan accounted. Errors never echo values.
func ParsePlan(raw []byte) (permplan.Plan, error) {
	var plan permplan.Plan
	if err := strictDecode(raw, &plan, "plan"); err != nil {
		return permplan.Plan{}, err
	}
	return plan, nil
}

// ParseExecuted decodes the executed-results record:
// either a bare JSON array of records or an object with
// a "results" array (the authz-matrix --json-out shape
// is a bare array; records there match by tuple only
// when they carry method/path/owner/accessed_as).
// Strict: unknown fields (credential material) and
// duplicate keys are rejected.
func ParseExecuted(raw []byte) ([]Executed, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("permcoverage: executed record is empty")
	}
	if trimmed[0] == '{' {
		var wrap struct {
			Results []Executed `json:"results"`
		}
		if err := strictDecode(raw, &wrap, "executed record"); err != nil {
			return nil, err
		}
		if wrap.Results == nil {
			return nil, fmt.Errorf("permcoverage: executed record object has no results array")
		}
		return wrap.Results, nil
	}
	var recs []Executed
	if err := strictDecode(raw, &recs, "executed record"); err != nil {
		return nil, err
	}
	if recs == nil {
		recs = []Executed{}
	}
	return recs, nil
}

func strictDecode(raw []byte, dst any, what string) error {
	if len(raw) > maxInputBytes {
		return fmt.Errorf("permcoverage: %s exceeds the %d-byte bound", what, maxInputBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("permcoverage: %s is empty", what)
	}
	if key, dup := duplicateKey(raw); dup {
		return fmt.Errorf("permcoverage: %s has duplicate JSON key %s", what, fieldEcho(key))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if name, ok := unknownFieldName(err); ok {
			return fmt.Errorf("permcoverage: %s is not valid JSON: unknown field %s (credential fields are never accepted)", what, fieldEcho(name))
		}
		return fmt.Errorf("permcoverage: %s is not valid JSON: %w", what, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("permcoverage: %s has trailing data after the JSON value", what)
	}
	return nil
}

func unknownFieldName(err error) (string, bool) {
	msg := err.Error()
	const prefix = `json: unknown field "`
	i := strings.Index(msg, prefix)
	if i < 0 {
		return "", false
	}
	rest := msg[i+len(prefix):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return "", false
	}
	return rest[:j], true
}

// fieldEcho echoes a field name only when it looks like
// one, so a secret pasted as a key is not leaked.
func fieldEcho(name string) string {
	if name == "" || len(name) > 64 || secretShaped(name) {
		return "(redacted)"
	}
	for _, r := range name {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-') {
			return "(redacted)"
		}
	}
	return fmt.Sprintf("%q", name)
}

// duplicateKey scans raw JSON iteratively and reports the
// first object key repeating within its object, compared
// case-insensitively after escape decoding, as
// encoding/json matches struct fields. A syntax error
// reports no duplicate; Decode then judges.
func duplicateKey(raw []byte) (string, bool) {
	type frame struct {
		object       bool
		expectingKey bool
		keys         map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectingKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		switch tok := tok.(type) {
		case json.Delim:
			switch tok {
			case '{', '[':
				if len(stack) >= 10000 {
					return "", false
				}
				f := frame{object: tok == '{', expectingKey: tok == '{'}
				if f.object {
					f.keys = make(map[string]bool)
				}
				stack = append(stack, f)
			case '}', ']':
				if len(stack) == 0 {
					return "", false
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectingKey {
				folded := foldKey(tok)
				if stack[n-1].keys[folded] {
					return tok, true
				}
				stack[n-1].keys[folded] = true
				stack[n-1].expectingKey = false
			} else {
				valueDone()
			}
		default:
			valueDone()
		}
	}
}

func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'ſ':
			return 's'
		case 'K':
			return 'k'
		}
		return unicode.ToLower(r)
	}, s)
}
