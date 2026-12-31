package permcoverage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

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
	if !utf8.Valid(raw) {
		// encoding/json would coerce invalid bytes to
		// U+FFFD inside strings; the reviewed record must
		// be the record accounted (review 2026-12-28).
		return fmt.Errorf("permcoverage: %s is not valid UTF-8", what)
	}
	if string(bytes.TrimSpace(raw)) == "null" {
		// A top-level null decodes as a silent zero value;
		// it is not an empty plan/record/report.
		return fmt.Errorf("permcoverage: %s is null", what)
	}
	if key, dup := duplicateKey(raw); dup {
		return fmt.Errorf("permcoverage: %s has duplicate JSON key %s", what, fieldEcho(key))
	}
	if key, bad := nonExactKey(raw); bad {
		return fmt.Errorf("permcoverage: %s has non-canonical JSON key %s (field names are exact)", what, fieldEcho(key))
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
// fieldEcho echoes only known schema or credential
// field names: a raw token pasted as a JSON key must
// never land in stderr or CI logs.
var echoableFields = map[string]bool{
	"notice": true, "summary": true, "rows": true,
	"untested_rows": true, "unknown_executions": true,
	"untestable_operations": true, "results": true,
	"operations": true, "identities": true, "object_refs": true,
	"options": true, "method": true, "path": true,
	"operation_id": true, "label": true, "privilege": true,
	"role": true, "anonymous": true, "location": true,
	"name": true, "owner": true, "accessed_as": true,
	"verdict": true, "class": true, "rule": true, "state": true,
	"token": true, "password": true, "secret": true,
	"authorization": true, "cookie": true, "api_key": true,
	"apikey": true, "access_token": true, "refresh_token": true,
	"private_key": true, "credentials": true, "auth": true,
	"session": true, "jwt": true, "bearer": true,
	"auth_headers": true,
}

func fieldEcho(name string) string {
	if !echoableFields[strings.ToLower(name)] {
		return "(redacted)"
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

// exactFieldNames is every JSON field name the plan,
// executed-record and report structs declare, plus the
// breakdown map keys genuine output carries. A key
// outside the set is either unknown (strictDecode's
// DisallowUnknownFields also refuses it) or a
// case-variant spelling encoding/json would silently
// fold onto a field ("ROWS", "VERDICT" — review
// 2026-12-30); field names are exact on every surface,
// as in the permplan request parser.
var exactFieldNames = map[string]bool{
	// permplan.Plan / Row / Ref / Untestable / Skipped /
	// Summary / ObjectRef
	"notice": true, "rows": true, "untestable": true,
	"unknown_privilege": true, "skipped": true,
	"orphan_object_refs": true, "summary": true,
	"id": true, "method": true, "path": true,
	"operation_id": true, "owner": true, "accessed_as": true,
	"owner_privilege": true, "accessed_as_privilege": true,
	"relation": true, "expectation": true, "class": true,
	"class_reason": true, "object_refs": true,
	"authz_matrix_kind": true, "requires_restore": true,
	"priority": true, "tier": true, "notes": true,
	"location": true, "name": true, "inferred": true,
	"reason": true, "detail": true,
	"operations": true, "testable_operations": true,
	"untestable_operations": true, "duplicate_routes": true,
	"invalid_operations": true, "identities": true,
	"unknown_privilege_identities": true,
	"baseline_self_pairs":          true, "skipped_pairs": true,
	"by_class": true, "by_relation": true, "by_tier": true,
	// Executed (+ wrapper)
	"results": true, "row_id": true, "verdict": true,
	"rule": true, "reportable": true, "candidate": true,
	"cleanup_verified": true,
	// Report / coverage Summary / RowResult / Unknown /
	// Breakdown
	"untested_rows": true, "unknown_executions": true,
	"planned": true, "executed_rows": true, "untested": true,
	"coverage_percent": true, "confirmed": true,
	"not_confirmed": true, "inconclusive": true,
	"demoted": true, "conflicting": true,
	"expected_access": true, "duplicate_rows": true,
	"complete": true, "row": true, "state": true,
	"executions": true, "verdicts": true, "index": true,
	"record": true, "matched_row_id": true, "executed": true,
	// Breakdown map keys genuine output carries.
	"read": true, "write": true, "delete": true,
	"equal_privilege": true, "lower_privilege_access": true,
	"higher_privilege_access": true,
	"P1":                      true, "P2": true, "P3": true, "P4": true,
}

// nonExactKey scans raw JSON iteratively and reports
// the first object key outside exactFieldNames. A
// syntax error reports no key; Decode then judges.
func nonExactKey(raw []byte) (string, bool) {
	type frame struct {
		object       bool
		expectingKey bool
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
				stack = append(stack, frame{object: tok == '{', expectingKey: tok == '{'})
			case '}', ']':
				if len(stack) == 0 {
					return "", false
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectingKey {
				if !exactFieldNames[tok] {
					return tok, true
				}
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

// ParseReport decodes a perm-coverage report (the --json
// output of this package) strictly, then validates its
// internal arithmetic. A hand-edited report whose summary
// disagrees with its rows is refused: shrinking the
// denominator or relabelling a state must not manufacture
// coverage, hide a confirmed row, or fake completeness.
// Unknown fields (credential material) and duplicate keys
// are rejected by strictDecode; errors never echo values.
func ParseReport(raw []byte) (Report, error) {
	if len(raw) > maxInputBytes {
		return Report{}, fmt.Errorf("permcoverage: coverage report exceeds the %d-byte bound", maxInputBytes)
	}
	if err := requireReportShape(raw); err != nil {
		return Report{}, err
	}
	var rep Report
	if err := strictDecode(raw, &rep, "coverage report"); err != nil {
		return Report{}, err
	}
	if err := ValidateReport(rep); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// requireReportShape rejects null/missing top-level and
// summary members before decoding: genuine Account output
// always emits every member (empty arrays/maps, never
// null), and a null rows/summary must not silently become
// a valid empty report that a diff gate waves through.
// Key spellings must be canonical too — encoding/json
// would otherwise accept "Summary"/"ROWS" case-variants.
func requireReportShape(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil // strictDecode reports the syntax error
	}
	for _, key := range []string{"notice", "summary", "rows",
		"untested_rows", "unknown_executions", "untestable_operations"} {
		v, ok := top[key]
		if !ok {
			return fmt.Errorf("permcoverage: coverage report is missing its %s member", key)
		}
		if string(v) == "null" {
			return fmt.Errorf("permcoverage: coverage report %s member is null", key)
		}
	}
	for key := range top {
		switch key {
		case "notice", "summary", "rows", "untested_rows",
			"unknown_executions", "untestable_operations":
		default:
			// Unknown or case-variant key: strictDecode
			// rejects unknown fields; a case-variant of a
			// known key reaches here only when the exact
			// key is also present (duplicate-fold) or the
			// exact-key check above already failed.
			return fmt.Errorf("permcoverage: coverage report has a non-canonical top-level key %s", fieldEcho(key))
		}
	}
	// Nested members (lane G, 2026-12-31): a deleted
	// nested member must not decode as its zero value
	// (executions 0 is an untested row's genuine value).
	if err := requireNestedShape(top); err != nil {
		return err
	}
	var summary map[string]json.RawMessage
	if err := json.Unmarshal(top["summary"], &summary); err != nil {
		return nil
	}
	for _, key := range []string{"planned", "executed_rows", "untested",
		"coverage_percent", "confirmed", "candidate", "not_confirmed",
		"inconclusive", "demoted", "conflicting", "expected_access",
		"duplicate_rows", "unknown_executions", "untestable_operations",
		"by_class", "by_relation", "by_tier", "complete"} {
		v, ok := summary[key]
		if !ok {
			return fmt.Errorf("permcoverage: coverage summary is missing its %s member", key)
		}
		if string(v) == "null" {
			return fmt.Errorf("permcoverage: coverage summary %s member is null", key)
		}
	}
	return nil
}

// requireNestedShape checks required members of nested
// report objects. omitempty members may be absent, but
// no present member may be null except object_refs,
// which hand-built plans emit as null.
func requireNestedShape(top map[string]json.RawMessage) error {
	check := func(raw json.RawMessage, keys []string, what string) error {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil // strictDecode reports the type error
		}
		for _, key := range keys {
			v, ok := obj[key]
			if !ok {
				return fmt.Errorf("permcoverage: coverage %s is missing its %s member", what, key)
			}
			if string(v) == "null" && key != "object_refs" {
				return fmt.Errorf("permcoverage: coverage %s %s member is null", what, key)
			}
		}
		for key, v := range obj {
			if string(v) == "null" && key != "object_refs" {
				return fmt.Errorf("permcoverage: coverage %s %s member is null", what, key)
			}
		}
		return nil
	}
	each := func(raw json.RawMessage, what string, fn func(json.RawMessage) error) error {
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil
		}
		for _, el := range arr {
			if err := fn(el); err != nil {
				return err
			}
		}
		return nil
	}
	rowResult := func(raw json.RawMessage) error {
		if err := check(raw, []string{"row", "state", "executions"}, "row result"); err != nil {
			return err
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil
		}
		return check(obj["row"], []string{
			"id", "method", "path", "owner", "accessed_as", "relation",
			"expectation", "class", "object_refs", "authz_matrix_kind",
			"priority", "tier",
		}, "row")
	}
	for _, key := range []string{"rows", "untested_rows"} {
		if err := each(top[key], key, rowResult); err != nil {
			return err
		}
	}
	if err := each(top["unknown_executions"], "unknown", func(raw json.RawMessage) error {
		if err := check(raw, []string{"index", "reason", "record"}, "unknown entry"); err != nil {
			return err
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil
		}
		return check(obj["record"], []string{"verdict"}, "unknown record")
	}); err != nil {
		return err
	}
	if err := each(top["untestable_operations"], "untestable", func(raw json.RawMessage) error {
		return check(raw, []string{"method", "path", "reason", "detail"}, "untestable entry")
	}); err != nil {
		return err
	}
	var summary map[string]json.RawMessage
	if err := json.Unmarshal(top["summary"], &summary); err == nil {
		for _, key := range []string{"by_class", "by_relation", "by_tier"} {
			var buckets map[string]json.RawMessage
			if err := json.Unmarshal(summary[key], &buckets); err != nil {
				continue
			}
			for _, bucket := range buckets {
				if err := check(bucket, []string{"planned", "executed", "untested"}, "breakdown bucket"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
