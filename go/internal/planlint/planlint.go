// Package planlint validates an authz-matrix plan
// offline, before any traffic is sent. It mirrors the
// plan JSON consumed by the authz-matrix command and
// catches the mistakes that would otherwise surface
// mid-run — or worse, silently weaken the proof: a
// marker planted in the attacker's write body, a
// restore that does not re-plant the marker, a DELETE
// with no way to restore (candidate only, never
// reportable), or a read check carrying write fields
// that will be ignored.
//
// Lint never touches the network or the filesystem:
// marker_file is not opened, URLs are only parsed.
package planlint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Severity values for Problem.Severity.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// markerPlaceholder is the exact token the runner
// substitutes with the canary marker in a restore
// body. Substitution is exact, so "{{ marker }}" in a
// restore body would be sent literally.
const markerPlaceholder = "{{marker}}"

// markerLike matches the placeholder with optional
// inner spacing and any letter case. In a write body
// even a spaced or wrong-case variant is an error: the
// marker must never be sent as the attacker identity,
// in any spelling an operator might expect a template
// engine to expand. Substitution is exact, so only
// "{{marker}}" itself is ever replaced.
var markerLike = regexp.MustCompile(`(?i)\{\{\s*marker\s*\}\}`)

// hasNonExactMarker reports whether s carries a
// placeholder-like token that is not the exact
// "{{marker}}" the runner substitutes.
func hasNonExactMarker(s string) bool {
	for _, m := range markerLike.FindAllString(s, -1) {
		if m != markerPlaceholder {
			return true
		}
	}
	return false
}

// quotedEcho renders a short, simple enum-shaped value
// (a kind, method or scheme) quoted for a lint message,
// and redacts anything else. A secret pasted into an
// enum field must not be echoed back into lint output;
// ordinary values like "delete" or "GET" stay named.
func quotedEcho(s string) string {
	t := strings.TrimSpace(s)
	if t == "" || len(t) > 32 {
		return `"<redacted>"`
	}
	for _, r := range t {
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '_' || r == '+' || r == '-') {
			continue
		}
		return `"<redacted>"`
	}
	return strconv.Quote(t)
}

// Check mirrors one authz-matrix plan check.
type Check struct {
	Name          string `json:"name"`
	Kind          string `json:"kind,omitempty"` // "write" (default when empty), "read" or "function"
	ReadURL       string `json:"read_url"`
	ReadMethod    string `json:"read_method,omitempty"` // GET (default) or POST (GraphQL query snapshot)
	ReadBody      string `json:"read_body,omitempty"`   // GraphQL query envelope
	WriteMethod   string `json:"write_method"`
	WriteURL      string `json:"write_url"`
	WriteBody     string `json:"write_body,omitempty"`
	RestoreMethod string `json:"restore_method,omitempty"` // defaults to PUT in the runner
	RestoreURL    string `json:"restore_url,omitempty"`
	RestoreBody   string `json:"restore_body,omitempty"`
	MarkerFile    string `json:"marker_file,omitempty"`
	// Settle polling (2026-12-18): extra post-state
	// reads for async deletes/replica lag. 0 = default
	// single read; PostReads cap 5, SettleMS cap 10000.
	PostReads int `json:"post_reads,omitempty"`
	SettleMS  int `json:"settle_ms,omitempty"`

	// Function-kind fields (2026-12-16): one privileged
	// request replayed as the low-privilege identity
	// against the admin baseline via internal/bfla.
	// URL/Method/Body are the recorded privileged
	// request (Method defaults to GET; URL and Body may
	// carry {{marker}} for per-leg state proof with
	// VerifyURL). ExpectContains/ExpectAbsent declare
	// the proof/effect value when no marker file proof
	// is used. Admin/As optionally name identities from
	// the identities file, defaulting to the matrix
	// --owner (as admin) and --as.
	URL            string `json:"url,omitempty"`
	Method         string `json:"method,omitempty"`
	Body           string `json:"body,omitempty"`
	ExpectContains string `json:"expect_contains,omitempty"`
	ExpectAbsent   string `json:"expect_absent,omitempty"`
	VerifyURL      string `json:"verify_url,omitempty"`
	Admin          string `json:"admin,omitempty"`
	As             string `json:"as,omitempty"`

	// Markerless-delete fields (2026-12-21): composite
	// object/control tokens in the owner view; second
	// fresh object for a reportable verdict.
	ObjectToken       string `json:"object_token,omitempty"`
	ControlToken      string `json:"control_token,omitempty"`
	SecondWriteURL    string `json:"second_write_url,omitempty"`
	SecondObjectToken string `json:"second_object_token,omitempty"`
}

// Plan mirrors an authz-matrix plan file.
type Plan struct {
	Checks []Check `json:"checks"`
}

// Problem is one lint finding. Check is the offending
// check's name, "checks[<i>]" when the check has no
// name, or "" for a plan-level problem.
type Problem struct {
	Check    string `json:"check"`
	Severity string `json:"severity"` // SeverityError or SeverityWarning
	Message  string `json:"message"`
}

// Parse decodes a plan from JSON. Unknown fields are
// rejected: a misspelled field (e.g. "restore_ulr")
// would otherwise be silently ignored by the runner,
// quietly dropping the restore. Duplicate keys are
// rejected too: encoding/json keeps the last value, so
// a duplicated "checks" or check field would make the
// reviewed plan differ from the plan that runs.
// Trailing data after the plan object is also rejected.
func Parse(raw []byte) (Plan, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Plan{}, fmt.Errorf("plan is empty")
	}
	if key, dup := duplicateKey(raw); dup {
		return Plan{}, fmt.Errorf("plan has duplicate JSON key %s", fieldEcho(key))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var plan Plan
	if err := dec.Decode(&plan); err != nil {
		// An unknown-field error names the field; echo
		// it only when it looks like a field name, so a
		// secret pasted as a key is not leaked.
		if name, ok := unknownFieldName(err); ok {
			return Plan{}, fmt.Errorf("plan is not valid JSON: unknown field %s", fieldEcho(name))
		}
		return Plan{}, fmt.Errorf("plan is not valid JSON: %w", err)
	}
	// Exactly one JSON value: anything after the plan
	// object (other than whitespace) is an error.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Plan{}, fmt.Errorf("plan has trailing data after the JSON object")
		}
		return Plan{}, fmt.Errorf("plan has trailing data after the JSON object: %w", err)
	}
	return plan, nil
}

// fieldEcho renders a JSON field name for an error
// message when it looks like one (lowercase snake_case,
// as every plan field is), and redacts anything else.
func fieldEcho(name string) string {
	if name == "" || len(name) > 40 {
		return `"<redacted>"`
	}
	for i, r := range name {
		if r >= 'a' && r <= 'z' || i > 0 && (r >= '0' && r <= '9' || r == '_') {
			continue
		}
		return `"<redacted>"`
	}
	return strconv.Quote(name)
}

// unknownFieldName extracts the field name from an
// encoding/json unknown-field error, if that is what
// err is.
func unknownFieldName(err error) (string, bool) {
	const prefix = "json: unknown field "
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		return "", false
	}
	name, uerr := strconv.Unquote(strings.TrimPrefix(msg, prefix))
	if uerr != nil {
		return "", false
	}
	return name, true
}

// duplicateKey scans raw JSON iteratively (no recursion,
// depth capped where encoding/json itself gives up) and
// reports the first object key that repeats within its
// object, comparing keys the way encoding/json matches
// struct fields: case-insensitively, after escape
// decoding, so "name", "NAME" and "na\u006de" collide.
// A syntax error reports no duplicate; Decode then
// produces the canonical error.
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
			return "", false // EOF or syntax error: Decode judges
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
		default: // number, bool, nil
			valueDone()
		}
	}
}

// foldKey folds a JSON key for duplicate comparison:
// ASCII/Unicode lower-casing plus the two special folds
// encoding/json applies (long s and Kelvin sign).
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

// HasErrors reports whether any problem is an error.
// Warnings alone do not block a run.
func HasErrors(problems []Problem) bool {
	for _, p := range problems {
		if p.Severity == SeverityError {
			return true
		}
	}
	return false
}

// Lint validates plan and returns every problem found,
// in plan order. A clean plan returns an empty slice.
//
// Errors: empty plan; empty, duplicate or
// control-character check names; kind other than
// read/write/function (empty means write, as in the
// runner) or a padded read kind; missing read_url
// (read/write) or url (function); any URL that is not
// absolute http(s), is whitespace-padded, carries
// embedded credentials or an out-of-range port; a
// write check whose method is not PUT/PATCH/DELETE/
// POST or that has no write_url; an invalid
// restore_method; blank (whitespace-only) restore/
// verify URLs or identity labels; {{marker}} in a
// write_body or in a read/write check URL (never
// substituted there); a function check the bfla probe
// would refuse before traffic (bad method, both expect
// fields, expect_absent or restore without verify_url,
// short or all-whitespace expect value, {{marker}}
// templating without verify_url, fixed state effect
// without restore, proof value inside the recorded
// request in any encoding, admin == as).
//
// Warnings: a restore_url whose body does not contain
// {{marker}} when the write or restore method is
// PUT/PATCH (the restored object would lack the canary,
// so no second clean run); a DELETE with no restore
// (candidate only); restore fields without restore_url
// and fields set for a different kind than the check's
// (they will be ignored); a URL fragment (never sent);
// a blank marker_file; a templated function state check
// with no restore (effect left in
// place, cleanup unverified).
func Lint(plan Plan) []Problem {
	problems := []Problem{}
	add := func(check, severity, format string, args ...any) {
		problems = append(problems, Problem{
			Check:    check,
			Severity: severity,
			Message:  fmt.Sprintf(format, args...),
		})
	}

	if len(plan.Checks) == 0 {
		add("", SeverityError, "plan has no checks")
		return problems
	}

	seen := make(map[string]int, len(plan.Checks))
	for i, check := range plan.Checks {
		name := strings.TrimSpace(check.Name)
		// The label is printed verbatim in lint output,
		// so control/format characters in a name would
		// forge log lines; flag them and neutralise the
		// label (ordinary names are unchanged).
		label := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return '�'
			}
			return r
		}, name)
		if label == "" {
			label = fmt.Sprintf("checks[%d]", i)
			add(label, SeverityError, "check name is empty")
		} else if first, dup := seen[name]; dup {
			add(label, SeverityError,
				"duplicate check name %q (first used by checks[%d])", label, first)
		} else {
			seen[name] = i
		}
		if check.PostReads < 0 || check.PostReads > 5 {
			add(label, SeverityError, "post_reads %d out of range 0-5", check.PostReads)
		}
		if check.SettleMS < 0 || check.SettleMS > 10000 {
			add(label, SeverityError, "settle_ms %d out of range 0-10000", check.SettleMS)
		}
		if !strings.EqualFold(strings.TrimSpace(check.Kind), "markerless-delete") &&
			strings.EqualFold(strings.TrimSpace(check.WriteMethod), "DELETE") &&
			check.PostReads < 2 {
			add(label, SeverityWarning,
				"DELETE check without settle polling (post_reads<2): an eventually-consistent delete can read back present once and judge NOT_CONFIRMED; post_reads 3 with settle_ms is the recommended shape")
		}
		if strings.ContainsFunc(check.Name, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) {
			add(label, SeverityError,
				"check name contains control or format characters")
		}
		if check.MarkerFile != "" && strings.TrimSpace(check.MarkerFile) == "" {
			add(label, SeverityWarning,
				"marker_file is blank (whitespace only); it overrides the default marker file in the runner")
		}

		kind := strings.ToLower(strings.TrimSpace(check.Kind))
		if kind == "" {
			kind = "write" // runner default
		}
		kindValid := kind == "read" || kind == "write" || kind == "function" || kind == "markerless-delete"
		if !kindValid {
			add(label, SeverityError,
				"kind %s is not \"read\", \"write\", \"function\" or \"markerless-delete\"", quotedEcho(check.Kind))
		}
		if kind == "read" && check.Kind != strings.TrimSpace(check.Kind) {
			// The runner trims kind for write/function
			// but compares read with EqualFold and no
			// trim, so a padded read would run as a
			// write check. Flag it until the runner
			// trims uniformly.
			add(label, SeverityError,
				"kind \"read\" must not be padded with whitespace: the runner compares the read kind without trimming, so a padded read would run as a write check")
		}

		// read_url is required for read/write kinds: a
		// read check replays it, a write check reads the
		// owner's object back through it for proof. A
		// function check names its privileged request in
		// url instead (lintFunction requires it).
		if kind != "function" {
			if strings.TrimSpace(check.ReadURL) == "" {
				add(label, SeverityError, "read_url is missing")
			} else {
				lintURL(add, label, "read_url", check.ReadURL)
			}
		} else if strings.TrimSpace(check.ReadURL) != "" {
			lintURL(add, label, "read_url", check.ReadURL)
		}
		// GraphQL snapshot leg (2026-12-19): read_method
		// GET/POST only; a read_body must be a single
		// GraphQL query operation — a mutation in a read
		// leg would execute as the owner/other identity
		// and manufacture or destroy proof.
		if rm := strings.ToUpper(strings.TrimSpace(check.ReadMethod)); rm != "" && rm != "GET" && rm != "POST" && rm != "QUERY" {
			add(label, SeverityError, "read_method must be GET, POST (GraphQL query) or QUERY")
		}
		if strings.TrimSpace(check.ReadBody) != "" && !stateverify.IsSafeReadBody(check.ReadMethod, check.ReadBody) {
			add(label, SeverityError, "read_body is not a safe read body (single GraphQL query, or QUERY with a mutation-free JSON filter); mutation/subscription/batch documents are refused")
		}
		if markerLike.MatchString(check.ReadBody) {
			add(label, SeverityError, "read_body contains {{marker}}: the marker must never be sent in a read leg")
		}
		if kind == "markerless-delete" {
			if strings.TrimSpace(check.ObjectToken) == "" ||
				strings.TrimSpace(check.ControlToken) == "" {
				add(label, SeverityError, "markerless-delete check needs object_token and control_token (composite fragments in the owner view)")
			}
			if wm := strings.ToUpper(strings.TrimSpace(check.WriteMethod)); wm != "" && wm != "DELETE" {
				add(label, SeverityError, "markerless-delete is DELETE only")
			}
			if (check.SecondWriteURL == "") != (check.SecondObjectToken == "") {
				add(label, SeverityError, "second_write_url and second_object_token must be supplied together")
			}
			for _, tok := range []struct{ name, value string }{
				{"object_token", check.ObjectToken},
				{"control_token", check.ControlToken},
				{"second_object_token", check.SecondObjectToken},
			} {
				if tok.value != "" && !strongMarkerlessToken(tok.value) {
					add(label, SeverityError, "%s is too weak: need a composite fragment naming an \"id\" field plus a second numeric scope field", tok.name)
				}
			}
			if check.SecondObjectToken != "" &&
				check.SecondObjectToken == check.ObjectToken {
				add(label, SeverityError, "second_object_token equals object_token: the second run needs a fresh object")
			}
		}
		if kind == "read" {
			if act := destructiveActionSegment(check.ReadURL); act != "" {
				add(label, SeverityError,
					"read check targets a destructive action (%s); use write/function kind with restore, a read leg must never mutate", act)
			}
		}
		if strings.TrimSpace(check.WriteURL) != "" {
			lintURL(add, label, "write_url", check.WriteURL)
		}
		if strings.TrimSpace(check.RestoreURL) != "" {
			lintURL(add, label, "restore_url", check.RestoreURL)
		}
		if strings.TrimSpace(check.URL) != "" {
			lintURL(add, label, "url", check.URL)
		}
		if strings.TrimSpace(check.VerifyURL) != "" {
			lintURL(add, label, "verify_url", check.VerifyURL)
		}
		if strings.TrimSpace(check.SecondWriteURL) != "" {
			lintURL(add, label, "second_write_url", check.SecondWriteURL)
		}

		// The marker proves the attacker reached the
		// owner's data; sending it in the attacker's
		// own write body would manufacture that proof.
		// (Function checks template {{marker}} in body
		// legitimately for state proof; lintFunction
		// polices that shape instead.)
		if kind != "function" && markerLike.MatchString(check.WriteBody) {
			add(label, SeverityError,
				"write_body contains {{marker}}: the marker must never be sent as the attacker")
		}
		// For read/write checks the runner substitutes
		// {{marker}} only in restore_body; in a URL the
		// placeholder (exact, spaced or wrong-case)
		// would be sent literally and the check could
		// never prove anything.
		if kindValid && kind != "function" {
			for _, f := range []struct{ name, value string }{
				{"read_url", check.ReadURL},
				{"write_url", check.WriteURL},
				{"restore_url", check.RestoreURL},
			} {
				if markerLike.MatchString(f.value) {
					add(label, SeverityError,
						"%s contains {{marker}}, which is never substituted in a read/write check URL (only restore_body is templated); it would be sent literally",
						f.name)
				}
			}
		}

		if !kindValid {
			continue // kind-specific rules would only cascade
		}
		switch kind {
		case "read":
			lintRead(add, label, check)
			lintIgnoredFunctionFields(add, label, check)
		case "function":
			lintFunction(add, label, check)
		case "markerless-delete":
			// Second fresh object is the second run;
			// restore warnings do not apply.
			if strings.TrimSpace(check.WriteURL) == "" {
				add(label, SeverityError, "markerless-delete check is missing write_url")
			}
			lintIgnoredFunctionFields(add, label, check)
		default:
			lintWrite(add, label, check)
			lintIgnoredFunctionFields(add, label, check)
		}
	}
	return problems
}

type addFunc func(check, severity, format string, args ...any)

func lintRead(add addFunc, label string, check Check) {
	var set []string
	for _, f := range []struct{ name, value string }{
		{"write_method", check.WriteMethod},
		{"write_url", check.WriteURL},
		{"write_body", check.WriteBody},
		{"restore_method", check.RestoreMethod},
		{"restore_url", check.RestoreURL},
		{"restore_body", check.RestoreBody},
	} {
		if strings.TrimSpace(f.value) != "" {
			set = append(set, f.name)
		}
	}
	if len(set) > 0 {
		add(label, SeverityWarning,
			"read check has write fields set (%s); they will be ignored",
			strings.Join(set, ", "))
	}
}

func lintWrite(add addFunc, label string, check Check) {
	method := strings.ToUpper(strings.TrimSpace(check.WriteMethod))
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
	default:
		if method == "" {
			add(label, SeverityError,
				"write_method is missing (want PUT, PATCH, DELETE or POST)")
		} else {
			add(label, SeverityError,
				"write_method %s is not PUT, PATCH, DELETE or POST", quotedEcho(check.WriteMethod))
		}
	}

	// The restore leg must be state-changing too:
	// stateverify refuses a GET/unknown restore method,
	// so catch it offline.
	if rm := strings.ToUpper(strings.TrimSpace(check.RestoreMethod)); rm != "" {
		switch rm {
		case "PUT", "PATCH", "DELETE", "POST":
		default:
			add(label, SeverityError,
				"restore_method %s is not PUT, PATCH, DELETE or POST", quotedEcho(check.RestoreMethod))
		}
	}
	if check.RestoreURL != "" && strings.TrimSpace(check.RestoreURL) == "" {
		// Lint used to treat this as no restore; the
		// runner treats it as a restore to a blank URL
		// and fails mid-run.
		add(label, SeverityError,
			"restore_url is blank (whitespace only); omit it or supply the restore URL")
	}

	hasRestore := strings.TrimSpace(check.RestoreURL) != ""
	if !hasRestore {
		var set []string
		if strings.TrimSpace(check.RestoreMethod) != "" {
			set = append(set, "restore_method")
		}
		if strings.TrimSpace(check.RestoreBody) != "" {
			set = append(set, "restore_body")
		}
		if len(set) > 0 {
			add(label, SeverityWarning,
				"%s set without restore_url; they will be ignored (no cleanup leg runs)",
				strings.Join(set, ", "))
		}
	}
	if strings.TrimSpace(check.WriteURL) == "" {
		add(label, SeverityError, "write check is missing write_url")
	}

	if method == "DELETE" && !hasRestore {
		add(label, SeverityWarning,
			"DELETE without restore_url: a confirmed delete is candidate only (no second clean run possible; re-plant or supply restore)")
	}
	if method == "POST" && !hasRestore {
		if act := destructiveActionSegment(check.WriteURL); act != "" {
			add(label, SeverityWarning,
				"POST to destructive action (%s) without restore_url: a confirmed action is candidate only (no second clean run possible; re-plant or supply restore)", act)
		}
	}

	if hasRestore {
		restoreMethod := strings.ToUpper(strings.TrimSpace(check.RestoreMethod))
		if restoreMethod == "" {
			restoreMethod = "PUT" // runner default
		}
		putOrPatch := method == "PUT" || method == "PATCH" ||
			restoreMethod == "PUT" || restoreMethod == "PATCH"
		if putOrPatch && !strings.Contains(check.RestoreBody, markerPlaceholder) {
			add(label, SeverityWarning,
				"restore_url is set but restore_body does not contain {{marker}}: the restored object would not carry the canary, so no second clean run can confirm the finding")
		}
	}
}

// minExpectLen mirrors oracle.MinPrivateValueLen /
// the bfla probe's expect-value floor: shorter values
// collide with ordinary content and prove nothing.
// Duplicated so planlint stays dependency-free.
const minExpectLen = 8

// destructiveActionSegment reports whether the URL's
// last path segment names a destructive custom action
// (exact segment or hyphen/underscore word, so
// "delete-export" counts but "deleted-items" and
// "shareholder-report" do not).
func destructiveActionSegment(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	segs := strings.FieldsFunc(u.Path, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return ""
	}
	last := strings.ToLower(segs[len(segs)-1])
	words := strings.FieldsFunc(last, func(r rune) bool {
		return r == '-' || r == '_'
	})
	for _, w := range words {
		switch w {
		case "delete", "remove", "destroy", "wipe",
			"purge", "transfer", "grant", "revoke", "reset",
			"share", "archive", "publish", "duplicate",
			"clone", "star", "pin":
			return w
		}
	}
	return ""
}

// lintIgnoredFunctionFields warns when a read/write
// check carries function-kind fields: the runner will
// ignore them, which usually means a misspelled kind.
func lintIgnoredFunctionFields(add addFunc, label string, check Check) {
	var set []string
	for _, f := range []struct{ name, value string }{
		{"url", check.URL},
		{"method", check.Method},
		{"body", check.Body},
		{"expect_contains", check.ExpectContains},
		{"expect_absent", check.ExpectAbsent},
		{"verify_url", check.VerifyURL},
		{"admin", check.Admin},
		{"as", check.As},
	} {
		if strings.TrimSpace(f.value) != "" {
			set = append(set, f.name)
		}
	}
	if len(set) > 0 {
		add(label, SeverityWarning,
			"non-function check has function fields set (%s); they will be ignored (want kind \"function\"?)",
			strings.Join(set, ", "))
	}
}

// lintFunction validates a function-kind check against
// the shapes internal/bfla refuses before traffic, so
// the operator learns offline instead of mid-matrix.
func lintFunction(add addFunc, label string, check Check) {
	var ignored []string
	for _, f := range []struct{ name, value string }{
		{"read_url", check.ReadURL},
		{"write_method", check.WriteMethod},
		{"write_url", check.WriteURL},
		{"write_body", check.WriteBody},
	} {
		if strings.TrimSpace(f.value) != "" {
			ignored = append(ignored, f.name)
		}
	}
	if len(ignored) > 0 {
		add(label, SeverityWarning,
			"function check has read/write fields set (%s); they will be ignored",
			strings.Join(ignored, ", "))
	}

	if strings.TrimSpace(check.URL) == "" {
		add(label, SeverityError,
			"function check is missing url (the recorded privileged request)")
	}
	method := strings.ToUpper(strings.TrimSpace(check.Method))
	switch method {
	case "", "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
	default:
		add(label, SeverityError,
			"method %s is not GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE", quotedEcho(check.Method))
	}
	if rm := strings.ToUpper(strings.TrimSpace(check.RestoreMethod)); rm != "" {
		switch rm {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		default:
			add(label, SeverityError,
				"restore_method %s is not GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE", quotedEcho(check.RestoreMethod))
		}
	}
	// Identity labels are trimmed in the identities
	// file and looked up verbatim in the plan, so a
	// blank or padded label never matches; equality is
	// judged after trimming. Values are never echoed.
	for _, f := range []struct{ name, value string }{
		{"admin", check.Admin}, {"as", check.As},
	} {
		if f.value != "" && strings.TrimSpace(f.value) == "" {
			add(label, SeverityError,
				"%s is blank (whitespace only); omit it or name an identity", f.name)
		} else if f.value != strings.TrimSpace(f.value) {
			add(label, SeverityError,
				"%s identity label is padded with whitespace; labels are trimmed in the identities file, so a padded label never matches", f.name)
		}
	}
	if admin := strings.TrimSpace(check.Admin); admin != "" &&
		admin == strings.TrimSpace(check.As) {
		add(label, SeverityError,
			"admin and as name the same identity; a function check needs distinct admin and low-privilege identities")
	}

	expect := check.ExpectContains
	if expect == "" {
		expect = check.ExpectAbsent
	}
	if check.ExpectContains != "" && check.ExpectAbsent != "" {
		add(label, SeverityError,
			"expect_contains and expect_absent are both set; supply one proof value")
	}
	for _, f := range []struct{ name, value string }{
		{"expect_contains", check.ExpectContains},
		{"expect_absent", check.ExpectAbsent},
	} {
		// Runes, not bytes: bfla counts runes, so a
		// short multibyte value must not slip past on
		// byte length. An all-whitespace value collides
		// with ordinary content like a short one.
		if f.value != "" && strings.TrimSpace(f.value) == "" {
			add(label, SeverityError,
				"%s value is all whitespace; whitespace collides with ordinary content and proves nothing",
				f.name)
		} else if f.value != "" && utf8.RuneCountInString(f.value) < minExpectLen {
			add(label, SeverityError,
				"%s value is shorter than %d characters; short values collide with ordinary content and prove nothing",
				f.name, minExpectLen)
		}
	}

	// Whitespace-only verify/restore URLs are set as
	// far as the runner is concerned and fail there;
	// lint must not treat them as absent.
	if check.VerifyURL != "" && strings.TrimSpace(check.VerifyURL) == "" {
		add(label, SeverityError,
			"verify_url is blank (whitespace only); omit it or supply the verify URL")
	}
	if check.RestoreURL != "" && strings.TrimSpace(check.RestoreURL) == "" {
		add(label, SeverityError,
			"restore_url is blank (whitespace only); omit it or supply the restore URL")
	}
	hasVerify := strings.TrimSpace(check.VerifyURL) != ""
	hasRestore := strings.TrimSpace(check.RestoreURL) != ""
	if !hasRestore {
		var set []string
		if strings.TrimSpace(check.RestoreMethod) != "" {
			set = append(set, "restore_method")
		}
		if strings.TrimSpace(check.RestoreBody) != "" {
			set = append(set, "restore_body")
		}
		if len(set) > 0 {
			add(label, SeverityWarning,
				"%s set without restore_url; they will be ignored (no cleanup leg runs)",
				strings.Join(set, ", "))
		}
	}
	templated := strings.Contains(check.URL, markerPlaceholder) ||
		strings.Contains(check.Body, markerPlaceholder) ||
		strings.Contains(check.VerifyURL, markerPlaceholder) ||
		strings.Contains(check.RestoreURL, markerPlaceholder) ||
		strings.Contains(check.RestoreBody, markerPlaceholder)
	// A spaced or wrong-case {{ marker }} is never
	// substituted by the runner; in a function request
	// it would be sent literally and quietly break
	// templated proof.
	for _, f := range []struct{ name, value string }{
		{"url", check.URL}, {"body", check.Body},
		{"verify_url", check.VerifyURL},
		{"restore_url", check.RestoreURL}, {"restore_body", check.RestoreBody},
	} {
		if hasNonExactMarker(f.value) {
			add(label, SeverityError,
				"%s contains a spaced {{ marker }} placeholder (or wrong-case variant); substitution is exact, write {{marker}}", f.name)
		}
	}

	if check.ExpectAbsent != "" && !hasVerify {
		add(label, SeverityError,
			"expect_absent is a state effect and requires verify_url")
	}
	if hasRestore && !hasVerify {
		add(label, SeverityError,
			"restore_url requires verify_url so cleanup can be read-back verified")
	}
	if templated && !hasVerify {
		add(label, SeverityError,
			"{{marker}} templating puts the marker in the request, so a response echo proves nothing; supply verify_url for state proof")
	}
	if hasVerify && expect == "" && !templated && !hasRestore {
		// Proof would be the fixed marker-file marker:
		// the admin baseline causes the effect first, so
		// without a restore reset the low-privilege leg
		// can never be attributed (bfla refuses).
		add(label, SeverityError,
			"verify_url with a fixed proof value requires restore_url (the admin baseline would cause the effect first); supply restore, or template {{marker}} so each leg plants a fresh canary")
	}
	if hasVerify && expect != "" && !templated && !hasRestore {
		add(label, SeverityError,
			"a fixed state effect (expect value with verify_url) requires restore_url; the admin baseline would cause the effect first")
	}
	if hasVerify && templated && expect == "" && !hasRestore {
		add(label, SeverityWarning,
			"templated function state check has no restore_url: a confirmed effect is left in place and cleanup is unverified")
	}
	if !hasVerify && expect != "" && expectInRequest(check.URL, check.Body, expect) {
		add(label, SeverityError,
			"expect value appears in the recorded request (url/body); a response match would be reflection, not proof")
	}
}

// expectInRequest mirrors the bfla probe's reflection
// check: the proof value must not appear in the recorded
// request in raw, percent/query/JSON-escaped, or
// percent/unicode-escape-decoded spelling, or a response
// match could be mere reflection. The value itself is
// never echoed.
func expectInRequest(rawURL, body, expect string) bool {
	variants := []string{expect, url.QueryEscape(expect), url.PathEscape(expect),
		url.QueryEscape(url.QueryEscape(expect))}
	if raw, err := json.Marshal(expect); err == nil && len(raw) >= 2 {
		variants = append(variants, string(raw[1:len(raw)-1]))
	}
	for _, v := range variants {
		if v != "" && (strings.Contains(rawURL, v) || strings.Contains(body, v)) {
			return true
		}
	}
	for _, text := range []string{rawURL, body} {
		decoded := text
		for i := 0; i < 2; i++ {
			if un, err := url.PathUnescape(decoded); err == nil {
				decoded = un
			}
			if strings.Contains(decoded, expect) {
				return true
			}
		}
		if strings.Contains(decodeUnicodeEscapes(text), expect) {
			return true
		}
	}
	return false
}

// decodeUnicodeEscapes expands \uXXXX escapes (with
// surrogate pairs) so a JSON-escaped proof value in a
// recorded body cannot hide from expectInRequest.
// Bounded by the input length; invalid escapes pass
// through literally.
func decodeUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+6 <= len(s) && s[i+1] == 'u' {
			if r, ok := parseHex4(s[i+2 : i+6]); ok {
				i += 6
				if r >= 0xd800 && r <= 0xdbff && i+6 <= len(s) &&
					s[i] == '\\' && s[i+1] == 'u' {
					if lo, ok := parseHex4(s[i+2 : i+6]); ok &&
						lo >= 0xdc00 && lo <= 0xdfff {
						r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
						i += 6
					}
				}
				b.WriteRune(rune(r))
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func parseHex4(s string) (int, bool) {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d int
		switch {
		case '0' <= c && c <= '9':
			d = int(c - '0')
		case 'a' <= c && c <= 'f':
			d = int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		n = n<<4 | d
	}
	return n, true
}

// lintURL requires an absolute http(s) URL with a host:
// the runner sends these verbatim, so a relative path
// or a non-http scheme can only fail mid-run. The raw
// URL is never echoed: it may carry userinfo passwords,
// query tokens or token-shaped path segments, and the
// url.Parse error embeds it too.
func lintURL(add addFunc, label, field, raw string) {
	if raw != strings.TrimSpace(raw) {
		add(label, SeverityError,
			"%s is padded with whitespace; URLs are sent verbatim, so padding fails scope/replay", field)
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		add(label, SeverityError, "%s is not a valid URL", field)
		return
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		if u.Scheme == "" {
			add(label, SeverityError,
				"%s is not an absolute URL (want http:// or https://)", field)
		} else {
			add(label, SeverityError,
				"%s has scheme %s, want http or https", field, quotedEcho(u.Scheme))
		}
		return
	}
	if u.Host == "" {
		add(label, SeverityError, "%s has no host", field)
		return
	}
	if u.User != nil {
		// Scope refuses userinfo before traffic:
		// embedded credentials must never flow into
		// requests, logs or evidence, and identities
		// supply auth.
		add(label, SeverityError,
			"%s contains embedded credentials (userinfo); identities supply auth, remove them from the URL", field)
		return
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			add(label, SeverityError,
				"%s has a port outside 1-65535", field)
			return
		}
	}
	if strings.Contains(raw, "#") {
		add(label, SeverityWarning,
			"%s has a fragment; fragments are never sent, so anything after # is ignored", field)
	}
}

// strongMarkerlessToken mirrors the oracle rule:
// explicit id field plus a second numeric field.
func strongMarkerlessToken(token string) bool {
	if len(strings.TrimSpace(token)) < 12 ||
		!strings.Contains(strings.ToLower(token), `"id":`) {
		return false
	}
	numeric := 0
	for i := 0; i+1 < len(token); i++ {
		if token[i] == ':' && token[i+1] >= '0' && token[i+1] <= '9' {
			numeric++
		}
	}
	return numeric >= 2
}
