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
	"strings"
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
// inner spacing. In a write body even a spaced variant
// is an error: the marker must never be sent as the
// attacker identity, in any spelling an operator might
// expect a template engine to expand.
var markerLike = regexp.MustCompile(`\{\{\s*marker\s*\}\}`)

// Check mirrors one authz-matrix plan check.
type Check struct {
	Name          string `json:"name"`
	Kind          string `json:"kind,omitempty"` // "write" (default when empty), "read" or "function"
	ReadURL       string `json:"read_url"`
	WriteMethod   string `json:"write_method"`
	WriteURL      string `json:"write_url"`
	WriteBody     string `json:"write_body,omitempty"`
	RestoreMethod string `json:"restore_method,omitempty"` // defaults to PUT in the runner
	RestoreURL    string `json:"restore_url,omitempty"`
	RestoreBody   string `json:"restore_body,omitempty"`
	MarkerFile    string `json:"marker_file,omitempty"`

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
// quietly dropping the restore. Trailing data after
// the plan object is also rejected.
func Parse(raw []byte) (Plan, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Plan{}, fmt.Errorf("plan is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var plan Plan
	if err := dec.Decode(&plan); err != nil {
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
// Errors: empty plan; empty or duplicate check names;
// kind other than read/write/function (empty means
// write, as in the runner); missing read_url (read/
// write) or url (function); any URL that is not
// absolute http(s); a write check whose method is not
// PUT/PATCH/DELETE/POST or that has no write_url; a
// write_body containing {{marker}}; a function check
// the bfla probe would refuse before traffic (bad
// method, both expect fields, expect_absent or restore
// without verify_url, short expect value, {{marker}}
// templating without verify_url, fixed state effect
// without restore, proof value inside the recorded
// request, admin == as).
//
// Warnings: a restore_url whose body does not contain
// {{marker}} when the write or restore method is
// PUT/PATCH (the restored object would lack the canary,
// so no second clean run); a DELETE with no restore
// (candidate only); fields set for a different kind
// than the check's (they will be ignored); a templated
// function state check with no restore (effect left in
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
		label := name
		if label == "" {
			label = fmt.Sprintf("checks[%d]", i)
			add(label, SeverityError, "check name is empty")
		} else if first, dup := seen[name]; dup {
			add(label, SeverityError,
				"duplicate check name %q (first used by checks[%d])", name, first)
		} else {
			seen[name] = i
		}

		kind := strings.ToLower(strings.TrimSpace(check.Kind))
		if kind == "" {
			kind = "write" // runner default
		}
		kindValid := kind == "read" || kind == "write" || kind == "function"
		if !kindValid {
			add(label, SeverityError,
				"kind %q is not \"read\", \"write\" or \"function\"", check.Kind)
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

		if !kindValid {
			continue // kind-specific rules would only cascade
		}
		switch kind {
		case "read":
			lintRead(add, label, check)
			lintIgnoredFunctionFields(add, label, check)
		case "function":
			lintFunction(add, label, check)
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
				"write_method %q is not PUT, PATCH, DELETE or POST", check.WriteMethod)
		}
	}

	hasRestore := strings.TrimSpace(check.RestoreURL) != ""
	if strings.TrimSpace(check.WriteURL) == "" {
		add(label, SeverityError, "write check is missing write_url")
	}

	if method == "DELETE" && !hasRestore {
		add(label, SeverityWarning,
			"DELETE without restore_url: a confirmed delete is candidate only (no second clean run possible; re-plant or supply restore)")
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
			"method %q is not GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE", check.Method)
	}
	if check.Admin != "" && check.Admin == check.As {
		add(label, SeverityError,
			"admin and as are both %q; a function check needs distinct admin and low-privilege identities", check.Admin)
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
		if f.value != "" && len(f.value) < minExpectLen {
			add(label, SeverityError,
				"%s value is shorter than %d characters; short values collide with ordinary content and prove nothing",
				f.name, minExpectLen)
		}
	}

	hasVerify := strings.TrimSpace(check.VerifyURL) != ""
	hasRestore := strings.TrimSpace(check.RestoreURL) != ""
	templated := strings.Contains(check.URL, markerPlaceholder) ||
		strings.Contains(check.Body, markerPlaceholder) ||
		strings.Contains(check.VerifyURL, markerPlaceholder) ||
		strings.Contains(check.RestoreURL, markerPlaceholder) ||
		strings.Contains(check.RestoreBody, markerPlaceholder)
	// A spaced {{ marker }} is never substituted by the
	// runner; in a function body it would be sent
	// literally and quietly break templated proof.
	for _, f := range []struct{ name, value string }{
		{"url", check.URL}, {"body", check.Body},
		{"verify_url", check.VerifyURL}, {"restore_body", check.RestoreBody},
	} {
		if markerLike.MatchString(f.value) && !strings.Contains(f.value, markerPlaceholder) {
			add(label, SeverityError,
				"%s contains a spaced {{ marker }} placeholder; substitution is exact, write {{marker}}", f.name)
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
	if !hasVerify && expect != "" &&
		(strings.Contains(check.URL, expect) || strings.Contains(check.Body, expect)) {
		add(label, SeverityError,
			"expect value appears in the recorded request (url/body); a response match would be reflection, not proof")
	}
}

// lintURL requires an absolute http(s) URL with a host:
// the runner sends these verbatim, so a relative path
// or a non-http scheme can only fail mid-run.
func lintURL(add addFunc, label, field, raw string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		add(label, SeverityError, "%s %q is not a valid URL: %v", field, raw, err)
		return
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		if u.Scheme == "" {
			add(label, SeverityError,
				"%s %q is not an absolute URL (want http:// or https://)", field, raw)
		} else {
			add(label, SeverityError,
				"%s %q has scheme %q, want http or https", field, raw, u.Scheme)
		}
		return
	}
	if u.Host == "" {
		add(label, SeverityError, "%s %q has no host", field, raw)
	}
}
