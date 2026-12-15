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
	Kind          string `json:"kind,omitempty"` // "write" (default when empty) or "read"
	ReadURL       string `json:"read_url"`
	WriteMethod   string `json:"write_method"`
	WriteURL      string `json:"write_url"`
	WriteBody     string `json:"write_body,omitempty"`
	RestoreMethod string `json:"restore_method,omitempty"` // defaults to PUT in the runner
	RestoreURL    string `json:"restore_url,omitempty"`
	RestoreBody   string `json:"restore_body,omitempty"`
	MarkerFile    string `json:"marker_file,omitempty"`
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
// kind other than read/write (empty means write, as in
// the runner); missing read_url; any URL that is not
// absolute http(s); a write check whose method is not
// PUT/PATCH/DELETE/POST or that has no write_url; a
// write_body containing {{marker}}.
//
// Warnings: a restore_url whose body does not contain
// {{marker}} when the write or restore method is
// PUT/PATCH (the restored object would lack the canary,
// so no second clean run); a DELETE with no restore
// (candidate only); a read check with write fields set
// (they will be ignored).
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
		kindValid := kind == "read" || kind == "write"
		if !kindValid {
			add(label, SeverityError,
				"kind %q is not \"read\" or \"write\"", check.Kind)
		}

		// read_url is required for both kinds: a read
		// check replays it, a write check reads the
		// owner's object back through it for proof.
		if strings.TrimSpace(check.ReadURL) == "" {
			add(label, SeverityError, "read_url is missing")
		} else {
			lintURL(add, label, "read_url", check.ReadURL)
		}
		if strings.TrimSpace(check.WriteURL) != "" {
			lintURL(add, label, "write_url", check.WriteURL)
		}
		if strings.TrimSpace(check.RestoreURL) != "" {
			lintURL(add, label, "restore_url", check.RestoreURL)
		}

		// The marker proves the attacker reached the
		// owner's data; sending it in the attacker's
		// own write body would manufacture that proof.
		if markerLike.MatchString(check.WriteBody) {
			add(label, SeverityError,
				"write_body contains {{marker}}: the marker must never be sent as the attacker")
		}

		if !kindValid {
			continue // kind-specific rules would only cascade
		}
		if kind == "read" {
			lintRead(add, label, check)
		} else {
			lintWrite(add, label, check)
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
