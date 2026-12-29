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

	// SharedWith declares identities the object/function
	// is legitimately shared with (2026-12-24). When it
	// names the accessed-as identity, the runner
	// downgrades the row to INCONCLUSIVE/shared_baseline
	// without traffic: a sharee's legitimate access is
	// indistinguishable from BOLA/BFLA by response alone.
	// Naming other identities changes nothing.
	SharedWith []string `json:"shared_with,omitempty"`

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
	if len(raw) > 16<<20 {
		return Plan{}, fmt.Errorf("plan exceeds the %d-byte bound", 16<<20)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Plan{}, fmt.Errorf("plan is empty")
	}
	if !utf8.Valid(raw) {
		return Plan{}, fmt.Errorf("plan is not valid UTF-8")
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
		// Never wrap the raw decoder error: it echoes
		// numeric values verbatim (review 2026-12-29).
		return Plan{}, fmt.Errorf("plan is not valid JSON: %s", scrubDecodeError(err))
	}
	// Exactly one JSON value: anything after the plan
	// object (other than whitespace) is an error.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Plan{}, fmt.Errorf("plan has trailing data after the JSON object")
		}
		return Plan{}, fmt.Errorf("plan has trailing data after the JSON object")
	}
	return plan, nil
}

var decodeNumberRe = regexp.MustCompile(`[0-9][0-9.eE+-]*`)

// scrubDecodeError renders a decoder error without the
// values it echoes (numbers verbatim, review 2026-12-29).
func scrubDecodeError(err error) string {
	return decodeNumberRe.ReplaceAllString(err.Error(), "<number>")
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
// POST or that has no write_url; a write/restore leg
// not bound to the read_url canary object (same object,
// one nested parent-id swap for write only, or the
// object id in the leg body; endpoint bodies naming a
// different id than the snapshot); an invalid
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
		if len(check.SharedWith) > 16 {
			add(label, SeverityError, "shared_with lists %d identities, cap 16", len(check.SharedWith))
		}
		sharedSeen := make(map[string]bool, len(check.SharedWith))
		for _, who := range check.SharedWith {
			trimmed := strings.TrimSpace(who)
			if trimmed == "" || trimmed != who || len(who) > 128 ||
				strings.ContainsFunc(who, func(r rune) bool {
					// Lane N: a non-ASCII space (NBSP and
					// kin) inside a label is a disguise
					// for the plain-space identity a
					// normalising runner would match.
					return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
						(unicode.Is(unicode.Zs, r) && r != ' ')
				}) {
				add(label, SeverityError, "shared_with entries must be non-empty identity labels without padding or control characters")
				break
			}
			// Duplicate judgement folds fullwidth ASCII
			// ("ｂｏｂ" == "bob") as well as case: a
			// disguised second listing is still twice.
			folded := strings.Map(func(r rune) rune {
				if r >= '！' && r <= '～' {
					r = r - '！' + '!'
				}
				return unicode.ToLower(r)
			}, who)
			if sharedSeen[folded] {
				add(label, SeverityError, "shared_with lists an identity twice")
				break
			}
			sharedSeen[folded] = true
		}
		if len(check.SharedWith) > 0 {
			add(label, SeverityWarning,
				"shared_with declared: if it names the accessed-as identity the row downgrades to INCONCLUSIVE/shared_baseline with no traffic sent")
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
		if rm := strings.ToUpper(strings.TrimSpace(check.ReadMethod)); (rm == "POST" || rm == "QUERY") &&
			strings.TrimSpace(check.ReadBody) == "" {
			// Review 2026-12-29: a POST/QUERY snapshot leg
			// with no body is a mutating leg with no
			// GraphQL-query justification.
			add(label, SeverityError, "read_method POST/QUERY requires a safe read_body (single GraphQL query, or QUERY with a mutation-free JSON filter)")
		}
		if strings.TrimSpace(check.ReadBody) != "" &&
			(!stateverify.IsSafeReadBody(check.ReadMethod, check.ReadBody) ||
				queryBodyDestructiveAction(check.ReadMethod, check.ReadBody)) {
			add(label, SeverityError, "read_body is not a safe read body (single GraphQL query, or QUERY with a mutation-free JSON filter); mutation/subscription/batch documents are refused")
		}
		if readBodyHasMarker(check.ReadBody) {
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
			// Review 2026-12-26: object == control (or
			// second == control) makes the surviving-
			// control proof meaningless.
			if check.ObjectToken != "" &&
				check.ObjectToken == check.ControlToken {
				add(label, SeverityError, "object_token equals control_token: the control must be a different surviving object")
			}
			if check.SecondObjectToken != "" &&
				check.SecondObjectToken == check.ControlToken {
				add(label, SeverityError, "second_object_token equals control_token: the second run needs a fresh object distinct from the control")
			}
		}
		// The read_url leg is a snapshot read for write
		// and markerless-delete kinds too, not only for
		// read kind: a destructive snapshot URL mutates
		// as owner/other identity and manufactures or
		// destroys proof (wave 7A). Function checks name
		// their read leg verify_url instead.
		if kind == "read" || kind == "write" || kind == "markerless-delete" {
			if act := destructiveActionSegment(check.ReadURL); act != "" {
				add(label, SeverityError,
					"read_url targets a destructive action (%s); use write/function kind with restore, a read leg must never mutate", act)
			}
		}
		if kind == "function" && strings.TrimSpace(check.VerifyURL) != "" {
			if act := destructiveActionSegment(check.VerifyURL); act != "" {
				add(label, SeverityError,
					"verify_url targets a destructive action (%s); the verify leg is a read and must never mutate", act)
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
		// readBodyHasMarker also walks the decoded
		// JSON, so a \u006b-escaped marker spelling
		// is judged as the placeholder it decodes to
		// (second pass; read_body already was).
		if kind != "function" && readBodyHasMarker(check.WriteBody) {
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
				{"second_write_url", check.SecondWriteURL},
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
			lintMarkerlessBinding(add, label, check)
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

	// Target binding (wave 18A): mirror stateverify's
	// pre-traffic refusal offline. The write leg must
	// address the canary object read_url proves — same
	// object, a nested parent swap (exactly one earlier
	// id segment differs, child id identical), or the
	// object id delimited in the write body (GraphQL
	// mutation endpoint). Restore never swaps: it must
	// address the owner object itself. Only judged when
	// both URLs are individually lint-valid, so a broken
	// URL reports its own error without cascade.
	if bindableURL(check.ReadURL) && bindableURL(check.WriteURL) {
		if !sameObjectTarget(check.ReadURL, check.WriteURL) &&
			!nestedSwapTarget(check.ReadURL, check.WriteURL) &&
			!bodyAddressesObject(check.ReadURL, check.WriteURL, check.WriteBody) {
			add(label, SeverityError,
				"write_url does not address the canary object read_url addresses (same object, one nested parent-id swap, or the object id in write_body); the runner refuses an unbound write target")
		} else if bodyIDSwap(check.ReadURL, check.ReadBody, check.WriteBody) {
			add(label, SeverityError,
				"write_body names a different object id than read_body: the snapshot proves one object and the write would mutate another")
		}
	}
	if hasRestore && bindableURL(check.ReadURL) && bindableURL(check.RestoreURL) {
		if !sameObjectTarget(check.ReadURL, check.RestoreURL) &&
			!bodyAddressesObject(check.ReadURL, check.RestoreURL, check.RestoreBody) {
			add(label, SeverityError,
				"restore_url does not address the canary object read_url addresses; restore must address the owner object itself, never the swapped peer-parent URL")
		} else if bodyIDSwap(check.ReadURL, check.ReadBody, check.RestoreBody) {
			add(label, SeverityError,
				"restore_body names a different object id than read_body: cleanup would mutate a different object than the snapshot proves")
		}
	}

	if method == "DELETE" && !hasRestore {
		add(label, SeverityWarning,
			"DELETE without restore_url: a confirmed delete is candidate only (no second clean run possible; re-plant or supply restore)")
	}
	// PUT/PATCH to a custom action mutate just as POST
	// does; DELETE already warned above (wave 7A).
	if (method == "POST" || method == "PUT" || method == "PATCH") && !hasRestore {
		if act := destructiveActionSegment(check.WriteURL); act != "" {
			add(label, SeverityWarning,
				"%s to destructive action (%s) without restore_url: a confirmed action is candidate only (no second clean run possible; re-plant or supply restore)", method, act)
		}
	}

	if hasRestore {
		restoreMethod := strings.ToUpper(strings.TrimSpace(check.RestoreMethod))
		if restoreMethod == "" {
			restoreMethod = "PUT" // runner default
		}
		// Lane N: a restore leg aimed at a destructive
		// custom action destroys the canary it claims
		// to re-plant. It was accepted clean, so a
		// "restored" check silently had no second run.
		// (A DELETE restore_method stays clean per the
		// wave-58 pinned spec: deliberate cleanup.)
		if act := destructiveActionSegment(check.RestoreURL); act != "" &&
			act != "restore" && act != "undelete" {
			add(label, SeverityWarning,
				"restore_url targets a destructive action (%s): the restore leg would mutate or delete the canary instead of re-planting it, so no second clean run can confirm the finding", act)
		}
		// Marker re-plant: PUT/PATCH as before, and
		// POST/POST too (lane N) — a POST write restored
		// by a markerless POST leaves no canary either.
		// A DELETE write restored by POST re-creates the
		// object and needs no marker warning (spec).
		replants := method == "PUT" || method == "PATCH" ||
			restoreMethod == "PUT" || restoreMethod == "PATCH" ||
			(method == "POST" && restoreMethod == "POST")
		if replants && restoreMethod != "DELETE" &&
			!strings.Contains(check.RestoreBody, markerPlaceholder) {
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

// destructiveWords name state-changing custom actions
// when they appear as a whole word in a path segment,
// a query/matrix carrier value, or a QUERY body action
// value. Whole-word only: "deleted-items" and
// "shareholder-report" stay clean.
var destructiveWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"wipe": true, "purge": true, "transfer": true,
	"grant": true, "revoke": true, "reset": true,
	"share": true, "archive": true, "publish": true,
	"duplicate": true, "clone": true, "star": true,
	"pin": true,
	// Wave 7A: approve/reject/restore/undelete mutate
	// just as share does (approve was already a
	// destructive QUERY body value in readbody).
	"approve": true, "reject": true, "restore": true,
	"undelete": true,
	// Lane N (2026-12-25): erase/deactivate/disable/
	// cancel/refund/void/suspend mutate just as delete
	// does; a read leg naming one was accepted clean.
	"erase": true, "deactivate": true, "disable": true,
	"cancel": true, "refund": true, "void": true,
	"suspend": true,
	// Review 2026-12-26: privilege/state actions a read
	// leg must never perform either.
	"promote": true, "demote": true, "impersonate": true,
	"elevate": true, "ban": true, "block": true,
	"lock": true, "unlock": true, "kill": true,
	"terminate": true, "truncate": true,
	"unpublish": true, "deprovision": true, "expire": true,
	// Review 2026-12-27: mutating GET actions.
	"update": true, "edit": true, "toggle": true,
	"mark": true, "set": true, "change": true,
	"modify": true, "assign": true, "move": true,
	"increment": true, "decrement": true, "like": true,
	"subscribe": true, "unsubscribe": true,
	// Review 2026-12-29: permplan's mutating set named
	// these; planlint's read-leg set did not, so an
	// execute/pay/create/verify read leg linted clean.
	"execute": true, "pay": true, "create": true,
	"verify": true, "accept": true, "invite": true,
	"submit": true, "send": true, "enable": true,
	"activate": true, "unban": true, "confirm": true,
	"join": true, "leave": true, "follow": true,
	"unfollow": true, "vote": true, "checkout": true,
	"trigger": true, "retry": true, "pause": true,
	"resume": true, "complete": true, "rotate": true,
	"regenerate": true, "clear": true, "add": true,
	"charge": true, "claim": true, "withdraw": true,
	"close": true, "finalize": true, "redeem": true,
	"capture": true, "ship": true, "invalidate": true,
	"unlink": true, "detach": true, "process": true,
	"book": true, "import": true, "upload": true,
	"merge": true, "favorite": true, "favourite": true,
	"upvote": true, "downvote": true, "bookmark": true,
	"logout": true, "run": true, "deploy": true,
}

// deleteClassWords are the destructive subset that is
// never a lone collection name (review 2026-12-29):
// /api/share/1 names a resource, /admin/delete/1 does
// not.
var deleteClassWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"wipe": true, "purge": true, "erase": true,
	"expunge": true, "terminate": true, "drop": true,
	"truncate": true,
}

// actionWords splits s into lower-cased words on every
// non-alphanumeric separator and on lower-to-upper
// camel humps: "deleteNote", "delete-note",
// "notes:delete" and "/delete" all yield a "delete"
// word, while "deleted" stays one word.
func actionWords(s string) []string {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
	}
	flush()
	return words
}

// decodeSegment repeatedly percent-decodes a path
// segment (bounded), so a double-encoded spelling
// ("%2564elete") is judged as the action a
// double-decoding server would route.
func decodeSegment(seg string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == seg {
			return seg
		}
		seg = decoded
	}
	return seg
}

// carrierAction judges one query/matrix parameter: an
// action-shaped name whose value names a destructive
// action, or a method-tunnel name carrying a mutating
// method, returns the offending word.
func carrierAction(name, value string) string {
	// Lane N: bracketed ("action[]"), underscore-prefixed
	// ("_action") and do/task carrier spellings named the
	// same destructive action and were accepted clean.
	normalised := strings.TrimSuffix(strings.TrimSpace(name), "[]")
	normalised = strings.TrimLeft(strings.ToLower(normalised), "_-")
	// Review 2026-12-26: underscore spellings of the
	// override carriers (x_http_method_override,
	// http_method_override) tunnel the same verb.
	normalised = strings.ReplaceAll(normalised, "_", "-")
	switch normalised {
	case "action", "action-name", "operation", "op", "cmd", "command",
		"verb", "intent", "do", "task":
		for _, w := range actionWords(value) {
			if destructiveWords[w] {
				return w
			}
		}
	case "method", "http-method", "method-override", "http-method-override",
		"x-http-method-override", "x-method-override",
		"x-http-method", "x-original-http-method":
		switch strings.ToUpper(strings.TrimSpace(value)) {
		case "PUT", "PATCH", "DELETE", "POST":
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}

// carrierParams splits a query or matrix parameter
// string on '&' and ';' (some stacks treat ';' as a
// separator) and judges each decoded pair.
func carrierParams(params string) string {
	for _, pair := range strings.FieldsFunc(params,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		}
		if act := carrierAction(decodeSegment(name), decodeSegment(value)); act != "" {
			return act
		}
	}
	return ""
}

// segmentAction judges one path segment: matrix
// parameters are carriers, a format extension
// (.json/.xml/.html) is routing decoration, and the
// remaining name is word-split.
func segmentAction(seg string) string {
	name, matrix, hasMatrix := strings.Cut(seg, ";")
	if hasMatrix {
		if act := carrierParams(matrix); act != "" {
			return act
		}
	}
	name = decodeSegment(strings.TrimSpace(name))
	for _, ext := range []string{".json", ".xml", ".html"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}
	for _, w := range actionWords(name) {
		if destructiveWords[w] {
			return w
		}
	}
	return ""
}

// idLikeSegment mirrors replayplan's id test (digits,
// UUID, or a long letter+digit token, extension
// ignored) so the action zone after an object id can
// be told from a collection name before it.
func idLikeSegment(seg string) bool {
	name, _, _ := strings.Cut(seg, ";")
	name = decodeSegment(strings.TrimSpace(name))
	for _, ext := range []string{".json", ".xml", ".html"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}
	if name == "" {
		return false
	}
	digits := true
	for _, r := range name {
		if r < '0' || r > '9' {
			digits = false
			break
		}
	}
	if digits {
		return true
	}
	if len(name) == 36 && name[8] == '-' && name[13] == '-' &&
		name[18] == '-' && name[23] == '-' {
		return true
	}
	if len(name) < 16 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range name {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			hasLetter = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// destructiveActionSegment reports whether the URL
// names a destructive custom action: a query/matrix
// carrier (?action=delete, ?_method=DELETE), any
// segment in the action zone after the first object
// id (/notes/1/delete/confirm, /notes/1/delete/.),
// or — with no id segment — the last meaningful
// segment. Spellings a routing layer normalises
// (format extension, matrix params, camelCase,
// double percent-encoding) are judged decoded
// (wave 7A).
func destructiveActionSegment(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if act := carrierParams(u.RawQuery); act != "" {
		return act
	}
	var segs []string
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return ""
	}
	// Matrix carriers ride any segment, including the
	// id segment itself (/notes/1;action=delete), which
	// is never an action candidate below.
	for _, seg := range segs {
		if _, matrix, hasMatrix := strings.Cut(seg, ";"); hasMatrix {
			if act := carrierParams(matrix); act != "" {
				return act
			}
		}
	}
	// Review 2026-12-28: action-before-id routing
	// (/notes/delete/1, /users/promote/1 — the
	// CodeIgniter/PHP shape) put the action before the
	// first id segment, outside the candidate zone, so
	// a mutating "read" linted clean. A destructive
	// word in any segment before the first id is an
	// action on that id.
	hasID := false
	for _, seg := range segs {
		if idLikeSegment(seg) {
			hasID = true
			break
		}
	}
	if hasID {
		for i, seg := range segs {
			if idLikeSegment(seg) {
				break
			}
			act := segmentAction(seg)
			if act == "" {
				continue
			}
			// A lone action word as the collection
			// itself (/api/share/1, pinned clean in
			// wave 7A) names a resource, not an action
			// on the id; an action after a real
			// collection (/notes/delete/1) or a
			// compound action segment (/delete-note/1)
			// is routing to a mutating handler.
			compound := len(actionWords(decodeSegment(seg))) > 1
			afterCollection := false
			for _, prev := range segs[:i] {
				switch strings.ToLower(prev) {
				case "api", "admin", "rest", "v1", "v2", "v3":
				default:
					afterCollection = true
				}
			}
			if compound || afterCollection || deleteClassWords[act] {
				return act
			}
		}
	}
	// With no id-like segment, a slug id (abc, my-note)
	// still anchors an action zone after the collection
	// segment (review 2026-12-29): /notes/abc/delete/extra
	// and /notes/delete/abc linted clean judging only the
	// last segment. The collection itself (first segment
	// after any api/admin/version prefix) is excluded, so
	// /api/share/abc and /delete-requests/abc stay clean.
	candidates := segs[len(segs)-1:]
	if !hasID {
		collection := 0
		for collection < len(segs) {
			switch strings.ToLower(segs[collection]) {
			case "api", "admin", "rest", "v1", "v2", "v3":
				collection++
				continue
			}
			break
		}
		if collection+1 < len(segs) {
			candidates = segs[collection+1:]
		} else {
			candidates = nil
		}
	}
	for i, seg := range segs {
		if idLikeSegment(seg) {
			if i+1 < len(segs) {
				candidates = segs[i+1:]
			} else {
				candidates = nil
			}
			break
		}
	}
	// A confirmation tail executes the action named
	// before it even with no id segment
	// (/admin/delete/confirm).
	if len(segs) >= 2 {
		if words := actionWords(decodeSegment(segs[len(segs)-1])); len(words) == 1 {
			switch words[0] {
			case "confirm", "confirmation", "execute",
				"perform", "proceed", "apply":
				candidates = append([]string{segs[len(segs)-2]}, candidates...)
			}
		}
	}
	for _, seg := range candidates {
		if act := segmentAction(seg); act != "" {
			return act
		}
	}
	return ""
}

// readBodyHasMarker reports whether the read body
// carries {{marker}} in any spelling, including a
// JSON-escaped one ("{{mar\u006ber}}") that decodes
// to the placeholder the runner substitutes.
func readBodyHasMarker(body string) bool {
	if markerLike.MatchString(body) {
		return true
	}
	var v any
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &v) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				if markerLike.MatchString(k) || walk(val) {
					return true
				}
			}
		case []any:
			for _, val := range t {
				if walk(val) {
					return true
				}
			}
		case string:
			return markerLike.MatchString(t)
		}
		return false
	}
	return walk(v)
}

// queryBodyDestructiveAction closes the QUERY filter
// shapes the shared readbody gate word-splits too
// narrowly (wave 7A): an action-shaped key whose
// value is an array/object carrying the destructive
// name, or a string spelling it with '/'/':'/' '
// separators ("/delete", "notes:delete"). GraphQL
// envelopes are exempt: their variables are query
// arguments, already gated as a single query.
func queryBodyDestructiveAction(method, body string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), "QUERY") {
		return false
	}
	var v any
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &v) != nil {
		return false
	}
	if top, ok := v.(map[string]any); ok {
		for key := range top {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "query", "mutation", "operationname", "variables":
				return false
			}
		}
	}
	destructiveValue := func(s string) bool {
		for _, w := range actionWords(s) {
			if destructiveWords[w] {
				return true
			}
			switch w {
			case "update", "create", "put", "patch",
				"post", "mutation":
				return true
			}
		}
		return false
	}
	var valueHas func(any) bool
	valueHas = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for _, val := range t {
				if valueHas(val) {
					return true
				}
			}
		case []any:
			for _, val := range t {
				if valueHas(val) {
					return true
				}
			}
		case string:
			return destructiveValue(t)
		}
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				switch strings.TrimLeft(strings.TrimSuffix(
					strings.ToLower(strings.TrimSpace(k)), "[]"), "_-") {
				case "action", "operation", "op", "cmd",
					"command", "verb", "type", "kind",
					"intent", "do", "task":
					if valueHas(val) {
						return true
					}
				}
				if walk(val) {
					return true
				}
			}
		case []any:
			for _, val := range t {
				if walk(val) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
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
	// Review 2026-12-26: verify/restore legs on a
	// different origin than the recorded request send
	// identity credentials to a host the plan never
	// proved in scope for this check.
	originOf := func(raw string) string {
		return strings.ReplaceAll(raw, markerPlaceholder, "b0la-marker")
	}
	if bindableURL(originOf(check.URL)) {
		for _, leg := range []struct{ name, raw string }{
			{"verify_url", check.VerifyURL},
			{"restore_url", check.RestoreURL},
		} {
			if strings.TrimSpace(leg.raw) == "" || !bindableURL(originOf(leg.raw)) {
				continue
			}
			if !sameOrigin(originOf(check.URL), originOf(leg.raw)) {
				add(label, SeverityWarning,
					"%s is on a different origin than url: the leg would send identity credentials to a different host than the recorded request", leg.name)
			}
		}
	}
	if hasVerify && expect != "" && expectInRequest(check.VerifyURL, "", expect) {
		add(label, SeverityError,
			"expect value appears in verify_url; a verify response match would be reflection, not proof")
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
	// Review 2026-12-26: credential material in a query
	// or matrix parameter rides every leg verbatim
	// (userinfo was already refused); identities supply
	// auth. A {{marker}} value is the canary plant, not
	// a credential. The value is never echoed.
	if credentialURLParam(u) {
		add(label, SeverityError,
			"%s carries a credential parameter (token/password/api-key shaped); identities supply auth, remove it from the URL", field)
		return
	}
	if strings.Contains(raw, "#") {
		add(label, SeverityWarning,
			"%s has a fragment; fragments are never sent, so anything after # is ignored", field)
	}
}

// credentialURLParam reports whether any query or matrix
// parameter name is credential-shaped with a non-empty,
// non-marker value.
func credentialURLParam(u *url.URL) bool {
	judge := func(params string) bool {
		for _, pair := range strings.FieldsFunc(params,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, found := strings.Cut(pair, "=")
			if !found || value == "" {
				continue
			}
			if decoded, err := url.QueryUnescape(value); err == nil {
				value = decoded
			}
			if value == markerPlaceholder {
				continue
			}
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(name)
				if err != nil || decoded == name {
					break
				}
				name = decoded
			}
			if credentialParamName(name) {
				return true
			}
		}
		return false
	}
	if judge(u.RawQuery) {
		return true
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if _, matrix, ok := strings.Cut(seg, ";"); ok && judge(matrix) {
			return true
		}
	}
	return false
}

// credentialParamName judges a parameter name by whole
// words (access_token, apiKey, csrf-token count;
// author_id, monkey and token_type do not).
func credentialParamName(name string) bool {
	name = strings.TrimSuffix(strings.TrimSpace(name), "[]")
	words := actionWords(name)
	joined := strings.Join(words, "")
	switch joined {
	case "apikey", "accesskey", "privatekey", "secretkey",
		"clientsecret", "authcode", "verificationcode",
		"securitycode", "recoverycode", "passcode",
		"cardnumber", "iban",
		// Review 2026-12-28: glued spellings word
		// splitting cannot separate (accesstoken,
		// sessionid, jsessionid) carried the credential
		// past the word list below.
		"accesstoken", "authtoken", "refreshtoken",
		"idtoken", "sessionid", "jsessionid", "authkey":
		return true
	}
	for i, w := range words {
		switch w {
		case "password", "passwd", "pwd", "passcode",
			"passphrase",
			// Bare pass/pin words (second pass):
			// ?pass=/?pin_code= rode every leg;
			// whole-word only, passage/pinterest clean.
			"pass", "pin",
			"secret", "secrets", "credential", "credentials",
			"auth", "authorization", "cookie", "cookies",
			"session", "sessions", "sessionid", "jsessionid",
			"sid", "otp", "totp", "csrf",
			"xsrf", "jwt", "bearer", "hmac", "signature",
			"iban", "passport":
			return true
		case "token", "tokens":
			// token_type names a scheme, not a secret.
			if i+1 < len(words) && words[i+1] == "type" {
				continue
			}
			return true
		case "key", "keys":
			if i > 0 {
				switch words[i-1] {
				case "api", "access", "private", "secret",
					"encryption", "master", "signing":
					return true
				}
			}
		case "code":
			if i > 0 {
				switch words[i-1] {
				case "verification", "auth", "security",
					"recovery", "mfa", "invite":
					return true
				}
			}
		}
	}
	return false
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host)
}

// markerlessTokenID extracts the single "id" value a
// composite token names, mirroring stateverify: every
// id field in the token must agree.
var markerlessTokenID = regexp.MustCompile(`(?i)"id"\s*:\s*"?([A-Za-z0-9_-]+)`)

func tokenObjectID(token string) (string, bool) {
	matches := markerlessTokenID.FindAllStringSubmatch(token, -1)
	if len(matches) == 0 {
		return "", false
	}
	for _, m := range matches[1:] {
		if m[1] != matches[0][1] {
			return "", false
		}
	}
	return matches[0][1], true
}

// lintMarkerlessBinding mirrors the runner's pre-traffic
// refusal offline (review 2026-12-26): the DELETE legs
// must sit on the read leg's scheme+host, carry no
// query/fragment carrier naming a different object, and
// end in the object id their token names. Before this a
// cross-host or wrong-id DELETE linted clean.
func lintMarkerlessBinding(add addFunc, label string, check Check) {
	legs := []struct{ name, raw, token string }{
		{"write_url", check.WriteURL, check.ObjectToken},
		{"second_write_url", check.SecondWriteURL, check.SecondObjectToken},
	}
	for _, leg := range legs {
		if strings.TrimSpace(leg.raw) == "" || !bindableURL(leg.raw) {
			continue
		}
		u, err := url.Parse(leg.raw)
		if err != nil {
			continue
		}
		if bindableURL(check.ReadURL) && !sameOrigin(check.ReadURL, leg.raw) {
			add(label, SeverityError,
				"%s is not on the read_url scheme+host; the owner view never proved this object on that host", leg.name)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			add(label, SeverityError,
				"%s carries a query/fragment carrier; a carrier can name a different object than the path segment binding the token", leg.name)
		}
		if id, ok := tokenObjectID(leg.token); ok {
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(parts) == 0 || parts[len(parts)-1] != id {
				add(label, SeverityError,
					"%s does not end in the object id its token names; the runner refuses an unbound DELETE target", leg.name)
			} else if name, named := tokenObjectName(leg.token); named &&
				!collectionMatchesObject(parts, name) {
				// Review 2026-12-28: the id alone bound
				// any same-host collection — a BasketItem
				// token validated DELETE /api/Users/12.
				// The collection segment must name the
				// object the token proves.
				add(label, SeverityError,
					"%s addresses a different collection than the object its token names; the token proves one resource and the DELETE would remove another", leg.name)
			}
		}
	}
}

// tokenObjectName extracts the resource name a
// composite token opens with ("BasketItem":{"id":12),
// when it carries one.
var tokenNamePattern = regexp.MustCompile(`^\s*"([A-Za-z][A-Za-z0-9_]*)"\s*:\s*\{`)

func tokenObjectName(token string) (string, bool) {
	m := tokenNamePattern.FindStringSubmatch(token)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// collectionMatchesObject reports whether the segment
// before the id names the token's object, singular or
// plural, separators and case folded (BasketItem binds
// BasketItems and basket-items, never Users).
func collectionMatchesObject(parts []string, name string) bool {
	if len(parts) < 2 {
		return false
	}
	fold := func(s string) string {
		return strings.NewReplacer("-", "", "_", "").Replace(
			strings.ToLower(decodeSegment(s)))
	}
	collection, object := fold(parts[len(parts)-2]), fold(name)
	if collection == object || collection == object+"s" ||
		collection == object+"es" {
		return true
	}
	return strings.HasSuffix(object, "y") &&
		collection == object[:len(object)-1]+"ies"
}

// bindableURL reports whether raw is individually
// lint-valid enough to judge target binding against:
// absolute http(s) with a host, unpadded, no embedded
// credentials, no marker placeholder, sane port.
// Anything else already earns its own lintURL error.
func bindableURL(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || markerLike.MatchString(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// unsafeBindPath mirrors stateverify: backslashes and
// dot segments bind nothing, servers normalise them
// differently.
func unsafeBindPath(path string) bool {
	if strings.Contains(path, "\\") {
		return true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func encodedBindSeparator(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	return strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c")
}

// canaryIDSegment mirrors stateverify's id test for
// binding (digit, separator, or long token), which is
// looser than idLikeSegment above: "note-1" names an
// object here even though it is not a swap id.
func canaryIDSegment(seg string) bool {
	if len(seg) >= 20 {
		return true
	}
	for _, c := range seg {
		if c >= '0' && c <= '9' || c == '-' || c == '_' {
			return true
		}
	}
	return false
}

// sameObjectTarget mirrors stateverify: same
// scheme+host, identical query, paths equal or the
// target a child of an id-like read path (custom
// action suffix). Directional on purpose.
func sameObjectTarget(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	if !strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	if ua.RawQuery != ub.RawQuery {
		return false
	}
	if unsafeBindPath(ua.Path) || unsafeBindPath(ub.Path) ||
		encodedBindSeparator(ua) || encodedBindSeparator(ub) {
		return false
	}
	pa := strings.TrimSuffix(ua.Path, "/")
	pb := strings.TrimSuffix(ub.Path, "/")
	if pa == "" || pb == "" {
		return false
	}
	if pa == pb {
		return true
	}
	if !strings.HasPrefix(pb, pa+"/") {
		return false
	}
	parts := strings.Split(strings.Trim(pa, "/"), "/")
	return canaryIDSegment(parts[len(parts)-1])
}

// nestedSwapTarget mirrors stateverify: read
// /users/7/notes/42, write /users/9/notes/42. Same
// scheme/host, same segment count, non-id segments
// identical, last segment an identical id, exactly one
// earlier id segment differs, no query/fragment carrier.
func nestedSwapTarget(readURL, writeURL string) bool {
	ua, errA := url.Parse(readURL)
	ub, errB := url.Parse(writeURL)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	if !strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	if unsafeBindPath(ua.Path) || unsafeBindPath(ub.Path) ||
		encodedBindSeparator(ua) || encodedBindSeparator(ub) {
		return false
	}
	if ua.RawQuery != "" || ub.RawQuery != "" ||
		ua.Fragment != "" || ub.Fragment != "" {
		return false
	}
	pa := strings.Split(strings.Trim(ua.Path, "/"), "/")
	pb := strings.Split(strings.Trim(ub.Path, "/"), "/")
	if len(pa) != len(pb) || len(pa) < 4 {
		return false
	}
	// Strict swap-id shapes (digits, UUID/long token):
	// slugs with punctuation are not ids.
	swapID := func(seg string) bool {
		if seg == "" {
			return false
		}
		digits := true
		for _, c := range seg {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			return true
		}
		if len(seg) < 16 {
			return false
		}
		hasDigit, hasLetter := false, false
		for _, c := range seg {
			switch {
			case c >= '0' && c <= '9':
				hasDigit = true
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				hasLetter = true
			case c == '-' || c == '_':
			default:
				return false
			}
		}
		return hasDigit && hasLetter
	}
	last := len(pa) - 1
	if !swapID(pa[last]) || pa[last] != pb[last] {
		return false
	}
	differing := 0
	for i := range pa {
		if pa[i] == pb[i] {
			continue
		}
		if i == last || !swapID(pa[i]) || !swapID(pb[i]) {
			return false
		}
		differing++
	}
	return differing == 1
}

// bodyAddressesObject mirrors stateverify's GraphQL
// shape: the read path's last segment is the object id
// and must appear in the leg body in an id-bearing
// position (an id/*_id field or a GraphQL id: literal),
// same scheme+host, no query carrier on either leg.
// Review 2026-12-28: a mere delimited mention anywhere
// in the body ({"note":"42"}) bound a write aimed at
// /admin/users/7/promote, and even an id field bound a
// leg whose path addressed a different object — the
// leg path must not itself name another object id.
func bodyAddressesObject(readURL, legURL, legBody string) bool {
	ua, errA := url.Parse(readURL)
	ub, errB := url.Parse(legURL)
	if errA != nil || errB != nil ||
		!strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) ||
		unsafeBindPath(ua.Path) || unsafeBindPath(ub.Path) ||
		encodedBindSeparator(ua) || encodedBindSeparator(ub) {
		return false
	}
	if ua.RawQuery != "" || ub.RawQuery != "" {
		return false
	}
	parts := strings.Split(strings.Trim(ua.Path, "/"), "/")
	if len(parts) == 0 {
		return false
	}
	id := parts[len(parts)-1]
	if len(id) < 2 || !canaryIDSegment(id) {
		return false
	}
	// The leg path must be an endpoint shape: a strict
	// object-id segment (digits or a long token) other
	// than the canary id means the path itself addresses
	// a different object, whatever the body mentions.
	// Version segments (v2) are not strict ids.
	for _, seg := range strings.Split(strings.Trim(ub.Path, "/"), "/") {
		if seg != id && idLikeSegment(seg) {
			return false
		}
	}
	return bodyObjectIDs(legBody)[id]
}

// bodyIDSwap catches the endpoint shape the URL binder
// cannot see: read_url is a GraphQL endpoint (last
// segment not an object id), the snapshot body names
// the object under an "id"/"ids" variable, and the leg
// body names only different ids. Values are compared,
// never echoed. Bodies that do not parse, or name no
// id, are not judged.
func bodyIDSwap(readURL, readBody, legBody string) bool {
	u, err := url.Parse(readURL)
	if err != nil {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 || canaryIDSegment(parts[len(parts)-1]) {
		return false
	}
	readIDs := bodyObjectIDs(readBody)
	legIDs := bodyObjectIDs(legBody)
	if len(readIDs) == 0 || len(legIDs) == 0 {
		return false
	}
	for id := range legIDs {
		if readIDs[id] {
			return false
		}
	}
	return true
}

func bodyObjectIDs(body string) map[string]bool {
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(body)))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	ids := map[string]bool{}
	addScalar := func(val any) {
		switch s := val.(type) {
		case string:
			if s != "" {
				ids[s] = true
			}
		case json.Number:
			ids[s.String()] = true
		}
	}
	var walk func(any, bool)
	walk = func(v any, inQuery bool) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				// Review 2026-12-28: note_id-style keys
				// name the object just as id does, and a
				// GraphQL literal inside the query string
				// (deleteNote(id: "2")) is an object id
				// the JSON-key scan never saw.
				lower := strings.ToLower(k)
				switch {
				case lower == "id" || strings.HasSuffix(lower, "_id"):
					addScalar(val)
				case lower == "ids" || strings.HasSuffix(lower, "_ids"):
					if arr, ok := val.([]any); ok {
						for _, e := range arr {
							addScalar(e)
						}
					}
				}
				walk(val, lower == "query")
			}
		case []any:
			for _, e := range t {
				walk(e, inQuery)
			}
		case string:
			// Only the query envelope carries GraphQL
			// literals; "id: 42" inside a note title is
			// a mention, not an addressing.
			if inQuery {
				for _, m := range graphqlLiteralID.FindAllStringSubmatch(t, -1) {
					ids[m[1]] = true
				}
			}
		}
	}
	walk(v, false)
	return ids
}

// graphqlLiteralID matches an id: literal argument in
// a GraphQL query string — id: "42", id: 42 — but not
// a variable reference (id: $id) or a longer argument
// name ending in id (ownerId: "42" is not the object).
var graphqlLiteralID = regexp.MustCompile(
	`(?i)(?:^|[^A-Za-z0-9_])id\s*:\s*"?([A-Za-z0-9][A-Za-z0-9_-]*)`)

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
