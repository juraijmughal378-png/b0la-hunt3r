// Package fieldvis is the response field-visibility
// inventory over recorded traffic: the second extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §2).
//
// Excessive data exposure (OWASP API3:2023, broken object
// property level authorisation) is the read-side mirror of
// mass assignment: the serializer emits the whole model —
// passwordHash, role, isAdmin, internalNotes — and the UI
// displays three fields of thirty. UI filtering is cosmetic;
// the surplus fields are already on the wire for anyone who
// reads the raw response. The testing question is per
// endpoint and per role: does a low-privilege identity
// receive the same fields as an administrator for the same
// resource?
//
// The exposure module answers the spec-side half (declared
// schemas vs sensitive names). This module answers the
// recordings-side half: for each endpoint template, the set
// of JSON field paths each identity actually received in
// 2xx responses — nested objects by dot path, arrays
// traversed into their object elements — and two signals:
//
//   - sensitive-named fields on the wire (password, token,
//     secret, hash, role, admin, ssn, internal, ...), whoever
//     received them;
//   - field sets that differ between identities on the same
//     template — proof the server does project by caller,
//     and a map of exactly which fields are role-gated, so a
//     later probe knows what to look for in the wrong hands.
//
// Verdicts per template:
//   - sensitive_fields_exposed: at least one sensitive-named
//     field was served to some identity.
//   - field_set_differs: no sensitive names, but identities
//     received different field sets.
//   - field_set_uniform: every identity received the same
//     fields and none is sensitive-named.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath rule. A field
// named "token" may be a CSRF token meant for the caller; a
// role field may be the caller's own. Recordings cannot say
// whose data the fields describe. Confirmation needs the
// oracle comparing canary objects across identities (Week
// 4). Field names only are recorded — never values, so the
// inventory itself cannot leak what it inventories.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package fieldvis

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictSensitive = "sensitive_fields_exposed"
	VerdictDiffers   = "field_set_differs"
	VerdictUniform   = "field_set_uniform"
)

// sensitiveParts are the field-name fragments that mark a
// field as sensitive-named, matched case-insensitively
// against the last path component.
var sensitiveParts = []string{
	"password", "passwd", "hash", "token", "secret",
	"apikey", "api_key", "api-key", "ssn", "role", "admin",
	"internal", "private", "salary", "bank", "card",
	"cvv", "otp", "session", "credential",
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isSensitive(field string) bool {
	last := field
	if i := strings.LastIndex(field, "."); i >= 0 {
		last = field[i+1:]
	}
	lowered := strings.ToLower(last)
	for _, part := range sensitiveParts {
		if strings.Contains(lowered, part) {
			return true
		}
	}
	return false
}

// templateOf renders a URL path with ID-shaped segments
// collapsed.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// fieldPaths collects the JSON field paths in a response
// body: nested objects by dot path, arrays traversed into
// object elements under the same prefix. Depth-capped so a
// pathological body cannot blow up the inventory.
func fieldPaths(body string) map[string]bool {
	out := map[string]bool{}
	if body == "" {
		return out
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return out
	}
	var walk func(value any, prefix string, depth int)
	walk = func(value any, prefix string, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				path := key
				if prefix != "" {
					path = prefix + "." + key
				}
				out[path] = true
				walk(v.Values[key], path, depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, prefix, depth-1)
			}
		}
	}
	walk(parsed, "", 6)
	return out
}

// Template is one endpoint template's field-visibility
// record: the field set each identity received, the
// sensitive-named fields among them, and the verdict.
type Template struct {
	Method          string
	Template        string
	Identities      []string
	FieldsByID      map[string][]string
	SensitiveFields []string
	Verdict         string
}

// Detail explains the template in one sentence.
func (t Template) Detail() string {
	switch t.Verdict {
	case VerdictSensitive:
		return fmt.Sprintf("%s %s served sensitive-named field(s) %s — field names only are recorded here; whether they describe the caller or someone else needs the oracle", t.Method, t.Template, strings.Join(t.SensitiveFields, ", "))
	case VerdictDiffers:
		return fmt.Sprintf("%s %s served different field sets to different identities (%s) — the server projects by caller; the differing fields are the role-gated ones to watch in the wrong hands", t.Method, t.Template, strings.Join(t.Identities, ", "))
	default:
		return fmt.Sprintf("%s %s served the same fields to every identity and none is sensitive-named", t.Method, t.Template)
	}
}

// Analyze inventories response field visibility per
// (method, template) over 2xx JSON responses, in
// verdict-severity order, then template order.
func Analyze(exchanges []models.Exchange) []Template {
	type templateAgg struct {
		method   string
		template string
		byID     map[string]map[string]bool
	}
	templates := map[string]*templateAgg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		fields := fieldPaths(ex.ResponseBody)
		if len(fields) == 0 {
			continue
		}
		method := strings.ToUpper(ex.Method)
		template := templateOf(ex.URL)
		key := method + " " + template
		agg, ok := templates[key]
		if !ok {
			agg = &templateAgg{method: method, template: template, byID: map[string]map[string]bool{}}
			templates[key] = agg
		}
		set, ok := agg.byID[ex.IdentityLabel]
		if !ok {
			set = map[string]bool{}
			agg.byID[ex.IdentityLabel] = set
		}
		for field := range fields {
			set[field] = true
		}
	}
	out := []Template{}
	for _, agg := range templates {
		t := Template{
			Method:     agg.method,
			Template:   agg.template,
			FieldsByID: map[string][]string{},
		}
		sensitive := map[string]bool{}
		var reference string
		haveReference := false
		differs := false
		for identity, set := range agg.byID {
			fields := sortedKeys(set)
			t.FieldsByID[identity] = fields
			t.Identities = append(t.Identities, identity)
			for _, field := range fields {
				if isSensitive(field) {
					sensitive[field] = true
				}
			}
			joined := strings.Join(fields, "\x00")
			if !haveReference {
				reference = joined
				haveReference = true
			} else if joined != reference {
				differs = true
			}
		}
		sort.Strings(t.Identities)
		t.SensitiveFields = sortedKeys(sensitive)
		switch {
		case len(t.SensitiveFields) > 0:
			t.Verdict = VerdictSensitive
		case differs:
			t.Verdict = VerdictDiffers
		default:
			t.Verdict = VerdictUniform
		}
		out = append(out, t)
	}
	severity := map[string]int{VerdictSensitive: 0, VerdictDiffers: 1, VerdictUniform: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
