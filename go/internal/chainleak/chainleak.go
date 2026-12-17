// Package chainleak is the chained-disclosure inventory over
// recorded traffic: Week 2 day 1 (2026-12-09), from that day's
// research note (hidden_files/research/research-2026-12-09.md).
//
// The BOLA taxonomy built from 84 confirmed bug-bounty reports
// (APIsec Research Labs, 2026) names Chained Disclosure as one
// of the smaller families: the attacker does not guess the
// identifier at all — it is harvested from an earlier response
// (a list, a search result, a shared object) and then used
// against an object the caller does not own. Direct-reference
// tooling that only asks "can B read A's object?" misses the
// provenance question: where did B learn that ID?
//
// This module answers it deterministically over recordings, in
// recording order. An identifier value is "disclosed" to an
// identity when it appears in an id-like field (id / uuid /
// *Id / *_id) of that identity's 2xx response. A later exchange
// "uses" a value when it appears as a path segment, a query
// value, or an id-like field of the request body. A chain is
// recorded when the using identity was never disclosed the
// value in its own earlier responses, but another identity
// was — the ID reached the caller through some channel other
// than its own authorised traffic.
//
// Only strong identifier values are tracked — UUIDs, strings
// of at least 8 characters, and numbers of at least 4 digits —
// so catalogue row numbers and other small shared values do
// not flood the report. Values themselves are never printed;
// entries name the field, the template and the identities.
//
// Verdicts per (source identity, using identity, template,
// field):
//   - chained_disclosure_served: at least one chained use was
//     answered 2xx — the harvested ID worked cross-identity.
//   - chained_disclosure_refused: every chained use was
//     refused (401/403/404) — the check held.
//   - chained_disclosure_inconclusive: neither shape.
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. Public objects disclose their IDs to
// everyone legitimately, and recordings cannot show an
// out-of-band share. The Week 3 replay engine and Week 4
// oracle decide whether the object was actually private.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package chainleak

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
	dateRe     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([t ].*)?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictServed       = "chained_disclosure_served"
	VerdictInconclusive = "chained_disclosure_inconclusive"
	VerdictRefused      = "chained_disclosure_refused"
)

// placeholderValue reports whether a value is a shared
// sentinel rather than an identifier: nil/all-same UUIDs,
// repeated or sequential runs, common sentinel words and
// ISO dates are disclosed to everyone and must stay quiet
// (wave 48).
func placeholderValue(v string) bool {
	lower := strings.ToLower(strings.TrimSpace(v))
	switch lower {
	case "undefined", "null", "none", "nil", "true", "false",
		"anonymous", "guest", "unknown", "missing", "deleted",
		"default", "password", "changeme", "notset", "not-set",
		"not_set", "n/a":
		return true
	}
	if dateRe.MatchString(lower) {
		return true
	}
	stripped := strings.NewReplacer("-", "", "_", "", ".", "").Replace(lower)
	if len(stripped) < 8 {
		return false
	}
	same, ascending, descending := true, true, true
	for i := 1; i < len(stripped); i++ {
		if stripped[i] != stripped[0] {
			same = false
		}
		if stripped[i] != stripped[i-1]+1 {
			ascending = false
		}
		if stripped[i] != stripped[i-1]-1 {
			descending = false
		}
	}
	return same || ascending || descending
}

// strongValue reports whether an identifier value is distinctive
// enough to track: a UUID, a 24-hex ObjectId, a string of at
// least 8 characters, or a number of at least 4 digits.
// Placeholder/sentinel shapes never qualify.
func strongValue(v string) bool {
	v = strings.TrimSpace(v)
	if placeholderValue(v) {
		return false
	}
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return true
	}
	if numericRe.MatchString(v) {
		return len(strings.TrimPrefix(v, "-")) >= 4
	}
	return len(v) >= 8
}

// canonicalValue folds spelling variants of the same
// identifier: surrounding padding, hex-ID case (UUID and
// ObjectId are case-insensitive) and numeric leading zeros.
// Opaque IDs stay case-sensitive — folding those would
// manufacture chains between distinct values.
func canonicalValue(v string) string {
	v = strings.TrimSpace(v)
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return strings.ToLower(v)
	}
	if numericRe.MatchString(v) {
		sign := ""
		digits := v
		if strings.HasPrefix(digits, "-") {
			sign, digits = "-", digits[1:]
		}
		digits = strings.TrimLeft(digits, "0")
		if digits == "" {
			return "0"
		}
		return sign + digits
	}
	return v
}

func normalise(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", ""), "-", "")
}

// cleanFieldName drops control/format characters and
// padding from a recorded field name so an obfuscated
// spelling (" user_id ", zero-width joins) is judged — and
// rendered — as the name it spells, never as raw bytes.
func cleanFieldName(field string) string {
	field = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, field)
	return strings.TrimSpace(field)
}

func isIDLike(field string) bool {
	// "valid", "hybrid", "android", "grid", "paid" end in
	// "id" but are not identifier fields. Require a real
	// boundary: exact id/uuid (incl. $id/@id), a separator
	// before id (order_id, order-id, user.id), or a
	// camelCase hump (orderId).
	field = cleanFieldName(field)
	lower := strings.ToLower(field)
	if lower == "id" || lower == "uuid" || lower == "$id" || lower == "@id" {
		return true
	}
	for _, suffix := range []string{"_id", "-id", ".id", "_uuid", "-uuid", ".uuid"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return strings.HasSuffix(field, "Id") || strings.HasSuffix(field, "ID") ||
		strings.HasSuffix(field, "Uuid") || strings.HasSuffix(field, "UUID")
}

// isPluralIDLike matches ids/uuids spellings. It only ever
// applies to array values (see idFields), so the scalar
// isIDLike pin for "ids"/"uuids" stands.
func isPluralIDLike(field string) bool {
	field = cleanFieldName(field)
	lower := strings.ToLower(field)
	if lower == "ids" || lower == "uuids" {
		return true
	}
	for _, suffix := range []string{"_ids", "-ids", ".ids", "_uuids", "-uuids", ".uuids"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return strings.HasSuffix(field, "Ids") || strings.HasSuffix(field, "IDs") ||
		strings.HasSuffix(field, "Uuids") || strings.HasSuffix(field, "UUIDs")
}

// idSuffix renders the id-shaped tail kept when a field
// name folds, so the report still says what kind of field
// it was without printing the name itself.
func idSuffix(field string) string {
	lower := strings.ToLower(field)
	for _, suffix := range []string{"_uuids", "_uuid", "_ids", "_id", "-uuid", "-id", ".uuid", ".id"} {
		if strings.HasSuffix(lower, suffix) {
			return suffix
		}
	}
	return ""
}

// sanitizeField renders a disclosure field name for the
// inventory: control/format characters drop out, a
// secret-shaped or over-long name (a token used as a JSON
// key) folds, and a name embedding the disclosed value
// itself never prints it.
func sanitizeField(field, value string) string {
	field = cleanFieldName(field)
	if value != "" && strings.Contains(field, value) {
		return "{redacted}" + idSuffix(field)
	}
	if len(field) > 64 {
		return "{redacted}" + idSuffix(field)
	}
	if folded := models.FoldPathSegment(field); folded != field {
		return folded
	}
	// A token-shaped prefix glued to an id suffix folds too.
	if suffix := idSuffix(field); suffix != "" {
		prefix := field[:len(field)-len(suffix)]
		if models.IsTokenPathSegment(prefix) || models.FoldPathSegment(prefix) != prefix {
			return "{redacted}" + suffix
		}
	}
	return field
}

// normalizeLabel folds identity padding: control/format
// characters and whitespace runs cannot split aggregation
// or inject Detail lines, an over-long or token/email-
// shaped label folds, and an empty label renders as
// "(unlabeled)" so every entry names its identities.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, label)
	label = strings.Join(strings.Fields(label), " ")
	if label == "" {
		return "(unlabeled)"
	}
	if models.FoldPathSegment(label) != label {
		return "{redacted}"
	}
	if runes := []rune(label); len(runes) > 64 {
		return string(runes[:64]) + "…"
	}
	return label
}

// cleanDisplay is Detail's last line of defence for an
// Entry built outside Analyze: single-line, valid UTF-8,
// bounded.
func cleanDisplay(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

// collectIDValues appends the strong scalars held directly
// by an id-like field, including inside (nested) arrays:
// {"ids":[123456]} discloses just as {"id":123456} does.
func collectIDValues(v any, field string, out map[string][]string) {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			collectIDValues(item, field, out)
		}
	default:
		if s, ok := scalarString(v); ok && strongValue(s) {
			out[field] = append(out[field], canonicalValue(s))
		}
	}
}

// idFields walks a parsed JSON value and returns field -> values
// for every id-like field holding a strong scalar. Plural
// ids/uuids spellings count only when array-valued, so a
// scalar under "ids" stays quiet (existing pin).
func idFields(v any, out map[string][]string) {
	switch t := v.(type) {
	case *jsonx.Object:
		for _, k := range t.Keys {
			val := t.Values[k]
			field := cleanFieldName(k)
			if isIDLike(field) {
				collectIDValues(val, field, out)
			} else if _, isArray := val.([]any); isArray && isPluralIDLike(field) {
				collectIDValues(val, field, out)
			}
			idFields(val, out)
		}
	case []any:
		for _, item := range t {
			idFields(item, out)
		}
	}
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, ".eE") {
			return "", false
		}
		return s, true
	}
	return "", false
}

func parseBody(body string) (map[string][]string, bool) {
	if strings.TrimSpace(body) == "" {
		return nil, false
	}
	v, err := jsonx.Parse([]byte(body))
	if err != nil {
		return nil, false
	}
	out := map[string][]string{}
	idFields(v, out)
	return out, true
}

// opaqueIDSegment reports whether a segment looks like an
// opaque identifier (at least 8 chars, letters and digits
// mixed, no separators) rather than a route word — crAPI
// community post IDs have this shape, and printing one would
// leak the very value this inventory never lists.
func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r == '-' || r == '_' || r == '.':
			// Separator-bearing IDs (wallet-abcdef-123)
			// are still identifier values; a route word
			// with separators but no digit stays a word.
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func idShapedSegment(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) ||
		numericRe.MatchString(seg) || opaqueIDSegment(seg)
}

// foldSegment renders one path segment for a template. A
// segment carrying the disclosed value — whole, embedded
// or as a structural part — folds to {id} whatever its
// shape: a letters-only ID has no digit for the opaque
// rule, and printing it would leak the very value this
// inventory never lists (wave 48).
func foldSegment(seg, value string) string {
	if value != "" && strings.Contains(seg, value) {
		return "{id}"
	}
	for _, candidate := range candidateValues(seg) {
		if value != "" && canonicalValue(candidate) == value {
			return "{id}"
		}
	}
	if models.IsTokenPathSegment(seg) {
		return "{redacted}"
	}
	if idShapedSegment(seg) || net.ParseIP(seg) != nil {
		return "{id}"
	}
	if len(seg) > 64 || !utf8.ValidString(seg) {
		return "{redacted}"
	}
	for _, r := range seg {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || r == '\\' {
			return "{redacted}"
		}
	}
	// Embedded name=value / name:value / matrix segments:
	// the value half is not route structure. A matrix head
	// that is itself ID-shaped stays {id}.
	if head, _, found := strings.Cut(seg, ";"); found {
		if idShapedSegment(head) {
			return "{id}"
		}
		return "{redacted}"
	}
	if strings.ContainsAny(seg, "=:") {
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '=' || r == ':'
		}) {
			if strongValue(part) {
				return "{redacted}"
			}
		}
	}
	return models.FoldPathSegment(seg)
}

// templateOf collapses ID-shaped path segments to {id}
// and token-shaped segments to {redacted} (wave 9). An
// unparseable URL templates to "/" — never verbatim.
func templateOf(rawURL string) string {
	return templateOfValue(rawURL, "")
}

func templateOfValue(rawURL, value string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		parts = append(parts, foldSegment(seg, value))
	}
	return "/" + strings.Join(parts, "/")
}

var knownExtensions = map[string]bool{
	"json": true, "xml": true, "html": true, "htm": true,
	"pdf": true, "csv": true, "txt": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true,
	"zip": true, "md": true, "ics": true,
}

// candidateValues expands one raw path/query token into
// the identifier values it may carry: the token itself,
// structural parts (comma lists, matrix ;params,
// name=value / name:value halves) and a known-extension
// stem (123456.json). Hyphen/underscore are not split —
// they are part of opaque IDs, and splitting them would
// manufacture matches against unrelated namespaces.
func candidateValues(raw string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		v = strings.Trim(strings.TrimSpace(v), "[]\"'")
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(raw)
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';'
	}) {
		add(part)
		// name=value / name:value: the value half may carry
		// the identifier; the name half is a parameter name
		// and must not match a disclosed word. An ID-shaped
		// head (123456:foo) still counts.
		if i := strings.IndexAny(part, "=:"); i > 0 {
			if head := part[:i]; idShapedSegment(head) {
				add(head)
			}
			add(part[i+1:])
		}
	}
	for _, v := range append([]string{}, out...) {
		if stem, ext, found := strings.Cut(v, "."); found && knownExtensions[strings.ToLower(ext)] {
			add(stem)
		}
		if i := strings.LastIndex(v, "."); i > 0 && knownExtensions[strings.ToLower(v[i+1:])] {
			add(v[:i])
		}
	}
	return out
}

// usedValues returns the strong identifier values an exchange
// sends: path segments, query keys/values and id-like
// request-body fields — JSON or form-encoded (the last
// keyed by field name; path/query use ""). Values are
// canonicalised so spelling variants match disclosures.
func usedValues(ex models.Exchange) map[string]string {
	used := map[string]string{} // value -> field ("" for path/query)
	add := func(raw, field string) {
		for _, candidate := range candidateValues(raw) {
			if strongValue(candidate) {
				used[canonicalValue(candidate)] = field
			}
		}
	}
	if parsed, err := url.Parse(ex.URL); err == nil {
		for _, seg := range strings.Split(parsed.Path, "/") {
			if seg != "" {
				add(seg, "")
			}
		}
		for key, vals := range parsed.Query() {
			// A bare query key (?123456) can carry the value,
			// but a plain word key is a parameter name, not a
			// use of a disclosed word of the same spelling.
			if idShapedSegment(key) || strings.ContainsAny(key, "0123456789") {
				add(key, "")
			}
			for _, v := range vals {
				add(v, "")
			}
		}
	}
	if fields, ok := parseBody(ex.RequestBody); ok {
		for field, vals := range fields {
			for _, v := range vals {
				used[v] = field
			}
		}
	} else if body := strings.TrimSpace(ex.RequestBody); strings.Contains(body, "=") &&
		!strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
		// Form-encoded request body: id-like fields only,
		// so a non-id field carrying the value is no use.
		if form, err := url.ParseQuery(body); err == nil || len(form) > 0 {
			for key, vals := range form {
				field := cleanFieldName(strings.TrimSuffix(key, "[]"))
				if !isIDLike(field) {
					continue
				}
				for _, v := range vals {
					add(v, field)
				}
			}
		}
	}
	return used
}

// Entry is one chained-disclosure record.
type Entry struct {
	SourceIdentity string // first identity the value was disclosed to
	UsingIdentity  string
	Template       string
	Field          string // id-like field the value was disclosed under
	Uses           int
	Served         int
	Refused        int
	Verdict        string
}

// Detail explains the entry in one sentence. The identifier
// value itself is never included.
func (e Entry) Detail() string {
	return fmt.Sprintf("%s used a %s value first disclosed to %s (never in its own responses) on %s: %d use(s), %d served, %d refused — public objects disclose IDs legitimately, so ownership decides",
		cleanDisplay(e.UsingIdentity, 64), cleanDisplay(e.Field, 64),
		cleanDisplay(e.SourceIdentity, 64), cleanDisplay(e.Template, 256),
		e.Uses, e.Served, e.Refused)
}

// Analyze inventories chained disclosures in recording order.
func Analyze(exchanges []models.Exchange) []Entry {
	type disclosure struct {
		firstSource string
		field       string
		seenBy      map[string]bool
	}
	disclosed := map[string]*disclosure{}
	entries := map[string]*Entry{}

	for _, ex := range exchanges {
		identity := normalizeLabel(ex.IdentityLabel)
		// Uses are checked against disclosures from earlier
		// exchanges only, so an identity is never chained to
		// its own response in the same exchange.
		for value := range usedValues(ex) {
			d, ok := disclosed[value]
			if !ok || d.seenBy[identity] {
				continue
			}
			template := templateOfValue(ex.URL, value)
			// An identity label embedding the value itself
			// must not print it.
			source, using := d.firstSource, identity
			if strings.Contains(source, value) {
				source = "{redacted}"
			}
			if strings.Contains(using, value) {
				using = "{redacted}"
			}
			key := strings.Join([]string{source, using, template, d.field}, "\x00")
			entry, exists := entries[key]
			if !exists {
				entry = &Entry{SourceIdentity: source, UsingIdentity: using, Template: template, Field: d.field}
				entries[key] = entry
			}
			entry.Uses++
			switch {
			case ex.Status >= 200 && ex.Status < 300:
				entry.Served++
			case ex.Status == 401 || ex.Status == 403 || ex.Status == 404:
				entry.Refused++
			}
		}
		if ex.Status >= 200 && ex.Status < 300 {
			if fields, ok := parseBody(ex.ResponseBody); ok {
				// Deterministic field order for first disclosure.
				names := make([]string, 0, len(fields))
				for name := range fields {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, field := range names {
					for _, value := range fields[field] {
						d, exists := disclosed[value]
						if !exists {
							d = &disclosure{firstSource: identity, field: sanitizeField(field, value), seenBy: map[string]bool{}}
							disclosed[value] = d
						}
						d.seenBy[identity] = true
					}
				}
			}
		}
	}

	out := []Entry{}
	for _, entry := range entries {
		switch {
		case entry.Served > 0:
			entry.Verdict = VerdictServed
		case entry.Refused == entry.Uses:
			entry.Verdict = VerdictRefused
		default:
			entry.Verdict = VerdictInconclusive
		}
		out = append(out, *entry)
	}
	severity := map[string]int{VerdictServed: 0, VerdictInconclusive: 1, VerdictRefused: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].UsingIdentity != out[j].UsingIdentity {
			return out[i].UsingIdentity < out[j].UsingIdentity
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].SourceIdentity < out[j].SourceIdentity
	})
	return out
}
