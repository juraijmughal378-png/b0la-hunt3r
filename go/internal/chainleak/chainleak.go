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
	numericRe  = regexp.MustCompile(`^-?\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictServed       = "chained_disclosure_served"
	VerdictInconclusive = "chained_disclosure_inconclusive"
	VerdictRefused      = "chained_disclosure_refused"
)

// strongValue reports whether an identifier value is distinctive
// enough to track: a UUID, a 24-hex ObjectId, a string of at
// least 8 characters, or a number of at least 4 digits.
func strongValue(v string) bool {
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return true
	}
	if numericRe.MatchString(v) {
		return len(strings.TrimPrefix(v, "-")) >= 4
	}
	return len(v) >= 8
}

func normalise(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", ""), "-", "")
}

func isIDLike(field string) bool {
	// "valid", "hybrid", "android", "grid", "paid" end in
	// "id" but are not identifier fields. Require a real
	// boundary: exact id/uuid, a separator before id
	// (order_id, order-id), or a camelCase hump (orderId).
	lower := strings.ToLower(field)
	if lower == "id" || lower == "uuid" {
		return true
	}
	if strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "-id") ||
		strings.HasSuffix(lower, "_uuid") || strings.HasSuffix(lower, "-uuid") {
		return true
	}
	return strings.HasSuffix(field, "Id") || strings.HasSuffix(field, "ID") ||
		strings.HasSuffix(field, "Uuid") || strings.HasSuffix(field, "UUID")
}

// idFields walks a parsed JSON value and returns field -> values
// for every id-like field holding a strong scalar.
func idFields(v any, out map[string][]string) {
	switch t := v.(type) {
	case *jsonx.Object:
		for _, k := range t.Keys {
			val := t.Values[k]
			if isIDLike(k) {
				if s, ok := scalarString(val); ok && strongValue(s) {
					out[k] = append(out[k], s)
				}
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

// templateOf collapses ID-shaped path segments to {id}
// and token-shaped segments to {redacted} (wave 9). An
// unparseable URL templates to "/" — never verbatim.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if models.IsTokenPathSegment(seg) {
			parts = append(parts, "{redacted}")
		} else if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || opaqueIDSegment(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(parts, "/")
}

// usedValues returns the strong identifier values an exchange
// sends: path segments, query values and id-like request-body
// fields (the last keyed by field name; path/query use "").
func usedValues(ex models.Exchange) map[string]string {
	used := map[string]string{} // value -> field ("" for path/query)
	if parsed, err := url.Parse(ex.URL); err == nil {
		for _, seg := range strings.Split(parsed.Path, "/") {
			if seg != "" && strongValue(seg) {
				used[seg] = ""
			}
		}
		for _, vals := range parsed.Query() {
			for _, v := range vals {
				if strongValue(v) {
					used[v] = ""
				}
			}
		}
	}
	if fields, ok := parseBody(ex.RequestBody); ok {
		for field, vals := range fields {
			for _, v := range vals {
				used[v] = field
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
		e.UsingIdentity, e.Field, e.SourceIdentity, e.Template, e.Uses, e.Served, e.Refused)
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
		// Uses are checked against disclosures from earlier
		// exchanges only, so an identity is never chained to
		// its own response in the same exchange.
		for value, _ := range usedValues(ex) {
			d, ok := disclosed[value]
			if !ok || d.seenBy[ex.IdentityLabel] {
				continue
			}
			template := templateOf(ex.URL)
			key := strings.Join([]string{d.firstSource, ex.IdentityLabel, template, d.field}, "\x00")
			entry, exists := entries[key]
			if !exists {
				entry = &Entry{SourceIdentity: d.firstSource, UsingIdentity: ex.IdentityLabel, Template: template, Field: d.field}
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
							d = &disclosure{firstSource: ex.IdentityLabel, field: field, seenBy: map[string]bool{}}
							disclosed[value] = d
						}
						d.seenBy[ex.IdentityLabel] = true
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
