// Package tenantid is the client-supplied tenant-identifier
// inventory over recorded traffic: the second extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §2 and the tenant-isolation sources in
// bola-extra-research-20261208.md §2).
//
// Tenant isolation is a separate control from
// authentication: an authenticated, authorised user of
// tenant A must still never reach tenant B's data. One of
// the recurring breaks is deriving the tenant from the
// client — a tenant_id, org_id or account_id in the query
// string or request body that the server trusts instead of
// deriving tenant context from the authenticated session.
// If the browser sends it, an attacker can change it.
//
// This module inventories every recorded request that
// carries a tenant-shaped identifier from the client:
// query parameters and JSON or form body fields named tenant_id,
// org_id, organisation_id, organization_id, account_id,
// workspace_id, company_id or customer_id (and their
// camelCase forms). Per (template, field, location) it
// records which identities sent it, how many distinct
// values each identity sent, and the outcomes. The signal
// is one identity sending more than one distinct tenant
// value — either the account legitimately spans tenants,
// or the client is choosing its tenant and the server is
// letting it. Values themselves are never recorded, only
// distinct-value counts, so the inventory cannot leak
// tenant identifiers.
//
// Verdicts per (template, field, location):
//   - tenant_id_varies_per_identity: at least one identity
//     sent two or more distinct values — client-chosen
//     tenant context, or a genuinely multi-tenant account.
//   - tenant_id_client_supplied: client-supplied but each
//     identity sent a single value — still worth removing
//     from the request, lower signal.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis rule.
// The server may ignore the field entirely and derive the
// tenant from the session, which is the correct design;
// recordings cannot tell. Confirmation needs a probe that
// changes only the tenant value and watches the response
// (Week 3 traffic, stopped by the user) plus the Week 4
// oracle. Headers are not in the Recorder export, so
// header-carried tenant IDs are out of scope here.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package tenantid

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strconv"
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
	VerdictVaries         = "tenant_id_varies_per_identity"
	VerdictClientSupplied = "tenant_id_client_supplied"
)

// Locations a client-supplied tenant identifier was found.
const (
	LocationQuery = "query"
	LocationBody  = "body"
)

// tenantFields are the normalised field names that mark a
// client-supplied tenant identifier.
var tenantFields = map[string]bool{
	"tenantid":       true,
	"orgid":          true,
	"organisationid": true,
	"organizationid": true,
	"accountid":      true,
	"workspaceid":    true,
	"companyid":      true,
	"customerid":     true,
}

// isFormatRune reports Unicode format/bidi/variation
// characters that render invisibly or reorder text. They
// are stripped before any comparison or recording so they
// cannot split an identity, field or route in two, nor
// leak into a report (2026-12-19 hardening).
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0xfe00 && r <= 0xfe0f:
		return true
	case r == 0xe0001 || r >= 0xe0020 && r <= 0xe007f:
		return true
	}
	return false
}

// foldRune maps fullwidth and common homoglyph letters to
// the ASCII letter they imitate.
func foldRune(r rune) rune {
	if r >= 0xff01 && r <= 0xff5e {
		return r - 0xfee0
	}
	switch r {
	case 'а', 'α':
		return 'a'
	case 'е', 'ε':
		return 'e'
	case 'о', 'ο':
		return 'o'
	case 'р', 'ρ':
		return 'p'
	case 'с':
		return 'c'
	case 'х', 'χ':
		return 'x'
	case 'у':
		return 'y'
	case 'к', 'κ':
		return 'k'
	case 'і', 'ι':
		return 'i'
	case 'ѕ':
		return 's'
	case 'ν':
		return 'v'
	case 'ω':
		return 'w'
	case 'τ':
		return 't'
	case 'η', 'н':
		return 'n'
	case 'м':
		return 'm'
	case 'г':
		return 'r'
	case 'ԁ':
		return 'd'
	case 'ɡ':
		return 'g'
	case 'ʑ':
		return 'z'
	}
	return r
}

func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// normaliseField lowercases a field name and strips
// separators (underscore, hyphen, dot, space), format
// characters and fullwidth/homoglyph spellings, so
// tenant_id, tenantId, Tenant-ID and obfuscated spellings
// a lenient binder would accept compare equal.
func normaliseField(name string) string {
	var b strings.Builder
	for _, r := range name {
		if isFormatRune(r) {
			continue
		}
		r = foldRune(r)
		switch r {
		case '_', '-', '.', ' ', '\t':
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

func isTenantField(name string) bool {
	return tenantFields[normaliseField(name)]
}

// tenantFieldName resolves a sent parameter name to the
// tenant field it carries, including bracket forms
// (tenant_id[], tenant_id[0], tenant[tenant_id]). The
// returned spelling is the field as sent minus format
// characters and padding, safe to record.
func tenantFieldName(name string) (string, bool) {
	clean := func(s string) string {
		return strings.TrimSpace(stripFormat(s))
	}
	if isTenantField(name) {
		return clean(name), true
	}
	if i := strings.Index(name, "["); i >= 0 && strings.HasSuffix(name, "]") {
		base, inner := name[:i], name[i+1:len(name)-1]
		if isTenantField(base) {
			return clean(base), true
		}
		if isTenantField(inner) {
			return clean(inner), true
		}
	}
	return "", false
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		parsed, err = url.Parse(strings.ReplaceAll(rawURL, `\`, "/"))
		if err != nil {
			return "/"
		}
	}
	segments := []string{}
	for _, seg := range strings.FieldsFunc(parsed.Path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		seg = strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return foldRune(r)
		}, seg)
		if seg == "" {
			continue
		}
		switch {
		case hasControlOrInvalid(seg):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins), so the
// per-identity distinct count cannot be dodged by
// padding and a label cannot inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldRune(r)
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		// identities folds label case; a case spelling
		// must not split one identity in two here either.
		return strings.ToLower(fields[0])
	}
	return ""
}

// parsePairs splits a query string or form body on both
// '&' and ';' separators (url.Values drops a pair beside
// a semicolon) and percent-decodes names and values.
// A pair that does not decode is dropped, never recorded
// under a mangled value.
func parsePairs(raw string) [][2]string {
	var out [][2]string
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, [2]string{name, value})
	}
	return out
}

// formTenantFields returns tenant-shaped fields in a
// form-encoded request body. The whole body must be
// form-shaped (name=value pairs); prose or markup that
// merely mentions a field is not form data.
func formTenantFields(body string) map[string][]string {
	out := map[string][]string{}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || len(trimmed) > 1<<20 {
		return out
	}
	if strings.ContainsAny(trimmed, " \t\r\n<>\"'") {
		return out
	}
	for _, pair := range parsePairs(trimmed) {
		if field, ok := tenantFieldName(pair[0]); ok {
			out[field] = append(out[field], pair[1])
		}
	}
	return out
}

// valueString renders a JSON scalar as a comparable string;
// ok is false for non-scalars.
func valueString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		if n, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return strconv.FormatInt(n, 10), true
		}
		// Decimal spellings of one number (1.50, 1.5,
		// 15e-1, 1.0, 1e2) are one numeric tenant, not
		// several — canonicalise exactly with big.Rat so
		// float rounding never merges distinct values
		// (1 vs 1.0000000000000001, 0 vs 1e-999). The
		// length/exponent guard keeps a hostile exponent
		// from minting a giant rational.
		if len(v.String()) <= 128 {
			if rat, ok := new(big.Rat).SetString(v.String()); ok {
				if rat.IsInt() {
					return rat.Num().String(), true
				}
				// Exact decimal expansion: a JSON decimal's
				// reduced denominator is 2^a*5^b, so
				// max(a,b) digits render it exactly.
				den := new(big.Int).Set(rat.Denom())
				digits := 0
				for _, prime := range []int64{2, 5} {
					count := 0
					q, r := new(big.Int), new(big.Int)
					for {
						q.QuoRem(den, big.NewInt(prime), r)
						if r.Sign() != 0 {
							break
						}
						den.Set(q)
						count++
					}
					if count > digits {
						digits = count
					}
				}
				if den.Cmp(big.NewInt(1)) == 0 && digits <= 1000 {
					return rat.FloatString(digits), true
				}
				return rat.RatString(), true
			}
		}
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}

// bodyTenantFields returns tenant-shaped fields in a JSON
// request body with their scalar values, by field name as
// sent. Nested objects are walked; arrays too.
func bodyTenantFields(body string) map[string][]string {
	out := map[string][]string{}
	if body == "" {
		return out
	}
	parsed, err := jsonx.Parse([]byte(strings.TrimPrefix(body, "\ufeff")))
	if err != nil {
		// Not JSON: a form-encoded body carries the
		// tenant from the client exactly the same way.
		return formTenantFields(body)
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				if field, ok := tenantFieldName(key); ok {
					// Scalar or array-of-scalars value:
					// each element is a client-supplied
					// tenant value.
					var collect func(value any, depth int)
					collect = func(value any, depth int) {
						if depth <= 0 {
							return
						}
						if arr, isArr := value.([]any); isArr {
							for _, item := range arr {
								collect(item, depth-1)
							}
							return
						}
						if s, ok := valueString(value); ok {
							out[field] = append(out[field], s)
						}
					}
					collect(v.Values[key], depth)
				}
				walk(v.Values[key], depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 6)
	return out
}

// Entry is one (template, field, location) record: which
// identities sent the tenant identifier, how many distinct
// values each sent, and the verdict. Values are never
// recorded.
type Entry struct {
	Template     string
	Field        string
	Location     string
	Hits         int
	Identities   []string
	DistinctByID map[string]int
	MaxDistinct  int
	Successes    int
	Refusals     int
	Verdict      string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	if e.Verdict == VerdictVaries {
		return fmt.Sprintf("%s takes %s from the client (%s) and one identity sent %d distinct values — either a genuinely multi-tenant account or client-chosen tenant context the server accepts; a probe changing only that value must confirm", e.Template, e.Field, e.Location, e.MaxDistinct)
	}
	return fmt.Sprintf("%s takes %s from the client (%s); each identity sent a single value — tenant context should be derived from the session, not the request", e.Template, e.Field, e.Location)
}

// Analyze inventories client-supplied tenant identifiers in
// the recordings, in verdict-severity order, then template
// order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry    Entry
		values   map[string]map[string]bool
		identity map[string]bool
	}
	entries := map[string]*entryAgg{}
	record := func(template, field, location, identity, value string, status int) {
		// An empty or whitespace-only value is no tenant
		// at all, and padding around a value does not
		// mint a second tenant.
		value = strings.TrimSpace(stripFormat(value))
		if value == "" {
			return
		}
		identity = normalizeLabel(identity)
		// Aggregate by normalised field: alternating
		// tenant_id/tenantId spellings is one field and
		// must not dodge the varies verdict. The recorded
		// spelling is the lexicographically smallest seen,
		// so input order cannot change the entry.
		key := template + "\x00" + normaliseField(field) + "\x00" + location
		agg, ok := entries[key]
		if !ok {
			agg = &entryAgg{
				entry:    Entry{Template: template, Field: field, Location: location, DistinctByID: map[string]int{}},
				values:   map[string]map[string]bool{},
				identity: map[string]bool{},
			}
			entries[key] = agg
		}
		agg.entry.Hits++
		if field < agg.entry.Field {
			agg.entry.Field = field
		}
		if identity != "" {
			agg.identity[identity] = true
			// Unknown identities never aggregate: two
			// unlabelled exchanges are not one identity
			// sending two distinct values.
			if agg.values[identity] == nil {
				agg.values[identity] = map[string]bool{}
			}
			agg.values[identity][value] = true
		}
		if status >= 200 && status < 300 {
			agg.entry.Successes++
		}
		if status == 401 || status == 403 || status == 404 {
			agg.entry.Refusals++
		}
	}
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		if parsed, err := url.Parse(ex.URL); err == nil {
			for _, pair := range parsePairs(parsed.RawQuery) {
				if field, ok := tenantFieldName(pair[0]); ok {
					record(template, field, LocationQuery, ex.IdentityLabel, pair[1], ex.Status)
				}
			}
			// Matrix parameters (;tenant_id=2 on a path
			// segment) carry the tenant from the client
			// exactly like query parameters.
			for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
				if i := strings.Index(seg, ";"); i >= 0 {
					for _, pair := range parsePairs(seg[i+1:]) {
						if field, ok := tenantFieldName(pair[0]); ok {
							record(template, field, LocationQuery, ex.IdentityLabel, pair[1], ex.Status)
						}
					}
				}
			}
		}
		for field, values := range bodyTenantFields(ex.RequestBody) {
			for _, value := range values {
				record(template, field, LocationBody, ex.IdentityLabel, value, ex.Status)
			}
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identity)
		for identity, values := range agg.values {
			entry.DistinctByID[identity] = len(values)
			if len(values) > entry.MaxDistinct {
				entry.MaxDistinct = len(values)
			}
		}
		if entry.MaxDistinct >= 2 {
			entry.Verdict = VerdictVaries
		} else {
			entry.Verdict = VerdictClientSupplied
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictVaries: 0, VerdictClientSupplied: 1}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].Location < out[j].Location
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
