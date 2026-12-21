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
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	case unicode.Is(unicode.Cf, r):
		// All format characters, not only the enumerated
		// bidi/zero-width subset: tag characters, U+0600,
		// U+070F etc. split a field/identity the same way
		// (wave31, mirroring scope.hasUnsafeRune).
		return true
	case r == 0x034f || r == 0x17b4 || r == 0x17b5:
		return true
	case r >= 0xfe00 && r <= 0xfe0f:
		return true
	case r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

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
	// Dotted binding paths carry the field in any segment:
	// filter.tenant_id and tenant_id.value deliver it the
	// same way a bare tenant_id does (wave31). Whole-name
	// spellings above (tenant.id) keep their recorded form.
	dotted := func(candidate string) (string, bool) {
		for _, seg := range strings.Split(candidate, ".") {
			if isTenantField(seg) {
				return clean(seg), true
			}
		}
		return "", false
	}
	if i := strings.Index(name, "["); i >= 0 {
		// Every bracket level is a carrier a binder may
		// unwrap: x[tenant_id][], a[b][tenant_id] and
		// tenant_id[0] all deliver the field (wave4), as
		// does a dotted suffix after the brackets
		// (tenant_id[0].x, wave31). Junk glued after the
		// closing bracket is not a binding path.
		if field, ok := dotted(name[:i]); ok {
			// Still require well-formed brackets below.
			if _, wellFormed := bracketGroups(name[i:]); wellFormed {
				return field, true
			}
			return "", false
		}
		groups, wellFormed := bracketGroups(name[i:])
		if !wellFormed {
			return "", false
		}
		for _, inner := range groups {
			if field, ok := dotted(inner); ok {
				return field, true
			}
		}
		return "", false
	}
	return dotted(name)
}

// bracketGroups parses a run of "[...]" groups optionally
// followed by a dotted suffix (".x.y"); ok is false for an
// unclosed group or junk after the last group.
func bracketGroups(rest string) ([]string, bool) {
	var groups []string
	for strings.HasPrefix(rest, "[") {
		j := strings.Index(rest, "]")
		if j < 0 {
			return nil, false
		}
		groups = append(groups, rest[1:j])
		rest = rest[j+1:]
	}
	if rest != "" && !strings.HasPrefix(rest, ".") {
		return nil, false
	}
	return groups, len(groups) > 0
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
// under a mangled value. plusAsSpace is true only where
// the encoding defines '+' as space (query and form
// bodies); in a path matrix parameter '+' is a literal
// plus, and decoding it to space merged a+b with a%20b
// into one tenant (wave31).
func parsePairs(raw string, plusAsSpace bool) [][2]string {
	unescape := url.PathUnescape
	if plusAsSpace {
		unescape = url.QueryUnescape
	}
	var out [][2]string
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := unescape(name)
		value, err2 := unescape(value)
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
	// An apostrophe is a legal form value character
	// (name=O'Brien); banning it dropped the whole body
	// (wave31). Space/markup still mark prose, not form data.
	if strings.ContainsAny(trimmed, " \t\r\n<>\"") {
		return out
	}
	for _, pair := range parsePairs(trimmed, true) {
		if field, ok := tenantFieldName(pair[0]); ok {
			out[field] = append(out[field], pair[1])
		}
	}
	return out
}

// canonicalNumber renders a JSON number literal in one
// exact canonical form (sign, significant digits with no
// leading/trailing zeros, decimal exponent) so decimal
// spellings of one number (1.50, 1.5, 15e-1, 1.0, 1e2,
// 1e100000, 10e99999) are one numeric tenant, while
// distinct values stay distinct (1 vs 1.0000000000000001,
// 0 vs 1e-999) with no float rounding. It is pure string
// work, linear in the literal: the previous big.Rat
// canonicalisation cost ~2ms per 1e-1000 in denominator
// factoring, so a 1MiB body holding ~130k such literals
// inside the wave4 per-number bound still drove minutes
// of CPU (wave31). An exponent too large for int keeps
// the raw literal, so distinct spellings stay distinct.
func canonicalNumber(s string) string {
	raw := s
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign, s = "-", s[1:]
	} else {
		s = strings.TrimPrefix(s, "+")
	}
	mantissa, exp := s, 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		n, err := strconv.Atoi(s[i+1:])
		if err != nil {
			return raw
		}
		mantissa, exp = s[:i], n
	}
	intPart, fracPart, _ := strings.Cut(mantissa, ".")
	digits := intPart + fracPart
	for _, r := range digits {
		if r < '0' || r > '9' {
			return raw
		}
	}
	if digits == "" {
		return raw
	}
	// value = digits * 10^k
	k := exp - len(fracPart)
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0" // every spelling of zero, -0 included
	}
	trimmed := strings.TrimRight(digits, "0")
	k += len(digits) - len(trimmed)
	// Plain decimal at ordinary magnitudes, so a JSON
	// number still merges with its string spelling
	// (42 == "42", as under big.Rat); scientific form
	// only past 128 chars, where expanding would mint
	// the giant keys wave4 guarded against. The choice
	// is a function of (digits, k) alone and the forms
	// cannot collide ('e' appears only in scientific).
	switch {
	case k >= 0 && len(trimmed)+k <= 128:
		return sign + trimmed + strings.Repeat("0", k)
	case k < 0 && -k <= 128:
		if point := len(trimmed) + k; point > 0 {
			return sign + trimmed[:point] + "." + trimmed[point:]
		} else {
			return sign + "0." + strings.Repeat("0", -point) + trimmed
		}
	default:
		return sign + trimmed + "e" + strconv.Itoa(k)
	}
}

// valueString renders a JSON scalar as a comparable string;
// ok is false for non-scalars.
func valueString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return canonicalNumber(v.String()), true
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
	// Same 1MiB cap as form bodies: an unbounded recorded
	// JSON body must not drive unbounded parse CPU (wave4).
	if body == "" || len(body) > 1<<20 {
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
		// UUID/ObjectID hex is case-insensitive: an upper
		// and a lower spelling are one tenant, not two
		// (generic values stay case-sensitive).
		if uuidRe.MatchString(value) || objectIDRe.MatchString(value) {
			value = strings.ToLower(value)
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
			for _, pair := range parsePairs(parsed.RawQuery, true) {
				if field, ok := tenantFieldName(pair[0]); ok {
					record(template, field, LocationQuery, ex.IdentityLabel, pair[1], ex.Status)
				}
			}
			// Matrix parameters (;tenant_id=2 on a path
			// segment) carry the tenant from the client
			// exactly like query parameters.
			for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
				if i := strings.Index(seg, ";"); i >= 0 {
					for _, pair := range parsePairs(seg[i+1:], false) {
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
