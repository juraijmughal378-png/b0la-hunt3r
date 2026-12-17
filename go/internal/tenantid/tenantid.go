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

// normaliseField lowercases a field name and strips
// underscores and hyphens, so tenant_id, tenantId and
// Tenant-ID compare equal.
func normaliseField(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	return lowered
}

func isTenantField(name string) bool {
	return tenantFields[normaliseField(name)]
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
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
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
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || len(trimmed) > 1<<20 {
		return out
	}
	if strings.ContainsAny(trimmed, " \t\r\n<>\"'") {
		return out
	}
	for _, pair := range parsePairs(trimmed) {
		if isTenantField(pair[0]) {
			out[pair[0]] = append(out[pair[0]], pair[1])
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
		// 1.0, 1e2 and 100 are one numeric tenant, not
		// three; canonicalise integral spellings.
		if f, err := strconv.ParseFloat(v.String(), 64); err == nil &&
			f == float64(int64(f)) && f < 1e15 && f > -1e15 {
			return strconv.FormatInt(int64(f), 10), true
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
	parsed, err := jsonx.Parse([]byte(body))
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
				if isTenantField(key) {
					if s, ok := valueString(v.Values[key]); ok {
						out[key] = append(out[key], s)
					}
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
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		identity = normalizeLabel(identity)
		key := template + "\x00" + field + "\x00" + location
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
		if identity != "" {
			agg.identity[identity] = true
		}
		if agg.values[identity] == nil {
			agg.values[identity] = map[string]bool{}
		}
		agg.values[identity][value] = true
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
				if isTenantField(pair[0]) {
					record(template, pair[0], LocationQuery, ex.IdentityLabel, pair[1], ex.Status)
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
