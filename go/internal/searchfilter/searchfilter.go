// Package searchfilter is the expensive-search inventory
// over recorded traffic: OWASP API4:2023 (Unrestricted
// Resource Consumption) as seen from traffic alone, on
// the search side of the same class `pageable` covers
// for lists.
//
// A search endpoint is where an API4 problem hides
// behind a legitimate feature: the request is a normal
// search, but nothing bounds what it can cost. OWASP's
// API4 entry names the missing limits — execution
// timeouts, records per page, operations per request —
// and the 2026 writing adds the endpoint-specific
// point: a static gateway cannot tell a normal filter
// from an abusive one, because it does not know what
// the application's fields mean. Three shapes are
// visible in traffic alone:
//   - a search endpoint exists at all (inventory);
//   - a filter parameter carries deep bracket nesting
//     (`filter[a][b][c]`) or many distinct filter keys,
//     which is the shape of an unvalidated query
//     builder — expensive to execute, and adjacent to
//     NoSQL operator injection, where a crafted
//     operator object changes the query's meaning;
//   - a sort parameter lets the caller order by any
//     field, which can force a sort over an unindexed
//     column on a large collection;
//   - a wildcard or empty search term (`*`, `%`),
//     which is a full-table scan by another name.
//
// This module inventories those shapes, per (method,
// template):
//   - searchfilter_endpoint: a search-shaped endpoint
//     served 2xx (quiet inventory).
//   - searchfilter_deep_filter: a served 2xx request
//     carried a filter value nested 3+ levels deep, or
//     5+ distinct filter keys in one request. Loud:
//     the server accepted a query of that complexity.
//   - searchfilter_sort_served: a served 2xx request
//     carried a sort/order_by parameter (quiet
//     inventory).
//   - searchfilter_wildcard: a served 2xx search term
//     was a lone wildcard or empty. Loud: nothing
//     bounds the result set.
//
// Only served successes (2xx) count: a refused deep
// filter is evidence the validation works. Query
// parameter names are recorded (they are schema); query
// values are never recorded — only nesting depth,
// key counts and the wildcard shape. A verdict is a
// signal, never a finding: deep filters may be a
// legitimate advanced search, sorting may be over
// indexed fields, and a wildcard may be how the UI
// lists everything. Confirmation needs the operator to
// check the endpoint against the live query limits and
// the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated.
package searchfilter

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictEndpoint   = "searchfilter_endpoint"
	VerdictDeepFilter = "searchfilter_deep_filter"
	VerdictSort       = "searchfilter_sort_served"
	VerdictWildcard   = "searchfilter_wildcard"
)

// Thresholds: 3 levels of bracket nesting is a query
// builder accepting operator objects; 5 distinct filter
// keys in one request is a complex query by any measure.
const (
	deepNesting    = 3
	manyFilterKeys = 5
)

// searchTokens mark a path segment as search-shaped.
// Exact token match on "-" / "_" splits, never
// substring, so "research" does not match "search".
var searchTokens = map[string]bool{
	"search": true, "query": true, "filter": true,
	"lookup": true, "find": true,
}

// searchParams are query parameter names that carry a
// search term.
var searchParams = map[string]bool{
	"q": true, "search": true, "query": true, "keyword": true,
	"term": true,
}

// filterParams are query parameter names that carry a
// filter expression.
var filterParams = map[string]bool{
	"filter": true, "filters": true, "where": true,
}

// sortParams are query parameter names that carry a
// sort order.
var sortParams = map[string]bool{
	"sort": true, "sort_by": true, "sortby": true,
	"order_by": true, "orderby": true, "order": true,
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Entry is one search-shape signal for one (method,
// template) pair.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Param      string // parameter name, "" when none
	MaxDepth   int    // deepest bracket nesting seen
	MaxFilters int    // most distinct filter keys in one request
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictEndpoint:
		return fmt.Sprintf("search-shaped endpoint served; %s", seen)
	case VerdictDeepFilter:
		if e.MaxDepth > 0 {
			return fmt.Sprintf("filter nested %d levels deep, served 2xx; %s", e.MaxDepth, seen)
		}
		return fmt.Sprintf("%d distinct filter keys in one request, served 2xx; %s", e.MaxFilters, seen)
	case VerdictSort:
		return fmt.Sprintf("sort parameter %q served; %s", e.Param, seen)
	case VerdictWildcard:
		return fmt.Sprintf("wildcard or empty search term served; %s", seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// Analyze inventories search shapes in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, param string, depth, filters int, e models.Exchange) {
		param = foldParam(param)
		k := key{method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Param: param}
			byKey[k] = en
		}
		en.Hits++
		if depth > en.MaxDepth {
			en.MaxDepth = depth
			en.Param = param
		}
		if filters > en.MaxFilters {
			en.MaxFilters = filters
		}
		if param != "" && en.Param == "" {
			en.Param = param
		}
		if id := normalizeLabel(e.IdentityLabel); id != "" && !contains(en.Identities, id) {
			en.Identities = append(en.Identities, id)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		method := normalizeMethod(e.Method)
		if method != "GET" {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		q := parseQuery(u.RawQuery)
		if !isSearchShaped(u, q) {
			continue
		}
		template := templateOf(e.URL)
		add(method, template, VerdictEndpoint, "", 0, 0, e)
		depth, param := deepestFilter(q)
		n := distinctFilterKeys(q)
		if depth >= deepNesting || n >= manyFilterKeys {
			if depth < deepNesting {
				param = "filter"
				depth = 0
			}
			if n < manyFilterKeys {
				n = 0
			}
			add(method, template, VerdictDeepFilter, param, depth, n, e)
		}
		if param := firstParam(q, sortParams); param != "" {
			add(method, template, VerdictSort, param, 0, 0, e)
		}
		if isWildcardSearch(q) {
			add(method, template, VerdictWildcard, "", 0, 0, e)
		}
	}

	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins).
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

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// parseQuery splits a raw query on & and ; (both are
// separators in the wild; url.Values drops ;-pairs),
// percent-decoding names and values.
func parseQuery(raw string) url.Values {
	out := url.Values{}
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		decodedName, err := url.QueryUnescape(name)
		if err != nil {
			continue
		}
		decodedValue, err := url.QueryUnescape(value)
		if err != nil {
			continue
		}
		out[decodedName] = append(out[decodedName], decodedValue)
	}
	return out
}

// paramBase is the parameter name before any bracket or
// dot suffix: filter[a], sort[] and filter.name all
// judge by their base.
func paramBase(name string) string {
	if i := strings.IndexAny(name, "[."); i >= 0 {
		return name[:i]
	}
	return name
}

// foldParam renders a parameter name without leaking a
// token/ID-shaped bracket segment or control characters:
// filter[spec][gt] stays, filter[<token>][x] folds.
func foldParam(name string) string {
	if name == "" {
		return ""
	}
	var b strings.Builder
	rest := name
	for {
		i := strings.Index(rest, "[")
		if i < 0 {
			b.WriteString(stripControls(rest))
			break
		}
		b.WriteString(stripControls(rest[:i]))
		j := strings.Index(rest[i:], "]")
		if j < 0 {
			b.WriteString("[{redacted}]")
			break
		}
		inner := stripControls(rest[i+1 : i+j])
		if inner != "" {
			inner = models.FoldPathSegment(inner)
		}
		b.WriteString("[" + inner + "]")
		rest = rest[i+j+1:]
	}
	return b.String()
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s)
}

// isSearchShaped reports whether the request is a
// search: a search token in the path, or a search /
// filter / sort parameter in the query.
func isSearchShaped(u *url.URL, q url.Values) bool {
	for _, seg := range strings.Split(u.Path, "/") {
		for _, tok := range tokens(seg) {
			if searchTokens[tok] {
				return true
			}
		}
	}
	for name := range q {
		lower := strings.ToLower(paramBase(name))
		if searchParams[lower] || filterParams[lower] || sortParams[lower] {
			return true
		}
	}
	return false
}

// tokens splits a path segment into matchable tokens on
// non-alphanumerics and camelCase boundaries, lowercased,
// so searchUsers and search.json match while research
// and finder do not.
func tokens(segment string) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = append(out, strings.ToLower(segment[start:end]))
			start = -1
		}
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := segment[i-1]
		if c >= 'A' && c <= 'Z' &&
			(prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				prev >= 'A' && prev <= 'Z' && i+1 < len(segment) &&
					segment[i+1] >= 'a' && segment[i+1] <= 'z') {
			flush(i)
			start = i
		}
	}
	flush(len(segment))
	return out
}

// deepestFilter returns the deepest bracket nesting
// among filter parameters, and the parameter name it
// came from. Nesting counts "[" occurrences in the key:
// filter[a][b][c] is depth 3. (0, "") when no filter
// parameter is present.
func deepestFilter(q url.Values) (int, string) {
	best, bestName := 0, ""
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !filterParams[strings.ToLower(paramBase(name))] {
			continue
		}
		if d := strings.Count(name, "["); d > best {
			best, bestName = d, name
		}
	}
	return best, bestName
}

// distinctFilterKeys counts distinct filter parameter
// names (bracket keys included) in one request.
func distinctFilterKeys(q url.Values) int {
	seen := map[string]bool{}
	for name := range q {
		if filterParams[strings.ToLower(paramBase(name))] {
			seen[name] = true
		}
	}
	return len(seen)
}

// firstParam returns the first (alphabetically lowest)
// parameter name in names that is present, or "".
func firstParam(q url.Values, names map[string]bool) string {
	best := ""
	for name := range q {
		if names[strings.ToLower(paramBase(name))] && (best == "" || name < best) {
			best = name
		}
	}
	return best
}

// isWildcardSearch reports whether a search term is a
// lone wildcard or empty: "*", "%", or "". A term with
// any other character is a real search.
func isWildcardSearch(q url.Values) bool {
	for name := range q {
		if !searchParams[strings.ToLower(paramBase(name))] {
			continue
		}
		for _, raw := range q[name] {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || trimmed == "*" || trimmed == "%" {
				return true
			}
		}
	}
	return false
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a search endpoint.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControls(seg)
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

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}
