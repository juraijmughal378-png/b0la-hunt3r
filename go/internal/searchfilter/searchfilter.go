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
		if !contains(en.Identities, e.IdentityLabel) {
			en.Identities = append(en.Identities, e.IdentityLabel)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		if strings.ToUpper(e.Method) != "GET" {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		if !isSearchShaped(u) {
			continue
		}
		template := templateOf(e.URL)
		q := u.Query()
		add(strings.ToUpper(e.Method), template, VerdictEndpoint, "", 0, 0, e)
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
			add(strings.ToUpper(e.Method), template, VerdictDeepFilter, param, depth, n, e)
		}
		if param := firstParam(q, sortParams); param != "" {
			add(strings.ToUpper(e.Method), template, VerdictSort, param, 0, 0, e)
		}
		if isWildcardSearch(q) {
			add(strings.ToUpper(e.Method), template, VerdictWildcard, "", 0, 0, e)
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

// isSearchShaped reports whether the request is a
// search: a search token in the path, or a search /
// filter / sort parameter in the query.
func isSearchShaped(u *url.URL) bool {
	for _, seg := range strings.Split(u.Path, "/") {
		for _, tok := range tokens(seg) {
			if searchTokens[tok] {
				return true
			}
		}
	}
	q := u.Query()
	for name := range q {
		lower := strings.ToLower(name)
		if searchParams[lower] || filterParams[lower] || sortParams[lower] {
			return true
		}
		// filter[...] bracket keys count too.
		if i := strings.Index(lower, "["); i > 0 && filterParams[lower[:i]] {
			return true
		}
	}
	return false
}

// tokens splits a path segment into matchable tokens on
// "-" and "_", lowercased.
func tokens(segment string) []string {
	return strings.FieldsFunc(strings.ToLower(segment), func(r rune) bool {
		return r == '-' || r == '_'
	})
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
		base := name
		if i := strings.Index(name, "["); i > 0 {
			base = name[:i]
		}
		if !filterParams[strings.ToLower(base)] {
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
		base := name
		if i := strings.Index(name, "["); i > 0 {
			base = name[:i]
		}
		if filterParams[strings.ToLower(base)] {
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
		if names[strings.ToLower(name)] && (best == "" || name < best) {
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
		if !searchParams[strings.ToLower(name)] {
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
