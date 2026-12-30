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
	"encoding/json"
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
	"lookup": true, "find": true, "fulltext": true,
	"autocomplete": true,
}

// searchParams are query parameter names that carry a
// search term.
var searchParams = map[string]bool{
	"q": true, "search": true, "query": true, "keyword": true,
	"keywords": true, "term": true, "search_term": true,
	"searchterm": true, "search_query": true,
	"search_text": true, "searchtext": true,
	// Hyphen and camelCase spellings of the same schema
	// (wave17B): search-term / searchQuery.
	"search-term": true, "search-query": true,
	"search-text": true, "searchquery": true,
	"$search": true, // OData spelling (2026-12-29)
}

// filterParams are query parameter names that carry a
// filter expression.
var filterParams = map[string]bool{
	"filter": true, "filters": true, "where": true,
	"$filter": true, // OData spelling (2026-12-29)
}

// sortParams are query parameter names that carry a
// sort order.
var sortParams = map[string]bool{
	"sort": true, "sort_by": true, "sortby": true,
	"order_by": true, "orderby": true, "order": true,
	"ordering": true, "sort_field": true,
	"sort_fields": true, "sorted_by": true,
	"sort-by": true, "order-by": true,
	"sort-field": true, "sort-fields": true,
	"sorted-by": true,
	"$orderby":  true, // OData spelling (2026-12-29)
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
// Identities and the parameter name are folded again here
// (wave 5C): Detail is a printing boundary, so even a
// hand-built entry cannot print a token-shaped identity
// or parameter segment.
func (e Entry) Detail() string {
	e = reviewCleanEntry(e)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictEndpoint:
		return fmt.Sprintf("search-shaped endpoint served; %s", seen)
	case VerdictDeepFilter:
		if e.MaxDepth >= deepNesting {
			return fmt.Sprintf("filter nested %d levels deep, served 2xx; %s", e.MaxDepth, seen)
		}
		if e.MaxFilters >= manyFilterKeys {
			return fmt.Sprintf("%d distinct filter keys in one request, served 2xx; %s", e.MaxFilters, seen)
		}
		return fmt.Sprintf("filter shape below the deep-filter threshold; no deep-filter claim; %s", seen)
	case VerdictSort:
		return fmt.Sprintf("sort parameter %q served; %s", foldParam(e.Param), seen)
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
		origin, method, template, verdict string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, param string, depth, filters int, e models.Exchange) {
		param = foldParam(param)
		k := key{reviewOriginKey(e.URL), method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Param: param}
			byKey[k] = en
		}
		en.Hits++
		// The reported parameter must not depend on
		// exchange order (wave17B): the deepest filter
		// wins, ties (and sort parameters, depth 0) keep
		// the lexicographically smallest spelling.
		if depth > en.MaxDepth {
			en.MaxDepth = depth
			en.Param = param
		} else if depth == en.MaxDepth && param != "" &&
			(en.Param == "" || param < en.Param) {
			en.Param = param
		}
		if filters > en.MaxFilters {
			en.MaxFilters = filters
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
		// Control/format characters in a recorded URL are
		// an evasion spelling, not a different request
		// (wave 5C): browsers strip tab/newline from URLs,
		// and url.Parse refuses DEL outright, so a served
		// search spelled sea\nrch or q=*<DEL> was invisible.
		rawURL := stripControls(e.URL)
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		q := parseQuery(u.RawQuery)
		if !isSearchShaped(u, q) {
			continue
		}
		template := templateOf(rawURL)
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
	return reviewLabel(label)
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	return reviewMethod(method)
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
		// Bounded extra passes on the NAME only, so a
		// double-encoded filter%255Ba%255D... still shows
		// its bracket nesting (some stacks decode twice);
		// values keep single decoding, so q=%252A stays
		// the literal term %2A, not a wildcard.
		for pass := 0; pass < 2; pass++ {
			again, err := url.QueryUnescape(decodedName)
			if err != nil || again == decodedName {
				break
			}
			decodedName = again
		}
		decodedValue, err := url.QueryUnescape(value)
		if err != nil {
			continue
		}
		// Fullwidth and padded name spellings are the
		// same parameter (wave17B, as wave 5C folded
		// fullwidth path segments): ｑ, filter［a］ and
		// " q " judge as q / filter[a].
		paramName := strings.TrimSpace(foldPathSpelling(stripControls(reviewFoldString(decodedName))))
		out[paramName] = append(out[paramName], decodedValue)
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
// token/ID-shaped segment or control characters:
// filter[spec][gt] and filter.spec.gt stay, while
// filter[<token>][x] and filter.<token>.x fold. Dot
// segments fold exactly like bracket segments — the
// first plain chunk is the matched base name (schema),
// every later chunk is a caller-chosen key.
func foldParam(name string) string {
	if name == "" {
		return ""
	}
	var b strings.Builder
	first := true
	rest := name
	for rest != "" {
		switch rest[0] {
		case '[':
			j := strings.Index(rest, "]")
			if j < 0 {
				b.WriteString("[{redacted}]")
				return b.String()
			}
			inner := stripControls(rest[1:j])
			if inner != "" && reviewContainsSecret(inner) {
				// A short provider key as a filter key
				// (filter[sk-…][b][c]) is credential
				// material, not schema (lane AL wave5).
				inner = "{redacted}"
			} else if inner != "" {
				inner = models.FoldPathSegment(inner)
			}
			b.WriteString("[" + inner + "]")
			rest = rest[j+1:]
		case '.':
			b.WriteString(".")
			rest = rest[1:]
		default:
			i := strings.IndexAny(rest, "[.")
			if i < 0 {
				i = len(rest)
			}
			chunk := stripControls(rest[:i])
			if chunk != "" && reviewContainsSecret(chunk) {
				chunk = "{redacted}"
			} else if chunk != "" && (!first ||
				models.FoldPathSegment(chunk) != chunk) {
				// Later chunks are caller-chosen keys;
				// the first chunk is schema only when it
				// is not token-shaped — a plain token
				// parameter name must not print either
				// (wave17B).
				chunk = models.FoldPathSegment(chunk)
			}
			b.WriteString(chunk)
			rest = rest[i:]
		}
		first = false
	}
	return b.String()
}

func isStrippedControl(r rune) bool {
	return r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 ||
		r >= 0x200b && r <= 0x200f || r == 0xfeff || r == 0x2060 ||
		r >= 0x2066 && r <= 0x2069 || r == 0x00ad ||
		r >= 0x202a && r <= 0x202e
}

func stripControls(s string) string {
	// Fast path: Analyze runs this over every recorded
	// URL (wave 5C), and almost none carry controls.
	if strings.IndexFunc(s, isStrippedControl) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isStrippedControl(r) {
			return -1
		}
		return r
	}, s)
}

// foldPathSpelling folds a path segment's fullwidth
// ASCII spelling to ASCII (wave 5C, as authasym's
// cleanPath does for spec paths), so /ｓｅａｒｃｈ is
// the /search route, not a second endpoint.
func foldPathSpelling(seg string) string {
	if strings.IndexFunc(seg, func(r rune) bool {
		return r >= '！' && r <= '～'
	}) < 0 {
		return seg
	}
	return strings.Map(func(r rune) rune {
		if r >= '！' && r <= '～' {
			return r - 0xFEE0
		}
		return r
	}, seg)
}

// isPathSeparator reports whether r separates path
// segments, including the unicode slash/backslash
// lookalikes some stacks normalise (wave 5C).
func isPathSeparator(r rune) bool {
	switch r {
	case '/', '\\', '／', '∕', '＼', '⧵':
		return true
	}
	return false
}

// isSearchShaped reports whether the request is a
// search: a search token in the path, or a search /
// filter / sort parameter in the query.
func isSearchShaped(u *url.URL, q url.Values) bool {
	for _, seg := range strings.FieldsFunc(u.Path, isPathSeparator) {
		seg = foldPathSpelling(stripControls(reviewFoldString(seg)))
		// The whole segment too: fulltext/autocomplete
		// are one token, not a camelCase split.
		if searchTokens[strings.ToLower(seg)] {
			return true
		}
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
		// Bracket, dot and JSON-value nesting ADD:
		// filter[a].b.c, filter.a[b][c] and
		// filter[a]={"b":{"c":1}} are all depth 3.
		// Dots inside brackets are one key, not nesting.
		// Only closed bracket groups count (wave 5C):
		// filter[a][b][c is a malformed key, not nesting
		// the server accepted as a structure.
		d := 0
		// Only a closed bracket group carrying a
		// non-empty key nests: filter[][][] and the
		// list-append shape filter[a][][] are not a
		// 3-level query builder, exactly as empty dot
		// segments do not nest (2026-12-28). A nested
		// group alone does not make its parent a key
		// either (filter[[a]] is one level).
		var bracketHasKey []bool
		runes := []rune(name)
		for i, r := range runes {
			switch r {
			case '[':
				bracketHasKey = append(bracketHasKey, false)
			case ']':
				if len(bracketHasKey) > 0 {
					if bracketHasKey[len(bracketHasKey)-1] {
						d++
					}
					bracketHasKey = bracketHasKey[:len(bracketHasKey)-1]
				}
			case '.':
				if len(bracketHasKey) > 0 {
					bracketHasKey[len(bracketHasKey)-1] = true
				} else if i+1 < len(runes) &&
					runes[i+1] != '.' && runes[i+1] != '[' &&
					runes[i+1] != ']' {
					// Only a dot introducing a
					// non-empty key segment nests:
					// filter... and filter[a].. are
					// malformed keys, not a 3-level
					// query builder (2026-12-28).
					d++
				}
			default:
				if len(bracketHasKey) > 0 {
					bracketHasKey[len(bracketHasKey)-1] = true
				}
			}
		}
		// Only the JSON shape is measured, never recorded.
		bestValue := 0
		for _, value := range q[name] {
			if jd := jsonDepth(value); jd > bestValue {
				bestValue = jd
			}
		}
		d += bestValue
		if d > best {
			best, bestName = d, name
		}
	}
	return best, bestName
}

// filterKeyPath canonicalises one filter parameter name
// to its logical key path (wave 5C): filter[a][b],
// filter.a.b and a JSON top-level key "a" spelled in a
// filter value are the same key, so one key spelled two
// ways counts once. A plain container name (filter,
// where) keeps its own identity, as before.
func filterKeyPath(name string) string {
	base := paramBase(name)
	rest := name[len(base):]
	var parts []string
	for rest != "" {
		switch rest[0] {
		case '[':
			j := strings.Index(rest, "]")
			if j < 0 {
				return name
			}
			parts = append(parts, rest[1:j])
			rest = rest[j+1:]
		case '.':
			rest = rest[1:]
			i := strings.IndexAny(rest, "[.")
			if i < 0 {
				i = len(rest)
			}
			parts = append(parts, rest[:i])
			rest = rest[i:]
		default:
			return name
		}
	}
	if len(parts) == 0 {
		return "name\x00" + strings.ToLower(base)
	}
	return "path\x00" + strings.Join(parts, "\x00")
}

// distinctFilterKeys counts distinct filter keys
// (bracket/dot paths and JSON top-level keys) in one
// request.
func distinctFilterKeys(q url.Values) int {
	seen := map[string]bool{}
	for name := range q {
		if !filterParams[strings.ToLower(paramBase(name))] {
			continue
		}
		// A JSON filter object carries its keys in the
		// value: filter={"a":1,...,"e":5} is five
		// distinct filter keys in one request. The
		// container name itself is not a sixth key.
		jsonKeys := 0
		for _, value := range q[name] {
			for _, k := range jsonTopKeys(value) {
				seen["path\x00"+k] = true
				jsonKeys++
			}
		}
		if jsonKeys == 0 {
			seen[filterKeyPath(name)] = true
		}
	}
	return len(seen)
}

// jsonTopKeys returns the top-level keys of a JSON
// object filter value (or the union over an array of
// objects), bounded like jsonDepth. Key names are
// schema, counted only, never recorded.
// trimJSONValue trims whitespace and a UTF-8 BOM
// (wave17B): a BOM-prefixed filter object is still the
// JSON filter the server parsed.
func trimJSONValue(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "\ufeff")
}

func jsonTopKeys(value string) []string {
	value = trimJSONValue(value)
	if len(value) == 0 || len(value) > 1<<20 ||
		value[0] != '{' && value[0] != '[' {
		return nil
	}
	var parsed any
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	addObj := func(m map[string]any) {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	switch v := parsed.(type) {
	case map[string]any:
		addObj(v)
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				addObj(m)
			}
		}
	}
	return out
}

// firstParam returns the first (alphabetically lowest)
// parameter name in names that is present, or "". A sort
// key nested inside a filter object (filter[order],
// filter.order — the LoopBack spelling, 2026-12-29 second
// pass) counts too: the caller still orders by a field.
func firstParam(q url.Values, names map[string]bool) string {
	best := ""
	for name := range q {
		matched := names[strings.ToLower(paramBase(name))]
		if !matched && filterParams[strings.ToLower(paramBase(name))] {
			for _, segment := range paramSegments(name) {
				if names[strings.ToLower(segment)] {
					matched = true
					break
				}
			}
			// The JSON spelling carries the sort key
			// inside the encoded filter object
			// (filter={"order":"price DESC"} —
			// 2026-12-29 third pass).
			if !matched {
				for _, value := range q[name] {
					for _, k := range jsonTopKeys(value) {
						if names[strings.ToLower(k)] {
							matched = true
							break
						}
					}
				}
			}
		}
		if matched && (best == "" || name < best) {
			best = name
		}
	}
	return best
}

// paramSegments returns the bracket/dot key segments after
// a parameter's base: filter[order] and filter.order both
// yield ["order"].
func paramSegments(name string) []string {
	rest := name[len(paramBase(name)):]
	var parts []string
	for rest != "" {
		switch rest[0] {
		case '[':
			j := strings.Index(rest, "]")
			if j < 0 {
				return parts
			}
			parts = append(parts, rest[1:j])
			rest = rest[j+1:]
		case '.':
			rest = rest[1:]
			i := strings.IndexAny(rest, "[.")
			if i < 0 {
				i = len(rest)
			}
			parts = append(parts, rest[:i])
			rest = rest[i:]
		default:
			return parts
		}
	}
	return parts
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
			trimmed := foldPathSpelling(stripControls(strings.TrimSpace(raw)))
			// Lone wildcard, empty, or a regex/SQL
			// match-all: none bounds the result set.
			// ** stays a real term, per the established
			// lone-wildcard rule. Wave 5C adds the
			// anchored, lazy, flag-prefixed and
			// character-class spellings of the same
			// match-all, plus SQL %% — a term that
			// merely contains one (widget.*) is still
			// a real search.
			switch trimmed {
			case "", "*", "%", "%%", "%_%",
				".*", ".+", ".*?", ".+?",
				"^.*", "^.+", ".*$", ".+$",
				"^.*$", "^.+$", "^.*?$", "^.+?$",
				"(?s).*", "(?s).+", "(?i).*", "(?i).+",
				"(.*)", "(.+)", "(?:.*)", "(?:.+)",
				"(?s:.*)", "(?s:.+)", `\A.*\z`, `\A.+\z`,
				`[\s\S]*`, `[\s\S]+`, "[^]*", "[^]+":
				return true
			}
		}
	}
	return false
}

// jsonDepth measures the object/array nesting of a
// JSON filter value, capped in size and depth so a
// hostile value stays cheap. 0 when not JSON.
func jsonDepth(value string) int {
	value = trimJSONValue(value)
	if len(value) == 0 || len(value) > 1<<20 ||
		value[0] != '{' && value[0] != '[' {
		return 0
	}
	var parsed any
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return 0
	}
	var depth func(v any, cap int) int
	depth = func(v any, cap int) int {
		if cap <= 0 {
			return 0
		}
		best := 0
		switch v := v.(type) {
		case map[string]any:
			for _, item := range v {
				if d := depth(item, cap-1); d > best {
					best = d
				}
			}
			return best + 1
		case []any:
			for _, item := range v {
				if d := depth(item, cap-1); d > best {
					best = d
				}
			}
			return best + 1
		}
		return 0
	}
	return depth(parsed, 64)
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a search endpoint.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(stripControls(rawURL))
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.FieldsFunc(parsed.Path, isPathSeparator) {
		seg = foldPathSpelling(stripControls(seg))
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
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, reviewSegment(seg))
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
