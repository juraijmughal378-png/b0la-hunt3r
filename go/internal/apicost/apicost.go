// Package apicost is the OWASP API4 (Unrestricted
// Resource Consumption) surface inventory over recorded
// traffic: the requests whose cost the client, not the
// server, appears to choose.
//
// Five shapes are observable offline, each with a fixed,
// deterministic threshold (exported below so a verdict
// can always be re-derived by hand):
//
//   - large pagination: a limit-shaped parameter (limit,
//     page_size, per_page, count, top, first, take,
//     max_results and kin, in the query string, a JSON
//     body at any depth, or a form body) at or above
//     LargePageThreshold, or the -1 "everything" sentinel.
//   - unpaginated list: a 2xx response carrying a JSON
//     array (top level, or under data/items/results/…)
//     of at least LargeListThreshold elements while the
//     request carried no pagination parameter at all.
//   - expensive GraphQL: query text observable in a JSON
//     envelope (single or batch) or ?query= whose brace
//     nesting reaches GraphQLDepthThreshold or whose
//     alias count reaches GraphQLAliasThreshold. A
//     persisted-query envelope carries no text and is
//     honestly not judged.
//   - large response: a response body of at least
//     LargeResponseThreshold bytes.
//   - repeated expensive request: the same identity
//     sending the byte-identical method+URL+request body
//     at least RepeatThreshold times, each answer at
//     least ExpensiveResponseThreshold bytes — the
//     no-cache / no-rate-limit shape, as recorded.
//
// Entries group by (method, endpoint template, kind,
// parameter) and are judged by status: served 2xx is the
// loud shape, every attempt refused 4xx is consistent
// with a server-side cap, anything else is inconclusive.
// Unpaginated-list and repeated-expensive entries are
// served by construction.
//
// A verdict is a signal, never a finding. The recording
// shows one client being served one expensive answer; it
// cannot show server CPU, whether a cap exists above the
// observed value, whether the large answer was cached,
// compressed or streamed, or whether rate limiting would
// engage under load. models.Exchange records no headers
// and no timing, so cost itself is never measured here —
// only its client-chosen shape. Confirmation needs a
// live, authorised load-aware probe; the oracle — never
// this inventory — decides.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and values never
// recorded — an entry keeps the parameter name and
// numeric sizes/counts only, never a body, a query text
// or any other value that rode along.
package apicost

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Deterministic thresholds. A verdict names the threshold
// it crossed; changing one changes verdicts, so they are
// constants, not tunables.
const (
	LargePageThreshold         = 1000
	LargeListThreshold         = 100
	GraphQLDepthThreshold      = 10
	GraphQLAliasThreshold      = 20
	LargeResponseThreshold     = 1000000
	ExpensiveResponseThreshold = 100000
	RepeatThreshold            = 5
)

// Kinds of cost shape.
const (
	KindPaginationLimit = "pagination_limit"
	KindUnpaginatedList = "unpaginated_list"
	KindGraphQLDepth    = "graphql_depth"
	KindGraphQLAliases  = "graphql_aliases"
	KindLargeResponse   = "large_response"
	KindRepeatedRequest = "repeated_request"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictLargePageServed       = "large_page_served"
	VerdictUnpaginatedListServed = "unpaginated_list_served"
	VerdictExpensiveGraphQLServe = "expensive_graphql_served"
	VerdictLargeResponseServed   = "large_response_served"
	VerdictRepeatedExpensive     = "repeated_expensive_request"
	VerdictInconclusive          = "resource_cost_inconclusive"
	VerdictRefused               = "resource_cost_refused"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
	aliasRe   = regexp.MustCompile(`(?:^|[\s{,])[_A-Za-z][_0-9A-Za-z]*\s*:`)
)

// limitParams are normalised names whose numeric value
// sizes a page. Normalisation lowercases and drops
// "_", "-" and ".".
var limitParams = map[string]bool{
	"limit": true, "pagesize": true, "perpage": true,
	"count": true, "top": true, "first": true, "take": true,
	"maxresults": true, "maxitems": true, "numresults": true,
	"resultsperpage": true, "size": true, "rows": true,
	"batchsize": true, "fetchsize": true,
}

// paginationParams additionally mark that pagination was
// requested at all (page/offset/cursor carry no size).
var paginationParams = map[string]bool{
	"page": true, "offset": true, "cursor": true,
	"after": true, "before": true, "skip": true,
	"pagenumber": true, "pagetoken": true, "nexttoken": true,
	"continuationtoken": true, "start": true,
}

// listFields are object keys under which a list response
// conventionally rides.
var listFields = map[string]bool{
	"data": true, "items": true, "results": true,
	"records": true, "rows": true, "list": true,
	"entries": true, "content": true, "nodes": true,
	"edges": true, "hits": true, "values": true,
}

// Entry is one (method, endpoint template, kind,
// parameter) inventory row. MaxObserved is a number only:
// the largest page size, list length, GraphQL depth or
// alias count, response byte count, or repeat count seen
// in the group. No value of any other kind is recorded.
type Entry struct {
	Method      string
	Endpoint    string
	Verdict     string
	Kind        string
	Param       string // parameter/field name only; "" when none applies
	Identities  []string
	Hits        int
	Statuses    []int
	MaxObserved int64
}

// Detail explains the entry in one sentence. It is
// value-free: names and numbers only.
func (e Entry) Detail() string {
	where := fmt.Sprintf("%s %s", e.Method, e.Endpoint)
	if e.Param != "" {
		where += fmt.Sprintf(" parameter %q", e.Param)
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; values not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	fix := "fix if confirmed: cap page size and list length server-side, bound GraphQL depth/aliases/cost, paginate or stream large answers, and rate-limit expensive routes per identity"
	switch e.Verdict {
	case VerdictLargePageServed:
		return fmt.Sprintf("%s asked for a page of up to %d (threshold %d, or the -1 sentinel) and was served 2xx (%s) — signal only: a cap above the observed value may exist; %s",
			where, e.MaxObserved, LargePageThreshold, seen, fix)
	case VerdictUnpaginatedListServed:
		return fmt.Sprintf("%s returned a list of up to %d elements (threshold %d) with no pagination parameter in the request (%s) — signal only: the full set may be small or cached; %s",
			where, e.MaxObserved, LargeListThreshold, seen, fix)
	case VerdictExpensiveGraphQLServe:
		what := "brace depth"
		threshold := GraphQLDepthThreshold
		if e.Kind == KindGraphQLAliases {
			what, threshold = "alias count", GraphQLAliasThreshold
		}
		return fmt.Sprintf("%s carried GraphQL %s up to %d (threshold %d) and was served 2xx (%s) — signal only: depth/aliases proxy cost, resolvers decide it; %s",
			where, what, e.MaxObserved, threshold, seen, fix)
	case VerdictLargeResponseServed:
		return fmt.Sprintf("%s returned a response body of up to %d bytes (threshold %d) served 2xx (%s) — signal only: compression/caching/streaming are not recorded; %s",
			where, e.MaxObserved, LargeResponseThreshold, seen, fix)
	case VerdictRepeatedExpensive:
		return fmt.Sprintf("%s was sent byte-identically up to %d times by one identity, each answer at least %d bytes (%s) — signal only: caching and rate limits are not recorded; %s",
			where, e.MaxObserved, ExpensiveResponseThreshold, seen, fix)
	case VerdictRefused:
		return fmt.Sprintf("%s carried a costly shape (%s, max observed %d) and every recorded attempt was refused 4xx (%s) — consistent with a server-side cap",
			where, e.Kind, e.MaxObserved, seen)
	default:
		return fmt.Sprintf("%s carried a costly shape (%s, max observed %d) with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone",
			where, e.Kind, e.MaxObserved, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, strconv.Itoa(s))
	}
	return strings.Join(parts, ", ")
}

// observation is one costly shape in one exchange.
type observation struct {
	kind     string
	param    string
	observed int64
	servedBy bool // verdict is served by construction
}

// Analyze inventories costly request/response shapes in
// the recordings, loudest verdict first, then method,
// endpoint, kind and parameter.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[string]*agg{}
	record := func(method, endpoint string, ob observation, identity string, status int) {
		key := method + "\x00" + endpoint + "\x00" + ob.kind + "\x00" + ob.param
		a, ok := groups[key]
		if !ok {
			a = &agg{entry: Entry{Method: method, Endpoint: endpoint, Kind: ob.kind, Param: ob.param},
				identities: map[string]bool{}, statuses: map[int]bool{}}
			groups[key] = a
		}
		a.entry.Hits++
		a.identities[identity] = true
		a.statuses[status] = true
		if ob.observed > a.entry.MaxObserved {
			a.entry.MaxObserved = ob.observed
		}
		if ob.servedBy || (status >= 200 && status < 300) {
			a.served = true
		}
	}

	// Repeated-identical pass state: hash of identity,
	// method, URL and request body. The hash is internal
	// only; nothing derived from a body is reported.
	type repeat struct {
		method, endpoint, identity string
		count                      int
		statuses                   map[int]bool
	}
	repeats := map[string]*repeat{}

	for _, ex := range exchanges {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		endpoint := endpointTemplate(ex.URL)
		for _, ob := range observe(ex) {
			record(method, endpoint, ob, ex.IdentityLabel, ex.Status)
		}
		if len(ex.ResponseBody) >= ExpensiveResponseThreshold &&
			ex.Status >= 200 && ex.Status < 300 {
			sum := sha256.Sum256([]byte(ex.IdentityLabel + "\x00" + method + "\x00" + ex.URL + "\x00" + ex.RequestBody))
			key := hex.EncodeToString(sum[:])
			r, ok := repeats[key]
			if !ok {
				r = &repeat{method: method, endpoint: endpoint, identity: ex.IdentityLabel, statuses: map[int]bool{}}
				repeats[key] = r
			}
			r.count++
			r.statuses[ex.Status] = true
		}
	}
	for _, r := range repeats {
		if r.count < RepeatThreshold {
			continue
		}
		// One synthetic record carrying the full count:
		// Hits counts groups here, MaxObserved the repeats.
		for status := range r.statuses {
			record(r.method, r.endpoint,
				observation{kind: KindRepeatedRequest, observed: int64(r.count), servedBy: true},
				r.identity, status)
			break // statuses beyond the first add nothing new
		}
		// Restore the remaining statuses on the group.
		key := r.method + "\x00" + r.endpoint + "\x00" + KindRepeatedRequest + "\x00"
		if a := groups[key]; a != nil {
			for status := range r.statuses {
				a.statuses[status] = true
			}
		}
	}

	out := []Entry{}
	for _, a := range groups {
		e := a.entry
		e.Identities = sortedKeys(a.identities)
		e.Statuses = sortedStatuses(a.statuses)
		switch {
		case a.served:
			e.Verdict = servedVerdict(e.Kind)
		case onlyRefused(e.Statuses):
			e.Verdict = VerdictRefused
		default:
			e.Verdict = VerdictInconclusive
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Param < out[j].Param
	})
	return out
}

func servedVerdict(kind string) string {
	switch kind {
	case KindPaginationLimit:
		return VerdictLargePageServed
	case KindUnpaginatedList:
		return VerdictUnpaginatedListServed
	case KindGraphQLDepth, KindGraphQLAliases:
		return VerdictExpensiveGraphQLServe
	case KindLargeResponse:
		return VerdictLargeResponseServed
	default:
		return VerdictRepeatedExpensive
	}
}

func rank(verdict string) int {
	switch verdict {
	case VerdictLargePageServed:
		return 0
	case VerdictUnpaginatedListServed:
		return 1
	case VerdictExpensiveGraphQLServe:
		return 2
	case VerdictLargeResponseServed:
		return 3
	case VerdictRepeatedExpensive:
		return 4
	case VerdictInconclusive:
		return 5
	default:
		return 6
	}
}

func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, s := range statuses {
		if s < 400 || s >= 500 {
			return false
		}
	}
	return true
}

// observe extracts every costly shape in one exchange.
func observe(ex models.Exchange) []observation {
	var out []observation
	params := requestParams(ex)
	paginated := false
	for _, p := range params {
		norm := normalise(p.name)
		if limitParams[norm] || paginationParams[norm] {
			paginated = true
		}
		if !limitParams[norm] {
			continue
		}
		if n, ok := parseCount(p.value); ok && (n >= LargePageThreshold || n == -1) {
			out = append(out, observation{kind: KindPaginationLimit, param: p.name, observed: n})
		}
	}
	if ex.Status >= 200 && ex.Status < 300 {
		if !paginated {
			if n, field, ok := listLength(ex.ResponseBody); ok && n >= LargeListThreshold {
				out = append(out, observation{kind: KindUnpaginatedList, param: field, observed: int64(n), servedBy: true})
			}
		}
		if len(ex.ResponseBody) >= LargeResponseThreshold {
			out = append(out, observation{kind: KindLargeResponse, observed: int64(len(ex.ResponseBody)), servedBy: true})
		}
	} else if len(ex.ResponseBody) >= LargeResponseThreshold {
		out = append(out, observation{kind: KindLargeResponse, observed: int64(len(ex.ResponseBody))})
	}
	for _, query := range graphqlQueries(ex) {
		if d := braceDepth(query); d >= GraphQLDepthThreshold {
			out = append(out, observation{kind: KindGraphQLDepth, observed: int64(d)})
		}
		if a := aliasCount(query); a >= GraphQLAliasThreshold {
			out = append(out, observation{kind: KindGraphQLAliases, observed: int64(a)})
		}
	}
	return out
}

type param struct{ name, value string }

// requestParams reads query parameters plus body fields:
// JSON fields at any depth (scalar values rendered) and
// form fields. Names are kept; values are read only to
// size a page and never recorded.
func requestParams(ex models.Exchange) []param {
	var out []param
	if parsed, err := url.Parse(ex.URL); err == nil {
		for name, values := range parsed.Query() {
			for _, v := range values {
				out = append(out, param{name, v})
			}
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if body == "" {
		return out
	}
	if body[0] == '{' || body[0] == '[' {
		if parsed, err := jsonx.Parse([]byte(body)); err == nil {
			collectJSONParams(parsed, 0, &out)
		}
		return out
	}
	if values, err := url.ParseQuery(body); err == nil {
		for name, vs := range values {
			for _, v := range vs {
				out = append(out, param{name, v})
			}
		}
	}
	return out
}

func collectJSONParams(value any, depth int, out *[]param) {
	if depth > 64 {
		return
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			child := v.Values[key]
			switch c := child.(type) {
			case json.Number:
				*out = append(*out, param{key, c.String()})
			case string:
				*out = append(*out, param{key, c})
			}
			collectJSONParams(child, depth+1, out)
		}
	case []any:
		for _, item := range v {
			collectJSONParams(item, depth+1, out)
		}
	}
}

// listLength returns the longest conventional list in a
// JSON response: a top-level array (field "") or an
// array under a list field, one level deep.
func listLength(body string) (int, string, bool) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return 0, "", false
	}
	parsed, err := jsonx.Parse([]byte(trimmed))
	if err != nil {
		return 0, "", false
	}
	switch v := parsed.(type) {
	case []any:
		return len(v), "", true
	case *jsonx.Object:
		best, field := 0, ""
		for _, key := range v.Keys {
			if !listFields[strings.ToLower(key)] {
				continue
			}
			if arr, ok := v.Values[key].([]any); ok && len(arr) > best {
				best, field = len(arr), key
			}
		}
		return best, field, best > 0
	}
	return 0, "", false
}

// graphqlQueries extracts observable GraphQL query text:
// a JSON envelope's "query" (single or batch array) or
// the ?query= parameter. Persisted envelopes yield none.
func graphqlQueries(ex models.Exchange) []string {
	var out []string
	body := strings.TrimSpace(ex.RequestBody)
	if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		var single struct {
			Query string `json:"query"`
		}
		var batch []struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(body), &batch); err == nil {
			for _, e := range batch {
				if e.Query != "" {
					out = append(out, e.Query)
				}
			}
		} else if err := json.Unmarshal([]byte(body), &single); err == nil && single.Query != "" {
			out = append(out, single.Query)
		}
	}
	if parsed, err := url.Parse(ex.URL); err == nil {
		if q := parsed.Query().Get("query"); q != "" {
			out = append(out, q)
		}
	}
	return out
}

// stripGraphQLNoise removes string literals and comments
// so braces/colons inside them are not counted.
func stripGraphQLNoise(query string) string {
	var b strings.Builder
	for i := 0; i < len(query); i++ {
		switch query[i] {
		case '"':
			if strings.HasPrefix(query[i:], `"""`) {
				end := strings.Index(query[i+3:], `"""`)
				if end < 0 {
					return b.String()
				}
				i += 3 + end + 2
			} else {
				for i++; i < len(query) && query[i] != '"'; i++ {
					if query[i] == '\\' {
						i++
					}
				}
			}
			b.WriteByte(' ')
		case '#':
			for i < len(query) && query[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		default:
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func braceDepth(query string) int {
	depth, max := 0, 0
	for _, r := range stripGraphQLNoise(query) {
		switch r {
		case '{':
			depth++
			if depth > max {
				max = depth
			}
		case '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return max
}

func aliasCount(query string) int {
	return len(aliasRe.FindAllString(stripGraphQLNoise(query), -1))
}

func parseCount(value string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		// A float spelling of an integer (1000.0) still sizes a page.
		f, ferr := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if ferr != nil || math.IsNaN(f) {
			return 0, false
		}
		// Clamp instead of converting out of range: an
		// unclamped int64(1e30) wraps negative and the
		// enormous page size would be missed.
		switch {
		case f >= float64(math.MaxInt64):
			n = math.MaxInt64
		case f <= float64(math.MinInt64):
			n = math.MinInt64
		default:
			n = int64(f)
		}
	}
	return n, true
}

func normalise(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}; query,
// fragment and userinfo are stripped.
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host) + endpoint
	}
	return endpoint
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}
