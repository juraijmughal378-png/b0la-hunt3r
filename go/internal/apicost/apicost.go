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
//     body at any depth, a form body, or a GraphQL
//     connection argument bound by literal, variable or
//     variable default) at or above LargePageThreshold,
//     or the -1 "everything" sentinel.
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
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	// Stripe/GitHub cursor spellings (2026-12-28);
	// normalisation strips the underscores.
	"startingafter": true, "endingbefore": true,
	"nextcursor": true, "prevcursor": true,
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
	// Scrub even hand-built entries and never claim a
	// shape the entry's own counts/statuses refute
	// (review 2026-12-26).
	method := normalizeMethod(e.Method)
	endpoint := e.Endpoint
	if strings.Contains(endpoint, "://") || strings.HasPrefix(endpoint, "/") {
		endpoint = endpointTemplate(endpoint)
	} else {
		endpoint = endpointTemplate("/" + endpoint)
	}
	where := fmt.Sprintf("%s %s", method, endpoint)
	if e.Param != "" {
		param := displayParam(e.Param)
		if reviewSecretShaped(param) || reviewCredentialPair(param) {
			param = "{redacted}"
		}
		where += fmt.Sprintf(" parameter %q", param)
	}
	identities := make([]string, len(e.Identities))
	for i, id := range e.Identities {
		identities[i] = normalizeLabel(id)
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	statuses := dedupeInts(e.Statuses)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; values not recorded",
		hits, strings.Join(dedupeStrings(identities), ", "), joinStatuses(statuses))
	served := false
	for _, s := range statuses {
		if s >= 200 && s < 300 {
			served = true
		}
	}
	below := false
	switch e.Verdict {
	case VerdictLargePageServed:
		below = !served || e.MaxObserved < LargePageThreshold && e.MaxObserved != -1
	case VerdictUnpaginatedListServed:
		below = !served || e.MaxObserved < LargeListThreshold
	case VerdictExpensiveGraphQLServe:
		threshold := int64(GraphQLDepthThreshold)
		if e.Kind == KindGraphQLAliases {
			threshold = GraphQLAliasThreshold
		}
		below = !served || e.MaxObserved < threshold
	case VerdictLargeResponseServed:
		below = !served || e.MaxObserved < LargeResponseThreshold
	case VerdictRepeatedExpensive:
		below = e.MaxObserved < RepeatThreshold
	case VerdictRefused:
		below = !onlyRefused(statuses)
	}
	if below {
		return fmt.Sprintf("%s carried a costly shape (%s, max observed %d) below its verdict threshold or without the recorded statuses to judge it (%s) — cannot be judged from the recording alone",
			where, e.Kind, e.MaxObserved, seen)
	}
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

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and
// blanking controls, so padded spellings aggregate and
// no label can inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return foldExtraLetter(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	// Secret/email/comma/credential-pair labels redact
	// with a hash so distinct labels stay distinct
	// (review 2026-12-26).
	at := strings.LastIndex(label, "@")
	if reviewSecretShaped(label) || reviewCredentialPair(label) ||
		strings.ContainsAny(label, ",;") || at > 0 && at < len(label)-1 ||
		models.IsTokenPathSegment(label) {
		h := fnv.New32a()
		_, _ = h.Write([]byte(label))
		return fmt.Sprintf("{redacted}~%08x", h.Sum32())
	}
	if runes := []rune(label); len(runes) > 128 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(label))
		return fmt.Sprintf("%s~%08x", string(runes[:128]), h.Sum32())
	}
	return label
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return foldExtraLetter(r)
	}, method)
	method = strings.ToUpper(method)
	if reviewSecretShaped(method) || len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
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
		// servedMax is the largest observation actually
		// served 2xx: a refused larger attempt beside a
		// served smaller one evidences a cap, and the
		// served verdict must not claim the refused
		// maximum was served (2026-12-28).
		servedMax    int64
		hasServedMax bool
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
		if identity != "" {
			a.identities[identity] = true
		}
		a.statuses[status] = true
		if ob.observed > a.entry.MaxObserved {
			a.entry.MaxObserved = ob.observed
		}
		if ob.servedBy || (status >= 200 && status < 300) {
			a.served = true
			if !a.hasServedMax || ob.observed > a.servedMax {
				a.servedMax, a.hasServedMax = ob.observed, true
			}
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
		method := normalizeMethod(ex.Method)
		identity := normalizeLabel(ex.IdentityLabel)
		endpoint := endpointTemplate(ex.URL)
		for _, ob := range observe(ex) {
			record(method, endpoint, ob, identity, ex.Status)
		}
		if len(ex.ResponseBody) >= ExpensiveResponseThreshold &&
			ex.Status >= 200 && ex.Status < 300 {
			sum := sha256.Sum256([]byte(identity + "\x00" + method + "\x00" + ex.URL + "\x00" + ex.RequestBody))
			key := hex.EncodeToString(sum[:])
			r, ok := repeats[key]
			if !ok {
				r = &repeat{method: method, endpoint: endpoint, identity: identity, statuses: map[int]bool{}}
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
		if a.served && a.hasServedMax {
			e.MaxObserved = a.servedMax
		}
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
		for _, cand := range paramCandidates(p.name) {
			norm := normalise(cand)
			if (limitParams[norm] || paginationParams[norm]) &&
				meaningfulPagination(norm, p.value) {
				paginated = true
			}
			if !limitParams[norm] {
				continue
			}
			if n, ok := parseCount(p.value); ok && (n >= LargePageThreshold || n == -1) {
				out = append(out, observation{kind: KindPaginationLimit, param: displayParam(cand), observed: n})
			}
			break // one limit candidate per parameter
		}
	}
	// GraphQL-over-HTTP answers validation failures 200
	// with errors and no data: nothing executed, so the
	// query's depth/aliases were not served (2026-12-28).
	// A 4xx errors body keeps its observation — that is
	// refusal evidence, judged below.
	graphqlRejected := ex.Status >= 200 && ex.Status < 300 &&
		graphqlErrorsOnly(ex.ResponseBody)
	queries := graphqlOperations(ex)
	if graphqlRejected {
		queries = nil
	} else if ex.Status >= 200 && ex.Status < 300 {
		// A partial batch: an operation rejected in its
		// response slot (errors, no data) executed
		// nothing and must not pool its depth/aliases
		// into the served verdict (2026-12-28, amplify's
		// rule). The mask applies only when response
		// slots line up one-to-one with the batch
		// operations; anything else is judged as recorded.
		body := strings.TrimSpace(strings.TrimPrefix(
			strings.TrimSpace(ex.RequestBody), "\ufeff"))
		if strings.HasPrefix(body, "[") {
			if mask := graphqlErrorsOnlyMask(ex.ResponseBody); len(mask) == len(queries) {
				kept := queries[:0]
				for i, q := range queries {
					if !mask[i] {
						kept = append(kept, q)
					}
				}
				queries = kept
			}
		}
	}
	for _, query := range queries {
		if d := braceDepth(query.text); d >= GraphQLDepthThreshold {
			out = append(out, observation{kind: KindGraphQLDepth, observed: int64(d)})
		}
		if a := aliasCount(query.text); a >= GraphQLAliasThreshold {
			out = append(out, observation{kind: KindGraphQLAliases, observed: int64(a)})
		}
		// A connection argument sizes the page exactly
		// like a limit parameter (users(first: 100000),
		// first: $n bound from variables or a variable
		// default); a small argument is pagination
		// requested (2026-12-30 lane AV).
		for _, arg := range graphqlPageArgs(query) {
			if arg.value > 0 || arg.value == -1 {
				paginated = true
			}
			if arg.value >= LargePageThreshold || arg.value == -1 {
				out = append(out, observation{
					kind: KindPaginationLimit, param: arg.param,
					observed: arg.value})
			}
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
	// One exchange contributes at most one hit per
	// (kind, parameter): duplicate limit spellings in a
	// single request are one costly request, judged by
	// the largest value.
	deduped := out[:0]
	seen := map[string]int{}
	for _, ob := range out {
		key := ob.kind + "\x00" + ob.param
		if i, ok := seen[key]; ok {
			if ob.observed > deduped[i].observed {
				deduped[i].observed = ob.observed
			}
			deduped[i].servedBy = deduped[i].servedBy || ob.servedBy
			continue
		}
		seen[key] = len(deduped)
		deduped = append(deduped, ob)
	}
	return deduped
}

type param struct{ name, value string }

// requestParams reads query parameters plus body fields:
// JSON fields at any depth (scalar values rendered) and
// form fields. Names are kept; values are read only to
// size a page and never recorded.
func requestParams(ex models.Exchange) []param {
	var out []param
	// WHATWG URL parsing strips ASCII tab/newline anywhere,
	// so a recorded lim<TAB>it=5000 reached the server as
	// limit=5000 (endpointTemplate already folds this way).
	if parsed, err := url.Parse(wsStripReplacer.Replace(ex.URL)); err == nil {
		// Some stacks also split pairs on ';'.
		if values, err := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); err == nil {
			for name, values := range values {
				for _, v := range values {
					out = append(out, param{name, v})
				}
			}
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ex.RequestBody), "\ufeff"))
	if body == "" {
		return out
	}
	if body[0] == '{' || body[0] == '[' {
		// Duplicate keys judged worst-first: parsers
		// disagree on first vs last, so every occurrence
		// of a limit field is read.
		if root, err := parseDupJSON(body); err == nil {
			collectDupParams(root, 0, &out)
		}
		return out
	}
	if values, err := url.ParseQuery(strings.ReplaceAll(body, ";", "&")); err == nil {
		for name, vs := range values {
			for _, v := range vs {
				out = append(out, param{name, v})
			}
		}
	}
	return out
}

// dupNode is a duplicate-preserving JSON tree: object
// keys keep every occurrence in document order.
type dupNode struct {
	kind   byte // 'o' object, 'a' array, 's' string/number scalar, 'x' other
	keys   []string
	vals   []*dupNode
	arr    []*dupNode
	scalar string
}

func parseDupJSON(body string) (*dupNode, error) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	root, err := parseDupValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("extra data after JSON value")
	}
	if tok, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("extra data after JSON value: %v", tok)
	}
	return root, nil
}

func parseDupValue(dec *json.Decoder, depth int) (*dupNode, error) {
	if depth > 1000 {
		return nil, fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			node := &dupNode{kind: 'o'}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := keyTok.(string)
				val, err := parseDupValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				node.keys = append(node.keys, key)
				node.vals = append(node.vals, val)
			}
			_, err := dec.Token()
			return node, err
		case '[':
			node := &dupNode{kind: 'a'}
			for dec.More() {
				val, err := parseDupValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				node.arr = append(node.arr, val)
			}
			_, err := dec.Token()
			return node, err
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	case string:
		return &dupNode{kind: 's', scalar: t}, nil
	case json.Number:
		return &dupNode{kind: 's', scalar: t.String()}, nil
	case bool:
		return &dupNode{kind: 'x', scalar: strconv.FormatBool(t)}, nil
	default: // null
		return &dupNode{kind: 'x', scalar: "null"}, nil
	}
}

func collectDupParams(node *dupNode, depth int, out *[]param) {
	if node == nil || depth > 64 {
		return
	}
	switch node.kind {
	case 'o':
		for i, key := range node.keys {
			child := node.vals[i]
			if child.kind == 's' {
				*out = append(*out, param{key, child.scalar})
			}
			if child.kind == 'a' {
				// {"limit":[5000]} sizes a page under
				// the same name as the scalar spelling.
				for _, item := range child.arr {
					if item.kind == 's' {
						*out = append(*out, param{key, item.scalar})
					}
				}
			}
			collectDupParams(child, depth+1, out)
		}
	case 'a':
		for _, item := range node.arr {
			collectDupParams(item, depth+1, out)
		}
	}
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
// array under a list field, searching through wrapper
// objects (data.items, data.data) and judging duplicate
// keys worst-first.
func listLength(body string) (int, string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return 0, "", false
	}
	root, err := parseDupJSON(trimmed)
	if err != nil {
		return 0, "", false
	}
	if root.kind == 'a' {
		return len(root.arr), "", true
	}
	if root.kind != 'o' {
		return 0, "", false
	}
	best, field := 0, ""
	var walk func(node *dupNode, depth int)
	walk = func(node *dupNode, depth int) {
		if node == nil || node.kind != 'o' || depth > 4 {
			return
		}
		for i, key := range node.keys {
			child := node.vals[i]
			if listFields[strings.ToLower(key)] && child.kind == 'a' &&
				len(child.arr) > best {
				best, field = len(child.arr), key
			}
			if child.kind == 'o' {
				walk(child, depth+1)
			}
		}
	}
	walk(root, 0)
	return best, field, best > 0
}

// graphqlOperation is one observable GraphQL document
// with the variable values its envelope bound (duplicate
// keys all kept, judged worst-first like duplicate limit
// fields).
type graphqlOperation struct {
	text      string
	variables map[string][]string
}

// graphqlOperations extracts observable GraphQL documents:
// a JSON envelope's "query" (single or batch array,
// duplicate keys all read) paired with its sibling
// "variables", a raw GraphQL body (application/graphql,
// shorthand included), a form body's query/variables
// fields, or the ?query=&variables= parameters. The Apollo
// upload wrapper is read too: an "operations" field
// (urlencoded, multipart form-data, or a JSON-in-JSON
// string) carrying the envelope or batch itself,
// duplicates all read so a benign first value cannot hide
// a deep later one (2026-12-29c, amplify's rule).
// Persisted envelopes yield none.
func graphqlOperations(ex models.Exchange) []graphqlOperation {
	var out []graphqlOperation
	// collectEnvelope reads documents from one envelope
	// node (object, or batch array of objects), unwrapping
	// a nested operations value a bounded number of times
	// so crafted JSON-in-JSON cannot nest without limit.
	var collectEnvelope func(node *dupNode, depth int)
	collectEnvelope = func(node *dupNode, depth int) {
		if node == nil || depth > 3 {
			return
		}
		switch node.kind {
		case 'a':
			for _, item := range node.arr {
				collectEnvelope(item, depth)
			}
		case 'o':
			var texts []string
			variables := map[string][]string{}
			for i, key := range node.keys {
				child := node.vals[i]
				switch {
				case strings.EqualFold(key, "query") &&
					child.kind == 's' && child.scalar != "":
					// Struct-decoding servers accept
					// "Query" beside "query" (amplify's
					// rule); the capitalised spelling
					// must not hide the document
					// (2026-12-29).
					texts = append(texts, child.scalar)
				case strings.EqualFold(key, "variables"):
					collectVariables(child, variables)
				case strings.EqualFold(key, "operations"):
					if child.kind == 's' {
						if inner, err := parseDupJSON(
							strings.TrimSpace(child.scalar)); err == nil {
							collectEnvelope(inner, depth+1)
						}
					} else {
						collectEnvelope(child, depth+1)
					}
				}
			}
			for _, text := range texts {
				out = append(out, graphqlOperation{text, variables})
			}
		}
	}
	collectOperations := func(values []string) {
		seen := map[string]bool{}
		for _, value := range values {
			value = strings.TrimSpace(value)
			if seen[value] || len(seen) >= 64 {
				continue
			}
			seen[value] = true
			if root, err := parseDupJSON(value); err == nil {
				collectEnvelope(root, 1)
			}
		}
	}
	appendForm := func(values url.Values) {
		variables := map[string][]string{}
		for _, raw := range fieldValues(values, "variables") {
			if root, err := parseDupJSON(
				strings.TrimSpace(raw)); err == nil {
				collectVariables(root, variables)
			}
		}
		for _, text := range queryFieldValues(values) {
			out = append(out, graphqlOperation{text, variables})
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ex.RequestBody), "\ufeff"))
	if isRawGraphQL(body) {
		out = append(out, graphqlOperation{text: body})
	} else if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		if root, err := parseDupJSON(body); err == nil {
			collectEnvelope(root, 0)
		}
	} else if operations := multipartOperations(body); len(operations) > 0 {
		collectOperations(operations)
	} else if strings.Contains(body, "=") {
		if values, err := url.ParseQuery(strings.ReplaceAll(body, ";", "&")); err == nil {
			appendForm(values)
			collectOperations(fieldValues(values, "operations"))
		}
	}
	if parsed, err := url.Parse(wsStripReplacer.Replace(ex.URL)); err == nil {
		if values, err := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); err == nil {
			appendForm(values)
		}
	}
	return out
}

// graphqlQueries is the document texts alone, for
// callers that do not judge variable bindings.
func graphqlQueries(ex models.Exchange) []string {
	var out []string
	for _, op := range graphqlOperations(ex) {
		out = append(out, op.text)
	}
	return out
}

// collectVariables reads scalar variable bindings from a
// variables object (or a JSON string carrying one);
// duplicate keys keep every value.
func collectVariables(node *dupNode, out map[string][]string) {
	if node == nil {
		return
	}
	if node.kind == 's' {
		if inner, err := parseDupJSON(
			strings.TrimSpace(node.scalar)); err == nil {
			collectVariables(inner, out)
		}
		return
	}
	if node.kind != 'o' {
		return
	}
	for i, key := range node.keys {
		child := node.vals[i]
		if child.kind == 's' {
			out[key] = append(out[key], child.scalar)
		}
		if child.kind == 'a' {
			for _, item := range child.arr {
				if item.kind == 's' {
					out[key] = append(out[key], item.scalar)
				}
			}
		}
	}
}

type graphqlPageArg struct {
	param string
	value int64
}

var graphqlVarDefaultRe = regexp.MustCompile(
	`\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[\[\]A-Za-z0-9_!]+\s*=\s*(-?\d+)`)

// graphqlPageArgs reads page-size arguments from the
// executed document: a limit-shaped argument name inside
// argument parentheses (input objects included) bound to
// an integer literal, a variable from the envelope, or a
// variable default. Strings, comments, skipped fields and
// unspread fragments are already excised by
// executedGraphQL, so a spelling inside them sizes
// nothing (2026-12-30 lane AV).
func graphqlPageArgs(op graphqlOperation) []graphqlPageArg {
	s := executedGraphQL(op.text)
	defaults := map[string]string{}
	for _, m := range graphqlVarDefaultRe.FindAllStringSubmatch(s, -1) {
		if _, ok := defaults[m[1]]; !ok {
			defaults[m[1]] = m[2]
		}
	}
	var out []graphqlPageArg
	paren := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '(':
			paren++
		case s[i] == ')':
			if paren > 0 {
				paren--
			}
		case paren > 0 && isGraphQLNameStart(s[i]):
			j := i
			for j < len(s) && isGraphQLName(s[j]) {
				j++
			}
			name := s[i:j]
			k := j
			for k < len(s) && isGraphQLSpace(s[k]) {
				k++
			}
			// A variable definition ($first: Int) is
			// not an argument; the $ before the name
			// tells them apart.
			prev := i - 1
			for prev >= 0 && isGraphQLSpace(s[prev]) {
				prev--
			}
			if k < len(s) && s[k] == ':' &&
				(prev < 0 || s[prev] != '$') &&
				limitParams[normalise(name)] {
				v := k + 1
				for v < len(s) && isGraphQLSpace(s[v]) {
					v++
				}
				var values []string
				if v < len(s) && s[v] == '$' {
					w := v + 1
					for w < len(s) && isGraphQLName(s[w]) {
						w++
					}
					varName := s[v+1 : w]
					values = op.variables[varName]
					if len(values) == 0 {
						if d, ok := defaults[varName]; ok {
							values = []string{d}
						}
					}
				} else {
					w := v
					for w < len(s) && (isGraphQLName(s[w]) ||
						s[w] == '-' || s[w] == '+' || s[w] == '.') {
						w++
					}
					if w > v {
						values = []string{s[v:w]}
					}
				}
				for _, raw := range values {
					if n, ok := parseCount(raw); ok {
						out = append(out, graphqlPageArg{
							displayParam(name), n})
					}
				}
			}
			i = j - 1
		}
	}
	return out
}

func isGraphQLNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// fieldValues collects a form parameter under any casing
// of its name, exact key first and the remaining
// spellings sorted so the result is deterministic.
func fieldValues(values url.Values, name string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != name && strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, key := range append([]string{name}, keys...) {
		out = append(out, values[key]...)
	}
	return out
}

var multipartNameRe = regexp.MustCompile(
	`(?i)content-disposition:\s*form-data;[^\r\n]*?name=(?:"([^"]+)"|'([^']+)'|([^\s;]+))`)

// multipartOperations returns every form-data
// "operations" field value from a multipart body, each
// bounded by the next boundary: duplicates are variants
// judged worst-first by the caller, never first-wins.
func multipartOperations(body string) []string {
	if !strings.HasPrefix(strings.TrimSpace(body), "--") {
		return nil
	}
	var values []string
	for _, loc := range multipartNameRe.FindAllStringSubmatchIndex(body, 1024) {
		name := ""
		for _, pair := range [][2]int{{loc[2], loc[3]}, {loc[4], loc[5]}, {loc[6], loc[7]}} {
			if pair[0] >= 0 {
				name = body[pair[0]:pair[1]]
				break
			}
		}
		if !strings.EqualFold(name, "operations") {
			continue
		}
		rest := body[loc[1]:]
		sep, sepLen := strings.Index(rest, "\r\n\r\n"), 4
		if sep < 0 {
			sep, sepLen = strings.Index(rest, "\n\n"), 2
		}
		if sep < 0 {
			continue
		}
		value := rest[sep+sepLen:]
		if end := strings.Index(value, "\r\n--"); end >= 0 {
			value = value[:end]
		} else if end := strings.Index(value, "\n--"); end >= 0 {
			value = value[:end]
		}
		values = append(values, value)
	}
	return values
}

// queryFieldValues collects a form/query-string GraphQL
// document under any casing of the field name ("Query"
// beside "query", as in the JSON envelope), exact key
// first and the remaining spellings sorted so the result
// is deterministic.
func queryFieldValues(values url.Values) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != "query" && strings.EqualFold(key, "query") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, key := range append([]string{"query"}, keys...) {
		for _, q := range values[key] {
			if q != "" {
				out = append(out, q)
			}
		}
	}
	return out
}

// dupErrorsOnly reports whether one response object is
// errors-only under every duplicate-key reading: parsers
// disagree on first vs last, so each "errors" occurrence
// must be a non-empty array and no "data" occurrence may
// carry a non-null value — a trailing "data":null beside
// real data executed, however a last-wins map reads it
// (2026-12-29b).
func dupErrorsOnly(node *dupNode) bool {
	if node == nil || node.kind != 'o' {
		return false
	}
	errorsSeen := false
	for i, key := range node.keys {
		child := node.vals[i]
		switch key {
		case "errors":
			if child.kind != 'a' || len(child.arr) == 0 {
				return false
			}
			errorsSeen = true
		case "data":
			if child.kind != 'x' || child.scalar != "null" {
				return false
			}
		}
	}
	return errorsSeen
}

// graphqlErrorsOnly reports whether a response body is
// a GraphQL errors-only result (object, or batch array
// of objects, each carrying errors and no data): the
// operation was rejected before execution. Partial
// execution (data beside errors) and unrecorded or
// unparseable bodies are not errors-only.
func graphqlErrorsOnly(body string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return false
	}
	root, err := parseDupJSON(trimmed)
	if err != nil {
		return false
	}
	switch root.kind {
	case 'o':
		return dupErrorsOnly(root)
	case 'a':
		if len(root.arr) == 0 {
			return false
		}
		for _, item := range root.arr {
			if !dupErrorsOnly(item) {
				return false
			}
		}
		return true
	}
	return false
}

// graphqlErrorsOnlyMask returns, for a batch response
// array, which slots are errors-only (rejected before
// execution), in batch order. Nil when the body is not
// a recorded batch response array.
func graphqlErrorsOnlyMask(body string) []bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return nil
	}
	root, err := parseDupJSON(trimmed)
	if err != nil || root.kind != 'a' || len(root.arr) == 0 {
		return nil
	}
	mask := make([]bool, len(root.arr))
	for i, item := range root.arr {
		mask[i] = dupErrorsOnly(item)
	}
	return mask
}

// isRawGraphQL reports whether a request body is raw
// GraphQL text rather than a JSON envelope or form body:
// an operation/fragment keyword (not "query=", a form
// field) or shorthand selection set (not '{"', JSON).
func isRawGraphQL(body string) bool {
	// A document may open with comment lines before the
	// operation keyword or shorthand selection set.
	for {
		body = strings.TrimSpace(body)
		if !strings.HasPrefix(body, "#") {
			break
		}
		end := strings.IndexAny(body, "\r\n")
		if end < 0 {
			return false
		}
		body = body[end+1:]
	}
	if body == "" || !strings.Contains(body, "{") {
		return false
	}
	if body[0] == '{' {
		rest := strings.TrimSpace(body[1:])
		return rest != "" && rest[0] != '"'
	}
	for _, kw := range []string{"query", "mutation", "subscription", "fragment"} {
		if strings.HasPrefix(body, kw) && len(body) > len(kw) {
			switch c := body[len(kw)]; {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
				c == '{' || c == '(' || c == '@':
				return true
			}
		}
	}
	return false
}

// stripGraphQLNoise removes string literals and comments
// so braces/colons inside them are not counted.
func stripGraphQLNoise(query string) string {
	var b strings.Builder
	for i := 0; i < len(query); i++ {
		switch query[i] {
		case '"':
			if strings.HasPrefix(query[i:], `"""`) {
				// Block string: \""" is an escaped
				// delimiter, not the end.
				j := i + 3
				end := -1
				for j < len(query) {
					if strings.HasPrefix(query[j:], `\"""`) {
						j += 4
						continue
					}
					if strings.HasPrefix(query[j:], `"""`) {
						end = j
						break
					}
					j++
				}
				if end < 0 {
					return b.String()
				}
				i = end + 2
			} else {
				for i++; i < len(query) && query[i] != '"'; i++ {
					if query[i] == '\\' {
						i++
					}
				}
			}
			b.WriteByte(' ')
		case '#':
			// GraphQL line terminators are LF and CR.
			for i < len(query) && query[i] != '\n' && query[i] != '\r' {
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
	// Selection-set nesting only: input-object braces
	// inside argument parentheses are data, not resolver
	// depth.
	depth, max, paren := 0, 0, 0
	for _, r := range executedGraphQL(query) {
		switch r {
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '{':
			if paren == 0 {
				depth++
				if depth > max {
					max = depth
				}
			}
		case '}':
			if paren == 0 && depth > 0 {
				depth--
			}
		}
	}
	return max
}

// skipDirectiveRe matches a literal @skip(if: true) /
// @include(if: false): the field or fragment it rides on
// never executes, so its depth and aliases cost nothing.
var skipDirectiveRe = regexp.MustCompile(
	`@(?:skip\s*\(\s*if\s*:\s*true\s*\)|include\s*\(\s*if\s*:\s*false\s*\))`)

var fragmentSpreadRe = regexp.MustCompile(`\.\.\.\s*([A-Za-z_][A-Za-z0-9_]*)`)

// executedGraphQL judges what executes: fields/spreads
// removed by literal skip/include are excised (selection
// set included, any nesting), fragment definitions are
// lifted out and each spread is expanded in place — so
// depth sums through a spread and aliases count per
// spread — while a never-spread fragment contributes
// nothing. Expansion is capped (count and total size) so
// cyclic or exponentially-spreading fragments, which a
// server rejects, cannot blow up the inventory.
func executedGraphQL(query string) string {
	s := stripSkippedGraphQL(stripGraphQLNoise(query))
	fragments := map[string]string{}
	for {
		loc := fragmentDefRe.FindStringSubmatchIndex(s)
		if loc == nil {
			break
		}
		name := s[loc[2]:loc[3]]
		// The selection set opens at the first brace
		// outside directive argument parentheses:
		// fragment F on T @dir(arg:{x:1}) { ... } must
		// not lift the input object as the fragment.
		open, paren := -1, 0
		for i := loc[1]; i < len(s); i++ {
			switch s[i] {
			case '(':
				paren++
			case ')':
				if paren > 0 {
					paren--
				}
			case '{':
				if paren == 0 {
					open = i
				}
			}
			if open >= 0 {
				break
			}
		}
		if open < 0 {
			break
		}
		end := matchBrace(s, open)
		if _, dup := fragments[name]; !dup && end > open+1 {
			fragments[name] = s[open+1 : end-1]
		}
		s = s[:loc[0]] + " " + s[end:]
	}
	for expansions := 0; expansions < 256; expansions++ {
		expanded := false
		for _, loc := range fragmentSpreadRe.FindAllStringSubmatchIndex(s, -1) {
			inner, ok := fragments[s[loc[2]:loc[3]]]
			if !ok {
				continue // inline fragment or unknown spread
			}
			if len(s)+len(inner) > 262144 {
				return stripSkippedGraphQL(s)
			}
			s = s[:loc[0]] + " " + inner + " " + s[loc[1]:]
			expanded = true
			break
		}
		if !expanded {
			break
		}
	}
	return stripSkippedGraphQL(s)
}

// stripSkippedGraphQL excises every field, spread or
// inline fragment carrying a literal skip/include
// directive, including its selection set.
func stripSkippedGraphQL(s string) string {
	for {
		loc := skipDirectiveRe.FindStringIndex(s)
		if loc == nil {
			return s
		}
		start := skippedFieldStart(s, loc[0])
		end := loc[1]
		// Further directives, then an optional selection set.
		for {
			i := end
			for i < len(s) && isGraphQLSpace(s[i]) {
				i++
			}
			if i < len(s) && s[i] == '@' {
				j := i + 1
				for j < len(s) && isGraphQLName(s[j]) {
					j++
				}
				for j < len(s) && isGraphQLSpace(s[j]) {
					j++
				}
				if j < len(s) && s[j] == '(' {
					j = matchParen(s, j)
				}
				end = j
				continue
			}
			end = i
			break
		}
		if end < len(s) && s[end] == '{' {
			end = matchBrace(s, end)
		}
		s = s[:start] + " " + s[end:]
	}
}

// skippedFieldStart walks back from a skip/include
// directive over the field it rides on: arguments, other
// directives, alias, spread dots or inline-fragment
// header. It stops at the enclosing selection set or a
// sibling field.
func skippedFieldStart(s string, i int) int {
	for {
		for i > 0 && isGraphQLSpace(s[i-1]) {
			i--
		}
		if i == 0 {
			return 0
		}
		switch c := s[i-1]; {
		case c == ')':
			i = matchParenBackward(s, i-1)
			if i < 0 {
				return 0
			}
		case isGraphQLName(c):
			j := i
			for j > 0 && isGraphQLName(s[j-1]) {
				j--
			}
			k := j
			for k > 0 && isGraphQLSpace(s[k-1]) {
				k--
			}
			switch {
			case k > 0 && s[k-1] == '@': // directive name
				i = k - 1
			case k > 0 && s[k-1] == ':': // alias: field name
				i = k - 1
			case k >= 3 && s[k-3:k] == "...": // fragment spread
				return k - 3
			default:
				// Inline fragment header: "... on Type".
				if word := prevGraphQLWord(s, j); word == "on" {
					m := j
					for m > 0 && isGraphQLSpace(s[m-1]) {
						m--
					}
					m -= len(word)
					n := m
					for n > 0 && isGraphQLSpace(s[n-1]) {
						n--
					}
					if n >= 3 && s[n-3:n] == "..." {
						return n - 3
					}
				}
				return j
			}
		default:
			return i
		}
	}
}

func prevGraphQLWord(s string, i int) string {
	for i > 0 && isGraphQLSpace(s[i-1]) {
		i--
	}
	j := i
	for j > 0 && isGraphQLName(s[j-1]) {
		j--
	}
	return s[j:i]
}

func isGraphQLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ','
}

func isGraphQLName(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func matchParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

func matchParenBackward(s string, close int) int {
	depth := 0
	for i := close; i >= 0; i-- {
		if s[i] == ')' {
			depth++
		} else if s[i] == '(' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

var fragmentDefRe = regexp.MustCompile(`\bfragment\s+([A-Za-z_][A-Za-z0-9_]*)\s+on\s+[A-Za-z_][A-Za-z0-9_]*`)

func matchBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// aliasCount counts Name:field aliases in selection
// sets. Argument names, variable definitions, directive
// arguments and input-object keys all live inside
// parentheses and are not aliases, however many there are.
func aliasCount(query string) int {
	s := executedGraphQL(query)
	count, paren := 0, 0
	isNameStart := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	isName := func(c byte) bool {
		return isNameStart(c) || c >= '0' && c <= '9'
	}
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '(':
			paren++
		case s[i] == ')':
			if paren > 0 {
				paren--
			}
		case isNameStart(s[i]):
			j := i
			for j < len(s) && isName(s[j]) {
				j++
			}
			if paren == 0 {
				k := j
				for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\n' || s[k] == '\r' || s[k] == ',') {
					k++
				}
				if k < len(s) && s[k] == ':' {
					k++
					for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\n' || s[k] == '\r') {
						k++
					}
					if k < len(s) && isNameStart(s[k]) {
						count++
					}
				}
			}
			i = j - 1
		}
	}
	return count
}

var countSyntaxRe = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)

func parseCount(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	// Only plain decimal spellings size a page: Inf,
	// NaN, hex and underscore forms are not counts, and
	// a huge digit string clamps instead of wrapping.
	if !countSyntaxRe.MatchString(value) {
		return 0, false
	}
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		return n, true
	} else if errors.Is(err, strconv.ErrRange) {
		if strings.HasPrefix(value, "-") {
			return math.MinInt64, true
		}
		return math.MaxInt64, true
	}
	// A float spelling of an integer (1000.0) still sizes a page.
	f, err := strconv.ParseFloat(value, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	switch {
	case math.IsNaN(f):
		return 0, false
	case f >= float64(math.MaxInt64):
		return math.MaxInt64, true
	case f <= float64(math.MinInt64):
		return math.MinInt64, true
	default:
		return int64(f), true
	}
}

// foldName folds fullwidth ASCII to ASCII and drops
// zero-width/format characters, so obfuscated spellings
// of a parameter name judge as the name itself.
func foldName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e:
			return -1
		}
		return r
	}, name)
}

func normalise(name string) string {
	// Parameter names are byte-exact on the wire: a
	// fullwidth or zero-width spelling is a different
	// parameter the server almost certainly ignores, so
	// it must not claim a page was sized (pinned).
	lowered := strings.ToLower(name)
	// OData/LoopBack spell the same parameters $-prefixed
	// ($top, $skip, $limit); the $ is syntax, not name.
	lowered = strings.TrimPrefix(lowered, "$")
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
}

// displayParam renders a parameter name safe to record:
// folded, control-free and bounded.
func displayParam(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldName(name))
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// paramCandidates returns the names a parameter may be
// sizing a page under: the full name, the base before
// bracket syntax, each bracket segment (pagination[limit],
// limit[]), and the last dotted segment (page.limit).
func paramCandidates(name string) []string {
	out := []string{name}
	base := name
	if i := strings.Index(name, "["); i >= 0 {
		base = name[:i]
		out = append(out, base)
		rest := name[i:]
		for strings.HasPrefix(rest, "[") {
			end := strings.Index(rest, "]")
			if end < 0 {
				break
			}
			if inner := rest[1:end]; inner != "" {
				out = append(out, inner)
			}
			rest = rest[end+1:]
		}
	}
	if i := strings.LastIndex(base, "."); i >= 0 && i+1 < len(base) {
		out = append(out, base[i+1:])
	}
	return out
}

// meaningfulPagination reports whether a pagination
// parameter actually carries a usable value: an empty or
// non-numeric limit/page sizes nothing and must not
// suppress the unpaginated-list verdict, while a cursor
// token is opaque text. A limit of 0 or below (the -1
// "everything" sentinel aside, judged as a large page)
// sizes nothing either — a large list served despite it
// was not paginated by it; page/offset 0 is a real
// first page, a negative one is ignored by servers.
func meaningfulPagination(norm, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	switch norm {
	case "cursor", "after", "before", "pagetoken",
		"nexttoken", "continuationtoken",
		"startingafter", "endingbefore",
		"nextcursor", "prevcursor":
		return true
	}
	n, ok := parseCount(value)
	if !ok {
		return false
	}
	if limitParams[norm] {
		return n > 0 || n == -1
	}
	return n >= 0
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}; query,
// fragment and userinfo are stripped.
func endpointTemplate(rawURL string) string {
	rawURL = wsStripReplacer.Replace(rawURL)
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix params are never recorded
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		switch seg {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
				reviewIDSuffixSegment(seg) {
				segments = append(segments, "{id}")
			} else {
				segments = append(segments, models.FoldPathSegment(seg))
			}
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = strings.ToLower(parsed.Scheme) + "://" + canonicalHost(parsed) + endpoint
	}
	return endpoint
}

// canonicalHost renders a host for grouping and display:
// lower-cased, percent-decoded, trailing dot dropped,
// the scheme's default port dropped, and token-shaped
// labels folded — a credential riding as a subdomain is
// never recorded.
func canonicalHost(parsed *url.URL) string {
	host := parsed.Hostname()
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	// Punycode/unicode and inet_aton loopback spellings
	// of one origin group together; homograph hosts are
	// not folded into the Latin host (2026-12-26).
	host = decodePunycodeHosts(host)
	if host == "127.0.0.1" || atonLoopback(host) {
		host = "localhost"
	}
	if !strings.Contains(host, ":") { // not an IPv6 literal
		labels := strings.Split(host, ".")
		for i, label := range labels {
			labels[i] = models.FoldPathSegment(label)
		}
		host = strings.Join(labels, ".")
	}
	port := parsed.Port()
	if port == "" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	if n, err := strconv.Atoi(port); err == nil {
		scheme := strings.ToLower(parsed.Scheme)
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			if strings.Contains(host, ":") {
				return "[" + host + "]"
			}
			return host
		}
		port = strconv.Itoa(n)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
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
