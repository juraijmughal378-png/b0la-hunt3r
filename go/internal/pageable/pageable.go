// Package pageable is the unbounded-pagination inventory
// over recorded traffic: OWASP API4:2023 (Unrestricted
// Resource Consumption) as seen from traffic alone.
//
// API4 is the odd one out in the Top 10: the traffic is
// authenticated, the action is permitted — there is simply
// no limit on how much one request can cost. The 2026
// writing agrees on the shapes: a list endpoint with no
// page-size cap returns a whole table in one call (one
// cited case: 50,000 work orders in a single request),
// a client polling it every 30 seconds brings the
// database to its knees, and `limit=100000` is a
// parameter, not an attack — which is exactly why static
// gateway controls miss it: they do not know what a
// normal page size looks like for this application.
// OWASP names the missing limits explicitly: number of
// records per page, execution timeouts, maximum upload
// size, operations per request. The fix is a modest
// default page size plus a hard maximum (clamp or reject,
// and return the effective size), cursor pagination for
// large collections, and a total result-window cap.
//
// This module inventories what the recordings actually
// show, per (method, template):
//   - pageable_large_page_served: a served 2xx request
//     asked for a page of 1000+ records (limit,
//     page_size, per_page, size, count, max_results,
//     take or top). Loud: the server honoured a page
//     that large, so either there is no cap or the cap
//     is at least that high.
//   - pageable_deep_offset: a served 2xx request asked
//     for offset/skip >= 10000 or page >= 100. Loud:
//     deep offset paging gets slower the deeper it goes,
//     and is the shape cursor pagination exists to
//     replace.
//   - pageable_list_served_unpaged: a served 2xx GET
//     returned a JSON array (or an object wrapping one)
//     of 10+ items with no pagination parameter at all.
//     Quiet inventory: the endpoint serves lists and
//     the recording shows no paging control on it.
//   - pageable_large_unpaged_body: a served 2xx GET
//     with no pagination parameter returned a response
//     body of 100,000+ bytes. Loud: one unpaged call
//     moved that much data.
//
// Only served successes (2xx) count: a refused large
// page is evidence the cap works, and is not flagged.
// Query values are parsed as integers only; unparseable
// values are ignored, never echoed. Response bodies are
// measured and parsed for shape only — no body text,
// field values or item contents are ever recorded.
// A verdict is a signal, never a finding: a large page
// may be a legitimate export, a deep offset may be a
// one-off migration, and a big unpaged body may be a
// deliberate single-document response. Confirmation
// needs the operator to check the endpoint against the
// live limit policy and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated.
package pageable

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictLargePage   = "pageable_large_page_served"
	VerdictDeepOffset  = "pageable_deep_offset"
	VerdictListUnpaged = "pageable_list_served_unpaged"
	VerdictLargeBody   = "pageable_large_unpaged_body"
)

// Thresholds. A page of 1000 records is far above any
// sane default (20–100); an offset of 10000 or a page
// number of 100 is deep paging by any measure; a 100 KB
// unpaged body is a whole table in one response.
const (
	largePageSize  = 1000
	deepOffset     = 10000
	deepPageNumber = 100
	largeBodyBytes = 100000
	minListItems   = 10
)

// pageSizeParams are the query parameter names that
// control how many records one page returns.
var pageSizeParams = map[string]bool{
	"limit": true, "page_size": true, "pagesize": true,
	"per_page": true, "perpage": true, "size": true,
	"count": true, "max_results": true, "maxresults": true,
	"take": true, "top": true,
	// Relay/Solr and apicost's remaining spellings
	// (2026-12-28): first/rows/batch_size size a page
	// exactly as limit does.
	"first": true, "rows": true, "batch_size": true,
	"batchsize": true, "fetch_size": true, "fetchsize": true,
	"max_items": true, "maxitems": true,
	"num_results": true, "numresults": true,
	"results_per_page": true, "resultsperpage": true,
	// OData/LoopBack $-prefixed spellings, as apicost
	// already judges them (2026-12-29): $top/$limit size
	// a page exactly as top/limit do.
	"$top": true, "$limit": true,
}

// offsetParams control where paging starts.
var offsetParams = map[string]bool{
	"offset": true, "skip": true,
	"$skip": true, // OData spelling of skip (2026-12-29)
	// Solr start (beside rows) and Elasticsearch from
	// (beside size) spell the same offset
	// (2026-12-29 second pass).
	"start": true, "from": true,
}

// pageParams control which page is returned.
var pageParams = map[string]bool{
	"page": true, "page_number": true, "pagenumber": true,
}

// Entry is one pagination signal for one (method,
// template) pair.
type Entry struct {
	Template     string
	Method       string
	Verdict      string
	Param        string // pagination parameter name, "" when none
	MaxPageSize  int
	MaxOffset    int
	MaxPage      int
	MaxBodyBytes int
	MaxListItems int
	Identities   []string
	Hits         int
	Statuses     []int

	// origin scopes grouping to one host (2026-12-26):
	// the same template on two hosts is two surfaces, and
	// pooling their identities/hits fabricates one entry.
	// Sort tiebreak only; never rendered.
	origin string
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	// Sanitised even for a manually built Entry: a label
	// or param carrying a newline must not inject extra
	// lines into a report (wave 58).
	// Hand-built entries sanitise like recorded ones:
	// duplicate identities/statuses dedupe, bogus
	// statuses and negative hits never print, and a
	// verdict its own maxima refute is not asserted
	// (2026-12-26).
	seenID := map[string]bool{}
	identities := []string{}
	for _, id := range e.Identities {
		id = normalizeLabel(id)
		if id != "" && !seenID[id] {
			seenID[id] = true
			identities = append(identities, id)
		}
	}
	param := normalizeLabel(e.Param)
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	seenStatus := map[int]bool{}
	statuses := []int{}
	for _, st := range e.Statuses {
		if st >= 100 && st <= 599 && !seenStatus[st] {
			seenStatus[st] = true
			statuses = append(statuses, st)
		}
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(statuses))
	switch {
	case e.Verdict == VerdictLargePage && e.MaxPageSize == -1:
		return fmt.Sprintf("largest %s requested was -1, the everything sentinel, served 2xx; %s",
			param, seen)
	case e.Verdict == VerdictLargePage && e.MaxPageSize >= largePageSize:
		return fmt.Sprintf("largest %s requested was %d records, served 2xx; %s",
			param, e.MaxPageSize, seen)
	case e.Verdict == VerdictDeepOffset &&
		(e.MaxOffset >= deepOffset || e.MaxPage >= deepPageNumber):
		if e.MaxOffset > 0 {
			return fmt.Sprintf("deepest %s requested was %d, served 2xx; %s",
				param, e.MaxOffset, seen)
		}
		return fmt.Sprintf("deepest %s requested was page %d, served 2xx; %s",
			param, e.MaxPage, seen)
	case e.Verdict == VerdictListUnpaged && e.MaxListItems >= minListItems:
		return fmt.Sprintf("served a list of up to %d items with no pagination parameter; %s",
			e.MaxListItems, seen)
	case e.Verdict == VerdictLargeBody && e.MaxBodyBytes >= largeBodyBytes:
		return fmt.Sprintf("served an unpaged response of up to %d bytes; %s",
			e.MaxBodyBytes, seen)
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

// Analyze inventories pagination shapes in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict, origin string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, param string, pageSize, offset, page, bodyBytes, listItems int, e models.Exchange) {
		k := key{method, template, verdict, canonicalOrigin(e.URL)}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Param: param, origin: k.origin}
			byKey[k] = en
		}
		en.Hits++
		// Equal maxima keep the lexicographically smallest
		// canonical parameter name, so reversed input
		// yields the same Param/Detail (wave 58).
		if pageSize > en.MaxPageSize ||
			(pageSize == en.MaxPageSize && pageSize > 0 && param != "" && param < en.Param) {
			en.MaxPageSize = pageSize
			en.Param = param
		}
		// The -1 sentinel records as MaxPageSize -1
		// until a real size above it replaces it.
		if pageSize == -1 && en.MaxPageSize == 0 {
			en.MaxPageSize = -1
			en.Param = param
		}
		if offset > en.MaxOffset ||
			(offset == en.MaxOffset && offset > 0 && param != "" && param < en.Param) {
			en.MaxOffset = offset
			en.Param = param
		}
		if page > en.MaxPage ||
			(page == en.MaxPage && page > 0 && en.MaxOffset == 0 && param != "" && param < en.Param) {
			en.MaxPage = page
			if en.MaxOffset == 0 {
				en.Param = param
			}
		}
		if bodyBytes > en.MaxBodyBytes {
			en.MaxBodyBytes = bodyBytes
		}
		if listItems > en.MaxListItems {
			en.MaxListItems = listItems
		}
		// Unreachable by design: the dedupe key includes the
		// verdict, and a verdict always carries the same
		// param (a large-page verdict names its parameter;
		// an unpaged verdict never has one), so the first
		// exchange for a key already sets Param. Kept as a
		// defensive fill, not faked with a test.
		if param != "" && en.Param == "" {
			en.Param = param
		}
		if label := normalizeLabel(e.IdentityLabel); !contains(en.Identities, label) {
			en.Identities = append(en.Identities, label)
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
		template := templateOf(e.URL)
		q := u.Query()
		pageSize, pageParam := largestIntParam(q, pageSizeParams)
		offset, offsetParam := largestIntParam(q, offsetParams)
		page, pageNumParam := largestIntParam(q, pageParams)
		// limit=-1 is the "everything" sentinel (apicost
		// flags it loud); limit=0 sizes nothing, so a
		// list served despite it was not paginated by
		// it and must not suppress the unpaged verdicts
		// (2026-12-28).
		sentinelParam := ""
		for key, values := range q {
			if !pageSizeParams[pagingParamName(key)] {
				continue
			}
			for _, v := range values {
				if strings.TrimSpace(v) == "-1" &&
					(sentinelParam == "" || pagingParamName(key) < sentinelParam) {
					sentinelParam = pagingParamName(key)
				}
			}
		}
		hasPaging := pageSize > 0 || sentinelParam != "" ||
			offset >= 0 || page >= 0
		for key, values := range q {
			switch pagingParamName(key) {
			case "cursor", "after", "before", "next_cursor", "nextcursor", "starting_after", "ending_before",
				// Google-style cursor tokens and the
				// reverse cursor apicost already knows
				// (2026-12-28).
				"page_token", "pagetoken", "next_token", "nexttoken",
				"continuation_token", "continuationtoken",
				"prev_cursor", "prevcursor",
				"$skiptoken": // OData cursor token (2026-12-29)
				// An empty/whitespace cursor is a client
				// placeholder, not paging (wave 58).
				for _, v := range values {
					if strings.TrimSpace(v) != "" {
						hasPaging = true
					}
				}
			}
		}

		if pageSize >= largePageSize {
			add(method, template, VerdictLargePage, pageParam, pageSize, 0, 0, 0, 0, e)
		} else if sentinelParam != "" {
			add(method, template, VerdictLargePage, sentinelParam, -1, 0, 0, 0, 0, e)
		}
		if offset >= deepOffset || page >= deepPageNumber {
			param := offsetParam
			if offset < deepOffset {
				param = pageNumParam
			}
			add(method, template, VerdictDeepOffset, param, 0, offset, page, 0, 0, e)
		}
		if !hasPaging {
			bodyBytes := len(e.ResponseBody)
			if bodyBytes >= largeBodyBytes {
				add(method, template, VerdictLargeBody, "", 0, 0, 0, bodyBytes, 0, e)
			}
			if n := listLength(e.ResponseBody); n >= minListItems {
				add(method, template, VerdictListUnpaged, "", 0, 0, 0, bodyBytes, n, e)
			}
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
		// Unreachable by design: Analyze only records GET
		// exchanges, so same-template findings always share
		// the method. Kept as a defensive tiebreak, not
		// faked with a test.
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].origin != out[j].origin {
			return out[i].origin < out[j].origin
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a list endpoint. Matrix
// parameters (;jsessionid=...), name=value segments and
// name:secret segments keep only the name half: session
// and credential values never reach a template, and
// spellings differing only in those values aggregate
// (wave 58).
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
		segments = append(segments, templateSegments(seg)...)
	}
	return "/" + strings.Join(segments, "/")
}

// templateSegments canonicalises one raw path segment,
// which may decode (possibly repeatedly, for
// double-encoded spellings) into several segments.
func templateSegments(seg string) []string {
	// parsed.Path is already decoded once; keep decoding
	// while an encoded separator (; = : / \) remains, so
	// %253Bjsessionid%253D... cannot smuggle a matrix
	// parameter past the strip below. Bounded passes;
	// each successful decode shrinks the segment.
	for i := 0; i < 4 && hasEncodedSeparator(seg); i++ {
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == seg {
			break
		}
		seg = decoded
	}
	var out []string
	for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if folded := foldSegment(part); folded != "" {
			out = append(out, folded)
		}
	}
	return out
}

func hasEncodedSeparator(seg string) bool {
	lower := strings.ToLower(seg)
	for _, enc := range []string{"%3b", "%3d", "%3a", "%2f", "%5c"} {
		if strings.Contains(lower, enc) {
			return true
		}
	}
	return false
}

// foldSegment renders one segment for a template: IDs to
// {id}, tokens to {redacted}, and value-bearing shapes
// (matrix, name=value, sensitive name:value) to the name
// half only. A benign colon route word (status:active)
// is kept whole.
func foldSegment(seg string) string {
	// Strip value-bearing suffixes before folding: the
	// shared folder now folds a whole matrix segment to
	// {id}, which would split aggregation across session
	// spellings (wave-63 models change, integration fix
	// 2026-12-17). The name half still folds below.
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	if i := strings.Index(seg, "="); i >= 0 {
		seg = seg[:i]
	}
	if i := strings.Index(seg, ":"); i > 0 && !strings.HasPrefix(seg, "[") &&
		colonValueSensitive(seg[:i], seg[i+1:]) {
		seg = seg[:i]
	}
	if seg == "" {
		return ""
	}
	if strings.Contains(seg, "@") || secretSegmentShape(seg) {
		return "{redacted}"
	}
	if isIDShaped(seg) || idSuffixSegment(seg) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
}

// colonValueSensitive reports whether the value half of a
// name:value segment looks like a credential/identifier
// rather than a route word: a sensitive name, a digit, or
// a token/opaque shape in the value.
func colonValueSensitive(name, value string) bool {
	switch strings.ToLower(name) {
	case "user", "username", "token", "session", "password",
		"passwd", "secret", "auth", "key", "api-key", "apikey":
		return true
	}
	if strings.ContainsAny(value, "0123456789") {
		return true
	}
	return models.FoldPathSegment(value) != value
}

// normalizeLabel strips control characters (detail-line
// injection) and surrounding padding from an identity
// label so padding variants aggregate together.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		if r >= '！' && r <= '～' {
			return r - 0xfee0
		}
		return r
	}, foldExtraLetters(label))
	label = strings.TrimSpace(label)
	// Secret/comma/email/credential-pair labels never
	// print; the hash keeps distinct labels distinct
	// (2026-12-26, sibling inventory rule).
	if label != "" && (secretLabelShape(label) ||
		strings.ContainsAny(label, ",;@=")) {
		h := fnv.New32a()
		_, _ = h.Write([]byte(label))
		return fmt.Sprintf("{redacted}~%08x", h.Sum32())
	}
	return label
}

var secretLabelPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin", "whsec_",
	"npm_", "pypi-", "xoxe-", "hf_", "glpat-",
	"dop_v1_", "shpat_",
}

func secretLabelShape(label string) bool {
	lowered := strings.ToLower(label)
	for _, prefix := range secretLabelPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(label, func(r rune) bool {
		return r <= 0x20 || strings.ContainsRune(`/:\|,;=`, r)
	}) {
		if models.IsTokenPathSegment(field) || awsKeyShaped(field) {
			return true
		}
	}
	return false
}

// awsKeyShaped reports a full-length AWS/Google key id
// (AKIA/ASIA + 16, AIza + 31) at a field start, length-
// and boundary-bound so asia-team stays an ordinary
// label (lane AL wave5).
func awsKeyShaped(field string) bool {
	lower := strings.ToLower(field)
	for _, spec := range []struct {
		prefix string
		total  int
	}{{"akia", 20}, {"asia", 20}, {"aiza", 35}} {
		if !strings.HasPrefix(lower, spec.prefix) ||
			len(lower) < spec.total {
			continue
		}
		ok := true
		for i := 0; i < spec.total; i++ {
			c := lower[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
				spec.prefix == "aiza" && (c == '-' || c == '_')) {
				ok = false
				break
			}
		}
		if ok && (len(lower) == spec.total ||
			!(lower[spec.total] >= 'a' && lower[spec.total] <= 'z' ||
				lower[spec.total] >= '0' && lower[spec.total] <= '9')) {
			return true
		}
	}
	return false
}

// secretSegmentShape reports provider-key material in
// one path segment, boundary-bound: a prefix at the
// segment start or after a separator, so
// risk-management (whose "sk-" is mid-word) stays route
// structure (lane AL wave5).
func secretSegmentShape(seg string) bool {
	lower := strings.ToLower(strings.TrimLeft(seg, "([{<\"'"))
	if awsKeyShaped(lower) {
		return true
	}
	for _, prefix := range secretLabelPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
		for _, sep := range []string{"-", "_", ".", "=", ":", "|", ","} {
			if strings.Contains(lower, sep+prefix) {
				return true
			}
		}
	}
	return false
}

// foldParamKey folds a query parameter name for paging
// judgement: extra-letter/fullwidth/format/combining
// spellings of limit/offset/page/cursor are the same
// parameter (2026-12-26).
func foldParamKey(key string) string {
	// Fullwidth/padded/NUL lookalikes stay quiet — a
	// server does not honour them as the parameter
	// (wave58 pin). Extra-letter and format spellings
	// fold: frameworks that normalise unicode names
	// route on them.
	key = foldExtraLetters(key)
	key = strings.Map(func(r rune) rune {
		if r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r == 0xfeff || r == 0x00ad {
			return -1
		}
		return r
	}, key)
	return strings.ToLower(key)
}

// pagingParamName is foldParamKey plus the LoopBack
// filter wrapper: filter[limit] / filter[skip] name the
// same paging parameter as the plain spelling, exactly
// as searchfilter already judges filter[order]
// (2026-12-29 third pass). A paging word nested under an
// ordinary object (user[limit]) is not paging — and
// page[size] stays a quiet lookalike per the wave58 pin
// — and the nested form must be exact: filter[limit][x]
// is an object, not a limit.
func pagingParamName(key string) string {
	folded := foldParamKey(key)
	var wrapper, inner string
	if i := strings.Index(folded, "["); i > 0 && strings.HasSuffix(folded, "]") {
		wrapper, inner = folded[:i], folded[i+1:len(folded)-1]
	} else if i := strings.Index(folded, "."); i > 0 {
		wrapper, inner = folded[:i], folded[i+1:]
	} else {
		return folded
	}
	if wrapper != "filter" {
		return folded
	}
	if inner == "" || strings.ContainsAny(inner, "[].") {
		return folded
	}
	return inner
}

// canonicalOrigin scopes grouping to one host: scheme/
// host case, trailing dots, punycode/unicode and
// inet_aton loopback spellings fold; homograph hosts do
// not pool with the Latin host they imitate.
func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimRight(strings.ToLower(foldHostName(u.Hostname())), ".")
	if atonLoopback(host) || host == "localhost" {
		host = "localhost"
	}
	origin := scheme + "://" + host
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			if !(scheme == "http" && n == 80 || scheme == "https" && n == 443) {
				origin += ":" + strconv.Itoa(n)
			}
		} else {
			origin += ":" + port
		}
	}
	return origin
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it, so padded
// spellings aggregate and cannot inject detail lines.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		if r >= '！' && r <= '～' {
			return r - 0xfee0
		}
		return r
	}, foldExtraLetters(method))
	return strings.ToUpper(method)
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// largestIntParam returns the largest non-negative integer
// value among the named query parameters, and the name it
// came from. (-1, "") when none is present or parseable.
// Negative values are ignored: they are a validation
// error shape, not a paging shape.
func largestIntParam(q url.Values, names map[string]bool) (int, string) {
	best, bestName := -1, ""
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !names[pagingParamName(key)] {
			continue
		}
		for _, raw := range q[key] {
			raw = foldParamKey(strings.TrimSpace(raw))
			n, err := strconv.Atoi(raw)
			if err != nil {
				// Overflow digit strings are the largest
				// possible request, not unparseable.
				if isAllDigits(raw) {
					n = int(^uint(0) >> 1)
				} else {
					continue
				}
			}
			if n < 0 {
				continue
			}
			// Canonical lowercase name; equal values keep
			// the smallest name so the result does not
			// depend on spelling or order (wave 58).
			if name := pagingParamName(key); n > best ||
				(n == best && bestName != "" && name < bestName) {
				best, bestName = n, name
			}
		}
	}
	return best, bestName
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// listLength counts the items of a JSON array response,
// or of the largest array field of a JSON object
// response. It returns 0 for anything else. Only the
// count is returned — no element is inspected.
func listLength(body string) int {
	if strings.TrimSpace(body) == "" {
		return 0
	}
	v, err := jsonx.Parse([]byte(body))
	if err != nil {
		return 0
	}
	switch t := v.(type) {
	case []any:
		return len(t)
	case *jsonx.Object:
		best := 0
		for _, field := range t.Values {
			if arr, ok := field.([]any); ok && len(arr) > best {
				best = len(arr)
			}
		}
		return best
	}
	// Note: jsonx.Parse only ever returns *Object, never
	// a bare Object value — there is no second object
	// case here by design (a dead branch was removed
	// 2026-12-11).
	return 0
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
