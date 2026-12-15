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
}

// offsetParams control where paging starts.
var offsetParams = map[string]bool{
	"offset": true, "skip": true,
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
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictLargePage:
		return fmt.Sprintf("largest %s requested was %d records, served 2xx; %s",
			e.Param, e.MaxPageSize, seen)
	case VerdictDeepOffset:
		if e.MaxOffset > 0 {
			return fmt.Sprintf("deepest %s requested was %d, served 2xx; %s",
				e.Param, e.MaxOffset, seen)
		}
		return fmt.Sprintf("deepest %s requested was page %d, served 2xx; %s",
			e.Param, e.MaxPage, seen)
	case VerdictListUnpaged:
		return fmt.Sprintf("served a list of up to %d items with no pagination parameter; %s",
			e.MaxListItems, seen)
	case VerdictLargeBody:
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
		method, template, verdict string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, param string, pageSize, offset, page, bodyBytes, listItems int, e models.Exchange) {
		k := key{method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Param: param}
			byKey[k] = en
		}
		en.Hits++
		if pageSize > en.MaxPageSize {
			en.MaxPageSize = pageSize
			en.Param = param
		}
		if offset > en.MaxOffset {
			en.MaxOffset = offset
			en.Param = param
		}
		if page > en.MaxPage {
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
		template := templateOf(e.URL)
		q := u.Query()
		pageSize, pageParam := largestIntParam(q, pageSizeParams)
		offset, offsetParam := largestIntParam(q, offsetParams)
		page, pageNumParam := largestIntParam(q, pageParams)
		hasPaging := pageSize >= 0 || offset >= 0 || page >= 0
		for key := range q {
			switch strings.ToLower(key) {
			case "cursor", "after", "before", "next_cursor", "nextcursor", "starting_after", "ending_before":
				hasPaging = true
			}
		}

		if pageSize >= largePageSize {
			add(strings.ToUpper(e.Method), template, VerdictLargePage, pageParam, pageSize, 0, 0, 0, 0, e)
		}
		if offset >= deepOffset || page >= deepPageNumber {
			param := offsetParam
			if offset < deepOffset {
				param = pageNumParam
			}
			add(strings.ToUpper(e.Method), template, VerdictDeepOffset, param, 0, offset, page, 0, 0, e)
		}
		if !hasPaging {
			bodyBytes := len(e.ResponseBody)
			if bodyBytes >= largeBodyBytes {
				add(strings.ToUpper(e.Method), template, VerdictLargeBody, "", 0, 0, 0, bodyBytes, 0, e)
			}
			if n := listLength(e.ResponseBody); n >= minListItems {
				add(strings.ToUpper(e.Method), template, VerdictListUnpaged, "", 0, 0, 0, bodyBytes, n, e)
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a list endpoint.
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
		if !names[strings.ToLower(key)] {
			continue
		}
		for _, raw := range q[key] {
			raw = strings.TrimSpace(raw)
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
			if n > best {
				best, bestName = n, key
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
