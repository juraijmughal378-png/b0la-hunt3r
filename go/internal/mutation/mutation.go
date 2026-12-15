// Package mutation generates deterministic ID-swap
// mutations of a recorded request for cross-identity
// replay (Week 3/5): the owner's object ID is replaced
// with another identity's object ID, one location at a
// time, so the replay/oracle pipeline can judge each
// reference independently.
//
// A mutation is emitted only where the owner ID actually
// occurs, and never when it would be identical to the
// original request. Matching is boundary-aware: an ID
// flanked by ASCII letters or digits is part of a larger
// token and does not count (owner "12" does not match
// inside "123"), while an ID embedded behind a separator
// does ("user-42", "42.json"). Scheme, authority, query
// keys, JSON keys and the URL fragment are never touched:
// they do not name the object.
//
// This package only builds request variants; it sends no
// traffic. Scope, method and rate guardrails stay with
// the replay engine.
package mutation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MaxMutations caps the variants Mutate returns, so a
// request referencing the ID dozens of times cannot fan
// out into an unbounded replay set. The cap keeps the
// first MaxMutations in deterministic order.
const MaxMutations = 32

// Mutation kinds: the location whose owner ID was swapped.
const (
	KindPath     = "path"
	KindQuery    = "query"
	KindJSONBody = "json_body"
	KindFormBody = "form_body"
	KindHeader   = "header"
)

// Mutation is one ID-swapped variant of a recorded
// request. Method, URL and Body are the full request to
// replay; exactly one location differs from the original.
// Headers holds header overrides to apply on top of the
// replaying identity's own headers and is populated only
// for KindHeader mutations (nil otherwise). Description
// names the swapped location without embedding either ID.
type Mutation struct {
	Kind        string
	Method      string
	URL         string
	Body        string
	Headers     map[string]string
	Description string
}

// commonIDHeaders are the header names treated as object
// references. Session, request-tracing and OAuth client
// headers are deliberately absent: swapping those tests
// authentication plumbing, not object ownership.
var commonIDHeaders = map[string]bool{
	"x-object-id": true, "x-user-id": true,
	"x-account-id": true, "x-tenant-id": true,
	"x-customer-id": true, "x-owner-id": true,
	"x-resource-id": true, "x-entity-id": true,
	"x-record-id": true, "x-document-id": true,
	"x-file-id": true, "x-order-id": true,
	"x-project-id": true, "x-organization-id": true,
	"x-org-id": true, "x-workspace-id": true,
	"x-team-id": true, "x-group-id": true,
	"x-member-id": true, "x-profile-id": true,
	"x-id":      true,
	"object-id": true, "user-id": true,
	"tenant-id": true, "account-id": true,
	"customer-id": true, "owner-id": true,
	"resource-id": true,
}

// Mutate returns the ID-swap variants of ex, replacing
// ownerID with otherID one occurrence at a time in, in
// order: URL path segments, URL query values, JSON body
// string/number fields, form body values, and common ID
// headers recorded with values. Identical variants are
// deduplicated and the result is capped at MaxMutations.
// It returns nil when either ID is empty, the IDs are
// equal, or the owner ID occurs nowhere it can be swapped.
func Mutate(ex models.Exchange, ownerID, otherID string) []Mutation {
	if ownerID == "" || otherID == "" || ownerID == otherID {
		return nil
	}
	var out []Mutation
	seen := map[string]bool{}
	add := func(m Mutation) {
		if len(out) >= MaxMutations {
			return
		}
		if m.URL == ex.URL && m.Body == ex.RequestBody && len(m.Headers) == 0 {
			return // identical to the original request
		}
		key := mutationKey(m)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, m)
	}
	base := Mutation{Method: ex.Method, URL: ex.URL, Body: ex.RequestBody}

	parts := splitURL(ex.URL)
	for _, hit := range pathHits(parts.path, ownerID) {
		m := base
		m.Kind = KindPath
		m.URL = parts.withPath(replaceAt(parts.path, hit.start, hit.end, url.PathEscape(otherID)))
		m.Description = fmt.Sprintf("swap owner ID in path segment %d", hit.segment)
		add(m)
	}
	for _, hit := range pairHits(parts.query, ownerID, false) {
		m := base
		m.Kind = KindQuery
		m.URL = parts.withQuery(replaceAt(parts.query, hit.start, hit.end, url.QueryEscape(otherID)))
		m.Description = fmt.Sprintf("swap owner ID in query parameter %q", hit.name)
		add(m)
	}
	for _, hit := range jsonHits(ex.RequestBody, ownerID, otherID) {
		m := base
		m.Kind = KindJSONBody
		m.Body = replaceAt(ex.RequestBody, hit.start, hit.end, hit.replacement)
		m.Description = "swap owner ID in JSON " + hit.what + " field"
		add(m)
	}
	if formAllowed(ex) {
		for _, hit := range pairHits(ex.RequestBody, ownerID, true) {
			m := base
			m.Kind = KindFormBody
			m.Body = replaceAt(ex.RequestBody, hit.start, hit.end, url.QueryEscape(otherID))
			m.Description = fmt.Sprintf("swap owner ID in form field %q", hit.name)
			add(m)
		}
	}
	if headerValueSafe(otherID) {
		for _, h := range ex.RequestHeaders {
			if !h.Present || h.Value == "" || !commonIDHeaders[strings.ToLower(h.Name)] {
				continue
			}
			for _, hit := range findOccurrences(h.Value, []string{ownerID}) {
				m := base
				m.Kind = KindHeader
				m.Headers = map[string]string{
					h.Name: replaceAt(h.Value, hit.start, hit.end, otherID),
				}
				m.Description = fmt.Sprintf("swap owner ID in header %q", h.Name)
				add(m)
			}
		}
	}
	return out
}

// SwapIDs replaces every boundary-aware occurrence of from
// with to in the URL's path segments and query values
// (never the scheme, authority, query keys or fragment),
// escaping to for each location. It reports whether
// anything changed; when nothing matches, or from is
// empty or equal to to, it returns the URL unchanged and
// false.
func SwapIDs(rawURL, from, to string) (string, bool) {
	if from == "" || to == "" || from == to {
		return rawURL, false
	}
	parts := splitURL(rawURL)
	changed := false
	if hits := pathHits(parts.path, from); len(hits) > 0 {
		parts.path = replaceAll(parts.path, hits, url.PathEscape(to))
		changed = true
	}
	if hits := pairHits(parts.query, from, false); len(hits) > 0 {
		parts.query = replaceAll(parts.query, hits, url.QueryEscape(to))
		changed = true
	}
	if !changed {
		return rawURL, false
	}
	return parts.String(), true
}

// --- URL splitting -------------------------------------------------

type urlParts struct {
	head     string // scheme + authority, up to the path
	path     string
	query    string // without the '?'
	hasQuery bool
	fragment string // with the '#', or empty
}

func splitURL(raw string) urlParts {
	var p urlParts
	rest := raw
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		p.fragment = rest[i:]
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		p.query = rest[i+1:]
		p.hasQuery = true
		rest = rest[:i]
	}
	pathStart := 0
	if i := strings.Index(rest, "://"); i >= 0 {
		if j := strings.IndexByte(rest[i+3:], '/'); j >= 0 {
			pathStart = i + 3 + j
		} else {
			pathStart = len(rest)
		}
	} else if strings.HasPrefix(rest, "//") {
		if j := strings.IndexByte(rest[2:], '/'); j >= 0 {
			pathStart = 2 + j
		} else {
			pathStart = len(rest)
		}
	}
	p.head = rest[:pathStart]
	p.path = rest[pathStart:]
	return p
}

func (p urlParts) String() string {
	s := p.head + p.path
	if p.hasQuery {
		s += "?" + p.query
	}
	return s + p.fragment
}

func (p urlParts) withPath(path string) string {
	p.path = path
	return p.String()
}

func (p urlParts) withQuery(query string) string {
	p.query = query
	return p.String()
}

// --- occurrence finding --------------------------------------------

type hit struct {
	start, end  int
	segment     int    // path: 1-based segment index
	name        string // query/form: parameter or field name
	what        string // JSON: "string" or "number"
	replacement string // JSON: pre-escaped replacement text
}

// findOccurrences returns the non-overlapping,
// boundary-aware occurrences of any needle in s, in
// document order. An occurrence flanked by an ASCII
// letter or digit is part of a larger token and skipped.
func findOccurrences(s string, needles []string) []hit {
	var hits []hit
	seen := map[[2]int]bool{}
	for _, needle := range needles {
		if needle == "" {
			continue
		}
		for from := 0; from+len(needle) <= len(s); {
			i := strings.Index(s[from:], needle)
			if i < 0 {
				break
			}
			start := from + i
			end := start + len(needle)
			if boundaryOK(s, start, end) && !seen[[2]int{start, end}] {
				seen[[2]int{start, end}] = true
				hits = append(hits, hit{start: start, end: end})
			}
			from = start + 1
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].end > hits[j].end // longest first
	})
	// Drop overlaps (raw and escaped spellings of the
	// same occurrence), keeping the earliest/longest.
	out := hits[:0]
	lastEnd := -1
	for _, h := range hits {
		if h.start >= lastEnd {
			out = append(out, h)
			lastEnd = h.end
		}
	}
	return out
}

func boundaryOK(s string, start, end int) bool {
	if start > 0 && isAlnum(s[start-1]) {
		return false
	}
	if end < len(s) && isAlnum(s[end]) {
		return false
	}
	return true
}

func isAlnum(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// escapedNeedles returns the spellings an ID may take in
// a URL path, query or form value: raw, path-escaped and
// query-escaped, deduplicated.
func escapedNeedles(id string) []string {
	out := []string{id}
	for _, esc := range []string{url.PathEscape(id), url.QueryEscape(id)} {
		if esc != id {
			dup := false
			for _, have := range out {
				if have == esc {
					dup = true
				}
			}
			if !dup {
				out = append(out, esc)
			}
		}
	}
	return out
}

// pathHits finds owner ID occurrences inside path
// segments, with offsets into path.
func pathHits(path, ownerID string) []hit {
	var hits []hit
	segment := 0
	for offset := 0; offset <= len(path); {
		end := strings.IndexByte(path[offset:], '/')
		var seg string
		var segEnd int
		if end < 0 {
			seg = path[offset:]
			segEnd = len(path)
		} else {
			seg = path[offset : offset+end]
			segEnd = offset + end
		}
		if seg != "" {
			segment++
			for _, h := range findOccurrences(seg, escapedNeedles(ownerID)) {
				h.start += offset
				h.end += offset
				h.segment = segment
				hits = append(hits, h)
			}
		}
		if end < 0 {
			break
		}
		offset = segEnd + 1
	}
	return hits
}

// pairHits finds owner ID occurrences in the values of
// '&'-separated key=value pairs (a URL query or a form
// body), with offsets into pairs. Keys are never matched.
// When requireFormShape is set, a pair without '=' or
// with an empty key disqualifies the whole string, so
// plain text is not mistaken for form data. Query strings
// do not require it: a bare flag parameter ("?id=42&debug")
// must not suppress the real parameters beside it.
func pairHits(pairs, ownerID string, requireFormShape bool) []hit {
	if pairs == "" {
		return nil
	}
	var hits []hit
	for offset := 0; offset <= len(pairs); {
		end := strings.IndexByte(pairs[offset:], '&')
		var pair string
		var pairEnd int
		if end < 0 {
			pair = pairs[offset:]
			pairEnd = len(pairs)
		} else {
			pair = pairs[offset : offset+end]
			pairEnd = offset + end
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			if requireFormShape {
				return nil
			}
		} else {
			name := pair[:eq]
			if decoded, err := url.QueryUnescape(name); err == nil {
				name = decoded
			}
			for _, h := range findOccurrences(pair[eq+1:], escapedNeedles(ownerID)) {
				h.start += offset + eq + 1
				h.end += offset + eq + 1
				h.name = name
				hits = append(hits, h)
			}
		}
		if end < 0 {
			break
		}
		offset = pairEnd + 1
	}
	return hits
}

// --- JSON body -----------------------------------------------------

// jsonHits finds owner ID occurrences in JSON string
// values and number fields, preserving the body's exact
// formatting. Keys are never matched. A number field is
// swapped only when otherID is itself a valid JSON
// number, so the mutated body stays valid JSON of the
// same shape.
func jsonHits(body, ownerID, otherID string) []hit {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid([]byte(body)) {
		return nil
	}
	var hits []hit
	for i := 0; i < len(body); {
		switch c := body[i]; {
		case c == '"':
			end := scanJSONString(body, i)
			if end < 0 {
				return hits
			}
			if !isJSONKey(body, end) {
				inner := body[i+1 : end-1]
				needles := []string{ownerID, jsonStringInner(ownerID, false), jsonStringInner(ownerID, true)}
				for _, h := range findOccurrences(inner, needles) {
					h.start += i + 1
					h.end += i + 1
					h.what = "string"
					h.replacement = jsonStringInner(otherID, false)
					hits = append(hits, h)
				}
			}
			i = end
		case c == '-' || ('0' <= c && c <= '9'):
			end := scanJSONNumber(body, i)
			if end > i && numericEqual(body[i:end], ownerID) && validJSONNumber(otherID) {
				hits = append(hits, hit{
					start: i, end: end, what: "number",
					replacement: otherID,
				})
			}
			if end > i {
				i = end
			} else {
				i++
			}
		default:
			i++
		}
	}
	return hits
}

// scanJSONString returns the index just past the closing
// quote of the JSON string starting at start, or -1.
func scanJSONString(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

// isJSONKey reports whether the string ending at end is
// an object key: the next non-space byte is ':'.
func isJSONKey(s string, end int) bool {
	for i := end; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}

// scanJSONNumber returns the index just past the JSON
// number starting at start, or start if there is none.
func scanJSONNumber(s string, start int) int {
	i := start
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) || !('0' <= s[i] && s[i] <= '9') {
		return start
	}
	if s[i] == '0' {
		i++
	} else {
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && s[i] == '.' {
		j := i + 1
		for j < len(s) && '0' <= s[j] && s[j] <= '9' {
			j++
		}
		if j > i+1 {
			i = j
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		k := j
		for k < len(s) && '0' <= s[k] && s[k] <= '9' {
			k++
		}
		if k > j {
			i = k
		}
	}
	return i
}

func validJSONNumber(s string) bool {
	return s != "" && scanJSONNumber(s, 0) == len(s)
}

// numericEqual compares two numeric spellings by value,
// so owner "42" matches the JSON number 42.0 as well as
// 42, but never 420.
func numericEqual(a, b string) bool {
	if !looseNumeric(b) {
		return false
	}
	ra, okA := new(big.Rat).SetString(a)
	rb, okB := new(big.Rat).SetString(b)
	return okA && okB && ra.Cmp(rb) == 0
}

// looseNumeric reports whether s is a plain numeric
// spelling (leading zeros allowed, as an ID recorded in
// a path may carry them), rejecting fraction or
// underscore forms big.Rat would otherwise accept.
func looseNumeric(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	digits := 0
	for i < len(s) && '0' <= s[i] && s[i] <= '9' {
		i++
		digits++
	}
	if digits == 0 {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		frac := 0
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
			frac++
		}
		if frac == 0 {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		exp := 0
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
			exp++
		}
		if exp == 0 {
			return false
		}
	}
	return i == len(s)
}

// jsonStringInner returns id escaped as the inside of a
// JSON string literal (without the quotes).
func jsonStringInner(id string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(id); err != nil {
		return id
	}
	quoted := strings.TrimRight(buf.String(), "\n")
	if len(quoted) >= 2 {
		return quoted[1 : len(quoted)-1]
	}
	return id
}

// --- form body / headers -------------------------------------------

// formAllowed reports whether the request body may be
// read as form data: an explicit form content type, or
// no recorded content type and a body that is not JSON.
// A recorded non-form content type is respected.
func formAllowed(ex models.Exchange) bool {
	trimmed := strings.TrimSpace(ex.RequestBody)
	if trimmed == "" || trimmed[0] == '{' || trimmed[0] == '[' {
		return false
	}
	if ct, ok := models.HeaderValue(ex.RequestHeaders, "content-type"); ok {
		return strings.Contains(strings.ToLower(ct), "application/x-www-form-urlencoded")
	}
	return true
}

// headerValueSafe rejects IDs that would break header
// framing if placed in a header value.
func headerValueSafe(id string) bool {
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

// --- small helpers -------------------------------------------------

func replaceAt(s string, start, end int, replacement string) string {
	return s[:start] + replacement + s[end:]
}

// replaceAll applies every hit's replacement; hits must
// be in document order and non-overlapping.
func replaceAll(s string, hits []hit, replacement string) string {
	var b strings.Builder
	last := 0
	for _, h := range hits {
		b.WriteString(s[last:h.start])
		b.WriteString(replacement)
		last = h.end
	}
	b.WriteString(s[last:])
	return b.String()
}

func mutationKey(m Mutation) string {
	keys := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(m.Kind)
	b.WriteByte(0)
	b.WriteString(m.Method)
	b.WriteByte(0)
	b.WriteString(m.URL)
	b.WriteByte(0)
	b.WriteString(m.Body)
	for _, k := range keys {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(m.Headers[k])
	}
	return b.String()
}
