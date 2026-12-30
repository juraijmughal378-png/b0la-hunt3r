// Package cachestorageguard inventories Cache Storage shapes in recorded
// HTML/JS bodies: caches.open.
//
// Why it matters: Cache Storage persists responses beyond HTTP cache rules —
// stale or poisoned entries can outlive fixes; inventoried
// beside service-worker shapes.
//
// Verdicts:
//   - cachestorageguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - cachestorageguard_open (quiet): caches.open shape.
//   - cachestorageguard_match (quiet): caches.match shape.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package cachestorageguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext = "cachestorageguard_insecure_context"
	VerdictOpen            = "cachestorageguard_open"
	VerdictMatch           = "cachestorageguard_match"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated cachestorageguard signal. Shapes carries
// category shapes only — never values or URLs.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	e.Method = reviewMethod(e.Method)
	e.Template = reviewScrubTemplate(e.Template)
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapes := strings.Join(reviewShapes(e.Shapes, "caches.open", "caches.match"), ", ")
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Cache Storage (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	switch e.Verdict {
	case VerdictOpen, VerdictMatch:
	default:
		return fmt.Sprintf("%s %s shape (%s) — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Cache Storage (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Cache Storage shapes in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := normalizeMethod(ex.Method)
			origin := reviewOrigin(page)
			key := strings.Join([]string{origin, method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					origin:     origin,
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			if identity := normalizeLabel(ex.IdentityLabel); identity != "" {
				g.identities[identity] = true
			}
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, contentTypeOf(ex.ResponseHeaders), page, add)
	}
	// Rows carry their origin so the sort is total: two
	// origins can share every rendered field, and map
	// iteration order must never leak into the output
	// (2026-12-28 review).
	type row struct {
		entry  Entry
		origin string
	}
	rows := make([]row, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rows = append(rows, row{g.entry, g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// Parenthesised spellings ((caches).open, (caches.open)(…))
// are the same call and must not evade the scan, and
// neither may .call/.apply/.bind spellings of it
// (2026-12-29).
var cacheMethodRe = regexp.MustCompile(globalQualifier +
	`caches\s*\)?\s*\.\s*(open|match)\s*\)?\s*` +
	`(?:\.\s*(?:call|apply)\s*|\.\s*bind\s*\([^()]*\)\s*)?\(`)

func contentTypeOf(headers []models.HeaderRecord) string {
	for _, h := range headers {
		if !h.Present || h.Value == "" {
			continue
		}
		name := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, strings.ToLower(reviewFoldString(h.Name)))
		if name != "contenttype" {
			continue
		}
		for _, r := range h.Value {
			if r < 0x20 && r != '\t' || r >= 0x7f && r <= 0x9f {
				return ""
			}
		}
		return reviewFoldString(h.Value)
	}
	return ""
}

// scan inventories one body: executable snippets only,
// lexed so quoted or commented code is inert. The
// caches object must be the global one (bare or
// window/globalThis/self-qualified); a member
// lookalike such as foo.caches stays inert, and a
// bare reference without a call is not a use.
func scan(body, contentType string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	for _, snippet := range extractJS(body, contentType) {
		// Keyword prefilter: every matchable shape carries
		// "caches" or a \u escape spelling part of it.
		if !strings.Contains(snippet, "caches") &&
			!strings.Contains(snippet, "cach") &&
			!strings.Contains(snippet, `\u`) &&
			// String-eval / Reflect spellings may carry no
			// caches fragment ('cac' + 'hes', eval(s)).
			!strings.Contains(snippet, "eval") &&
			!strings.Contains(snippet, "Function") &&
			!strings.Contains(snippet, "setTimeout") &&
			!strings.Contains(snippet, "setInterval") &&
			!strings.Contains(snippet, "Reflect") &&
			!(strings.Contains(snippet, "+") &&
				strings.ContainsAny(snippet, "'\"`")) {
			continue
		}
		code, literals := lexJS(snippet)
		code, literals = review30NormalizeAll(code, literals)
		code = h29bNormalizeReflectGet(code, literals)
		shadowed := map[string]bool{}
		for _, name := range []string{"caches", "window",
			"globalThis", "self", "top", "parent", "frames",
			"opener", "document"} {
			shadowed[name] = h29Shadowed(code, name)
		}
		code = h29NormalizeFrameCaches(code, shadowed)
		emit := func(method string) {
			verdict := VerdictOpen
			if method == "match" {
				verdict = VerdictMatch
			}
			if insecure {
				add(VerdictInsecureContext, true, "caches."+method)
			} else {
				add(verdict, false, "caches."+method)
			}
		}
		for _, m := range cacheMethodRe.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) {
				continue
			}
			// A shadowed bare caches, or a shadowed
			// qualifier, is a local object, not the
			// global Cache Storage (2026-12-29).
			head := h29IdentRe.FindString(
				strings.TrimLeft(code[m[0]:m[1]], "( \t\n\r"))
			if shadowed[head] {
				continue
			}
			emit(code[m[2]:m[3]])
		}
		h29ScanAliases(code, shadowed, emit)
	}
}

// globalQualifier is an optional global-object qualifier
// (window., globalThis. or self., parenthesised or not);
// bracket access is normalised to dot form by lexJS
// before matching.
const globalQualifier = `(?:\(+\s*(?:window|globalThis|self)\s*\)+\s*\.\s*|(?:window|globalThis|self)\s*\.\s*)?`

// boundaryBefore reports whether a match at i is not glued
// to a preceding identifier character or dot, so lookalike
// identifiers and member expressions (foo.Name) stay inert.
func boundaryBefore(code string, i int) bool {
	if i == 0 {
		return true
	}
	c := code[i-1]
	return !isIdentByte(c) && c != '.' && c < 0x80
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z'
}

// parsePage parses a recorded page URL. Browsers
// percent-decode the host before resolving it; Go's
// parser rejects escapes there, so a host that only
// parses after decoding is decoded and re-parsed
// (the decoded host must be plain host characters).
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

// normalizeLabel trims an identity label and drops
// control characters, so padded spellings of one
// identity aggregate together and a label cannot
// inject lines into a rendered detail.
func normalizeLabel(label string) string { return reviewLabel(label) }

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string { return reviewMethod(method) }

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http:
// localhost and *.localhost (trailing dot included),
// any loopback IP (the whole 127/8 range, ::1 in any
// spelling), and inet_aton spellings of 127/8
// (127.1, 0x7f000001, 2130706433) with browser
// bounds on each part. A public name that merely
// resolves to loopback is not loopback here.
func isLoopbackHost(host string) bool {
	// Fullwidth/ideographic-dot spellings IDNA-map to
	// the plain host, as aggregation already folds them.
	host = strings.TrimSuffix(strings.ToLower(foldHostName(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
}

func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		// Non-final parts are single bytes; the final
		// part fills the remaining bytes.
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
		values[i] = n
	}
	if len(parts) == 1 {
		return values[0]>>24 == 127
	}
	return values[0] == 127
}

func templateOf(raw string) string {
	u, err := parsePage(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, reviewSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
