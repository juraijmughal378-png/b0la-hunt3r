// Package basetag inventories <base href> shapes in
// recorded HTML: the element that re-roots every relative
// URL on the page — links, form actions, scripts, images.
//
// Why it matters: one <base> tag silently retargets the
// whole page. A cross-origin base means relative form
// actions and script srcs resolve to another host: form
// data (credentials included) posts there, and relative
// scripts load from there. An http base on an https page
// downgrades all of those to a network-writable channel.
// It is also the payload an HTML injection wants most,
// which is why CSP base-uri exists (see cspguard); this
// module inventories the base actually served.
//
// Verdicts:
//   - basetag_cross_origin_base (loud): base href resolves
//     to a different host than the page.
//   - basetag_http_base (loud): https page with an http
//     base href (downgrade of every relative URL).
//   - basetag_same_origin_base (quiet): same-host or
//     relative base — the ordinary shape.
//
// Only the first <base> with an href counts, matching
// browser behaviour; later base tags are inert and ignored.
// Base category shapes are recorded; base URLs, hosts and
// paths never are. Signals, not findings: a cross-origin
// base may be a deliberate CDN/asset root the recording
// cannot judge.
package basetag

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginBase = "basetag_cross_origin_base"
	VerdictHTTPBase        = "basetag_http_base"
	VerdictSameOriginBase  = "basetag_same_origin_base"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Quote-aware: a quoted attribute value may contain '>'.
var baseRe = regexp.MustCompile(`(?is)<base\b(?:[^>"']|"[^"]*"|'[^']*')*>`)

// Entry is one aggregated basetag signal. Shapes carries
// "base:cross-origin" style shapes only — never base URLs
// or hosts.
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
	// One entry, one line: control characters in a label,
	// method or template must not inject fake detail
	// lines (wave 38).
	ids := cleanLabel(strings.Join(e.Identities, ", "))
	shapes := cleanLabel(strings.Join(e.Shapes, ", "))
	method, template := cleanLabel(e.Method), cleanLabel(e.Template)
	e.Method, e.Template = method, template
	switch e.Verdict {
	case VerdictCrossOriginBase:
		return fmt.Sprintf("%s %s carries a cross-origin <base href> (%s) — every relative link, form action and script on the page resolves to another host; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate asset root; fix if not: remove the base or point it same-origin, and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPBase:
		return fmt.Sprintf("%s %s is https but its <base href> (%s) is http — every relative URL on the page downgrades to a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the base is intended; fix if confirmed: use the https base and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin <base href> (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories base-tag shapes in served HTML
// responses, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := strings.ToUpper(cleanLabel(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := cleanLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		body = stripNonExecutable(stripHTMLComments(body))
		if !strings.Contains(strings.ToLower(body), "<base") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, tag := range baseRe.FindAllString(body, -1) {
			href, present := parseAttrs(tag)["href"]
			if !present {
				continue // target-only base: does not re-root
			}
			href = strings.TrimSpace(href)
			if href == "" {
				break // first href wins, even empty
			}
			_, cross, downgrade, ok := classify(page, href)
			if !ok {
				break // first href wins in browsers, even unusable
			}
			kind := "same-origin"
			if isRelativeRef(href) {
				kind = "relative"
			}
			if cross {
				kind = "cross-origin"
			}
			if downgrade {
				kind = "http"
			}
			shape := "base:" + kind
			loud := false
			if cross {
				add(ex, template, VerdictCrossOriginBase, true, shape)
				loud = true
			}
			if downgrade {
				add(ex, template, VerdictHTTPBase, true, shape)
				loud = true
			}
			if !loud {
				add(ex, template, VerdictSameOriginBase, false, shape)
			}
			break // only the first base href takes effect
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// isRelativeRef reports whether href carries no scheme and
// no authority, so it can only re-root within the page's
// own origin.
func isRelativeRef(href string) bool {
	u, err := url.Parse(normalizeRef(href))
	return err == nil && u.Scheme == "" && u.Host == ""
}

func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	u, err := url.Parse(normalizeRef(ref))
	if err != nil {
		return nil, false, false, false
	}
	resolved = page.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false, false
	}
	if resolved.Host == "" {
		return nil, false, false, false
	}
	cross = !sameHostPort(page, resolved)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!(isLoopbackHost(page.Hostname()) && isLoopbackHost(resolved.Hostname()))
	return resolved, cross, downgrade, true
}

func attrValue(tag, name string) string {
	return parseAttrs(tag)[name]
}

// sameHostPort reports whether two URLs share a host once
// default ports (https :443, http :80, leading zeros
// included) are folded away: https://h and https://h:443
// are the same origin, not a cross-origin base.
func sameHostPort(a, b *url.URL) bool {
	if normalizedPort(a) != normalizedPort(b) {
		return false
	}
	// Loopback spellings (localhost, 127.0.0.1, [::1],
	// integer/hex forms) name the same local machine: a
	// base that only respells it is not cross-origin
	// (wave 38). A different port still is.
	if isLoopbackHost(a.Hostname()) && isLoopbackHost(b.Hostname()) {
		return true
	}
	return normalizeHost(a.Hostname()) == normalizeHost(b.Hostname())
}

// normalizeHost folds host spellings browsers treat as one
// host: case, a trailing dot, percent-encoding, IP literal
// forms (including integer/hex/octal IPv4).
func normalizeHost(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if unescaped, err := url.PathUnescape(h); err == nil {
		h = strings.TrimSuffix(strings.ToLower(unescaped), ".")
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if ip, ok := parseBrowserIPv4(h); ok {
		return ip.String()
	}
	return h
}

func isLoopbackHost(host string) bool {
	h := normalizeHost(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// parseBrowserIPv4 parses the IPv4 spellings browsers accept
// beyond dotted decimal: one integer (2130706433), hex
// (0x7f.0.0.1) and octal (0177.0.0.1) parts, and short
// forms (127.1). Anything else reports false.
func parseBrowserIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		if digits == "" {
			digits = "0"
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil, false
		}
		values[i] = v
	}
	for _, v := range values[:len(values)-1] {
		if v > 255 {
			return nil, false
		}
	}
	last := values[len(values)-1]
	if last >= uint64(1)<<(8*(5-len(values))) {
		return nil, false
	}
	var addr [4]byte
	for i, v := range values[:len(values)-1] {
		addr[i] = byte(v)
	}
	remaining := 4 - (len(values) - 1)
	for i := 0; i < remaining; i++ {
		addr[3-i] = byte(last >> (8 * i))
	}
	return net.IPv4(addr[0], addr[1], addr[2], addr[3]), true
}

// cleanLabel collapses whitespace/control runs so a label
// cannot split aggregation by padding or inject lines.
func cleanLabel(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f
	}), " ")
}

func normalizedPort(u *url.URL) string {
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "" || port == "443" {
			return ""
		}
	case "http":
		if port == "" || port == "80" {
			return ""
		}
	}
	return port
}

// attrRe matches one attribute: exact name (data-href and
// friends never pose as href), then a double-quoted,
// single-quoted or unquoted value, or no value at all.
// Anchoring to start/whitespace/solidus and consuming
// quoted values whole keeps attribute lookalikes inside a
// quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

var nonExecutableOpenRe = regexp.MustCompile(`(?is)<(script|style|textarea|title|xmp|iframe|noembed|noframes|template|plaintext)\b(?:[^>"']|"[^"]*"|'[^']*')*>`)

// stripNonExecutable removes element content a browser does
// not parse as document markup: script/style/textarea/title
// text, template contents (nested templates included), and
// everything after <plaintext>. An unclosed element swallows
// the rest, as in a browser (wave 38).
func stripNonExecutable(body string) string {
	var out strings.Builder
	pos := 0
	for pos < len(body) {
		loc := nonExecutableOpenRe.FindStringSubmatchIndex(body[pos:])
		if loc == nil {
			out.WriteString(body[pos:])
			break
		}
		start, openEnd := pos+loc[0], pos+loc[1]
		name := strings.ToLower(body[pos+loc[2] : pos+loc[3]])
		out.WriteString(body[pos:start])
		if name == "plaintext" {
			return out.String()
		}
		closeRe := regexp.MustCompile(`(?is)</` + name + `\s*>`)
		end := -1
		if name == "template" {
			depth := 1
			scan := openEnd
			for scan < len(body) {
				openLoc := nonExecutableOpenRe.FindStringSubmatchIndex(body[scan:])
				closeLoc := closeRe.FindStringIndex(body[scan:])
				if closeLoc == nil {
					break
				}
				if openLoc != nil && openLoc[0] < closeLoc[0] &&
					strings.EqualFold(body[scan+openLoc[2]:scan+openLoc[3]], "template") {
					depth++
					scan += openLoc[1]
					continue
				}
				depth--
				scan += closeLoc[1]
				if depth == 0 {
					end = scan
					break
				}
			}
		} else if closeLoc := closeRe.FindStringIndex(body[openEnd:]); closeLoc != nil {
			end = openEnd + closeLoc[1]
		}
		if end < 0 {
			return out.String()
		}
		pos = end
	}
	return out.String()
}

// stripHTMLComments removes <!-- ... --> spans (an
// unterminated comment swallows the rest, as in a browser)
// so commented-out markup is not inventoried as served.
func stripHTMLComments(body string) string {
	for {
		start := strings.Index(body, "<!--")
		if start < 0 {
			return body
		}
		end := strings.Index(body[start+4:], "-->")
		if end < 0 {
			return body[:start]
		}
		body = body[:start] + body[start+4+end+3:]
	}
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if special {
		// https:host and https:/host are https://host
		// to a browser (wave 38). Three or more slashes
		// keep the pinned unusable reading.
		colon := strings.Index(ref, ":")
		rest := ref[colon+1:]
		slashes := len(rest) - len(strings.TrimLeft(rest, "/\\"))
		if slashes <= 2 && strings.TrimLeft(rest, "/\\") != "" {
			ref = ref[:colon+1] + "//" + strings.TrimLeft(rest, "/\\")
		}
	}
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return ref
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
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
		if seg == "" {
			continue
		}
		seg = cleanLabel(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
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
