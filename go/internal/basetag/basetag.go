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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictCrossOriginBase = "basetag_cross_origin_base"
	VerdictHTTPBase        = "basetag_http_base"
	VerdictSameOriginBase  = "basetag_same_origin_base"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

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
	ids := cleanLabel(strings.Join(dedupeReview(scrubLabels(e.Identities)), ", "))
	shapes := cleanLabel(strings.Join(dedupeReview(scrubLabels(e.Shapes)), ", "))
	method, template := normalizeMethod(e.Method), scrubTemplate(e.Template)
	e.Method, e.Template = method, template
	statuses := cleanStatusesReview(e.Statuses)
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	switch e.Verdict {
	case VerdictCrossOriginBase:
		return fmt.Sprintf("%s %s carries a cross-origin <base href> (%s) — every relative link, form action and script on the page resolves to another host; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate asset root; fix if not: remove the base or point it same-origin, and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, hits, ids, statuses)
	case VerdictHTTPBase:
		return fmt.Sprintf("%s %s is https but its <base href> (%s) is http — every relative URL on the page downgrades to a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the base is intended; fix if confirmed: use the https base and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, hits, ids, statuses)
	case VerdictSameOriginBase:
		return fmt.Sprintf("%s %s carries a same-origin <base href> (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged <base href> signal (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, hits, ids, statuses)
	}
}

// Analyze inventories base-tag shapes in served HTML
// responses, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
		origin := originKeyReview(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := scrubLabel(capLabel(cleanLabel(ex.IdentityLabel), 128)); label != "" {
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
		if !strings.Contains(asciiLower(body), "<base") {
			continue
		}
		page, err := parseURLLoose(ex.URL)
		if err != nil || page.Host == "" || !validPort(page) ||
			!strings.EqualFold(page.Scheme, "http") &&
				!strings.EqualFold(page.Scheme, "https") ||
			!browserHostOK(page.Hostname()) {
			continue // only an http(s) page a browser loads
		}
		template := templateOf(ex.URL)

		href, present := firstBaseHref(body)
		if !present {
			continue
		}
		// Only C0 controls and ASCII space trim from a
		// URL reference; a leading NBSP makes it a
		// relative reference, not an absolute one.
		if normalizeRef(href) == "" {
			continue // first href wins, even empty
		}
		resolved, cross, downgrade, ok := classify(page, href)
		if !ok {
			continue // first href wins in browsers, even unusable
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
		if resolved != nil && resolved.User != nil {
			// Relative references inherit the base
			// URL's credentials (2026-12-29); record
			// the category, never the value.
			shape += ":credentials"
		}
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
	}
	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = capStrings(sortedKeys(g.identities), 64)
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

// isRelativeRef reports whether href carries no scheme and
// no authority, so it can only re-root within the page's
// own origin.
func isRelativeRef(href string) bool {
	ref := normalizeRef(href)
	u, err := parseURLLoose(ref)
	if err != nil {
		// A colon in the first path segment (a leading
		// NBSP or digit before it) is a relative path
		// to a browser; Go's parser rejects the
		// spelling outright.
		return !hasSchemePrefix(ref) && !strings.HasPrefix(ref, "//")
	}
	return u.Scheme == "" && u.Host == ""
}

// hasSchemePrefix reports whether ref starts with a
// valid scheme followed by a colon.
func hasSchemePrefix(ref string) bool {
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		switch {
		case c == ':':
			return i > 0
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return false
}

func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	normalized := normalizeRef(ref)
	u, err := parseURLLoose(normalized)
	if err != nil {
		if isRelativeRef(ref) {
			// Relative path Go cannot spell (see
			// isRelativeRef): same-origin by
			// construction.
			return page, false, false, true
		}
		return nil, false, false, false
	}
	resolved = page.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false, false
	}
	if resolved.Host == "" || !validPort(resolved) ||
		!browserHostOK(resolved.Hostname()) {
		return nil, false, false, false
	}
	cross = !sameHostPort(page, resolved)
	// http loopback is potentially trustworthy, never a
	// downgrade — whichever side of the page it sits on
	// (wave 40, mirroring sri mixed content).
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!isLoopbackHost(resolved.Hostname())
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
	// Fullwidth and ideographic-dot spellings fold to the
	// host a browser's IDNA mapping loads from, format
	// padding drops, trailing dots fold, and a punycode
	// label compares as the unicode label it encodes —
	// otherwise one host false-flags as cross-origin
	// (wave 40, mirroring sri canonicalHost).
	// One trailing dot folds; two are a distinct host
	// (wave9 BQ, relguard/targetblank convention), so
	// app.example.test.. never pools with the plain host.
	h := foldHostLookalikes(
		strings.ToLower(strings.TrimSpace(host)))
	if unescaped, err := url.PathUnescape(h); err == nil {
		h = foldHostLookalikes(strings.ToLower(unescaped))
	}
	h = strings.TrimSuffix(h, ".")
	if strings.HasSuffix(h, ".") {
		return h // double-dot host: distinct, not IPv4-folded
	}
	if ip, candidate, valid := parseWHATWGIPv4(h); candidate && valid {
		return ip.String()
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if strings.Contains(h, "xn--") {
		labels := strings.Split(h, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		h = strings.Join(labels, ".")
	}
	return h
}

// browserHostOK reports whether a browser accepts the
// host at all: no percent/zone spellings, and an
// IPv4-candidate host (999.1.1.1, example.123) must parse
// as IPv4 or nothing loads from it (wave 40).
func browserHostOK(host string) bool {
	if strings.Contains(host, "%") {
		return false
	}
	folded := strings.TrimSuffix(foldHostLookalikes(
		strings.ToLower(host)), ".")
	if unescaped, err := url.PathUnescape(folded); err == nil {
		folded = unescaped
	}
	_, candidate, valid := parseWHATWGIPv4(folded)
	return !candidate || valid
}

// parseURLLoose is url.Parse plus the browser's
// percent-decoded-host reading (https://%63dn.example
// loads from cdn.example), mirroring sri wave 29.
func parseURLLoose(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		if strings.HasPrefix(raw, "//") {
			i = -1
		} else {
			return parsed, err
		}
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
		return parsed, err
	}
	for _, r := range decoded {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) ||
			r == '.' || r == '-' || r == '_' ||
			r == ':' || r == '[' || r == ']') {
			return parsed, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

func isLoopbackHost(host string) bool {
	h := normalizeHost(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// cleanLabel collapses whitespace/control runs so a label
// cannot split aggregation by padding or inject lines.
func cleanLabel(s string) string {
	// Lookalike padding (zero-width, fullwidth, NBSP)
	// must not split one identity in two (wave 40).
	s = foldLookalikes(s, false)
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || unicode.IsSpace(r)
	}), " ")
}

// normalizeMethod folds a method for aggregation: padding
// inside it drops, lookalikes fold, secret shapes redact.
func normalizeMethod(method string) string {
	if secretShaped(method) {
		return scrubLabel(cleanLabel(method))
	}
	method = foldLookalikes(method, false)
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, method)
	return scrubLabel(capLabel(strings.ToUpper(method), 32))
}

func capStrings(values []string, max int) []string {
	if len(values) > max {
		return values[:max]
	}
	return values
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

// firstBaseHref returns the href of the first <base>
// element a browser would honour: HTML content only (a
// base inside svg/math foreign content is an unknown
// element there, while one at an integration point or
// after a breakout element is HTML again), never inside
// comments, bogus comments, raw-text/RCDATA elements
// (script, style, textarea, title, noscript and
// friends), template content, or after <plaintext>.
// One linear pass: comment markers inside script text
// and script tags inside comments cannot delete or
// invent a base the way the old two-pass strip could
// (wave 11).
func firstBaseHref(body string) (string, bool) {
	lower := asciiLower(body)
	type context struct {
		name        string
		integration bool
	}
	var stack []context
	// Review 2026-12-28 second pass: inside a <select>
	// the parser is in "in select" insertion mode,
	// where a <base> token is ignored outright.
	inSelect := false
	// "In frameset" mode (2026-12-29b) likewise ignores
	// a base token, as does content after a frameset.
	framesetDepth := 0
	framesetDone := false
	inForeign := func() bool {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].integration {
				return false
			}
			if stack[i].name == "svg" || stack[i].name == "math" {
				return true
			}
		}
		return false
	}
	i := 0
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return "", false
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			rest := body[i:]
			switch {
			case strings.HasPrefix(rest, "<!-->"):
				i += len("<!-->")
			case strings.HasPrefix(rest, "<!--->"):
				i += len("<!--->")
			default:
				end := commentEnd(body, i+4)
				if end < 0 {
					return "", false
				}
				i = end
			}
			continue
		case inForeign() && strings.HasPrefix(body[i:], "<![CDATA["):
			end := strings.Index(body[i+9:], "]]>")
			if end < 0 {
				return "", false
			}
			i += 9 + end + 3
			continue
		case i+2 < len(body) && body[i+1] == '/' && isASCIILetter(body[i+2]):
			j := i + 2
			for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '/' && body[j] != '>' {
				j++
			}
			name := lower[i+2 : j]
			i = skipTagRest(body, j)
			if name == "select" && !inForeign() {
				inSelect = false
			}
			if name == "frameset" && !inForeign() && framesetDepth > 0 {
				framesetDepth--
				if framesetDepth == 0 {
					framesetDone = true
				}
			}
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k].name == name {
					stack = stack[:k]
					break
				}
			}
			continue
		case i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?' || body[i+1] == '/'):
			// Doctype or bogus comment: to the first '>'.
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				return "", false
			}
			i += end + 1
			continue
		case i+1 >= len(body) || !isASCIILetter(body[i+1]):
			i++
			continue
		}
		name, attrs, next, selfClosing, ok := parseTag(body, i)
		if !ok {
			return "", false // EOF inside the tag: never emitted
		}
		i = next
		if inForeign() {
			switch {
			case breakoutElements[name] ||
				name == "font" && (hasAttr(attrs, "color") || hasAttr(attrs, "face") || hasAttr(attrs, "size")):
				stack = nil // breakout: HTML again
				// fall through to HTML handling below
			case name == "svg" || name == "math":
				if !selfClosing {
					stack = append(stack, context{name: name})
				}
				continue
			case isIntegrationPoint(name, attrs):
				if !selfClosing {
					stack = append(stack, context{name: name, integration: true})
				}
				continue
			case name == "template":
				i = skipTemplate(body, lower, i)
				continue
			case rawTextElements[name] && !selfClosing:
				i = rawTextClose(body, lower, i, name)
				continue
			default:
				continue // foreign element: never a document base
			}
		}
		if inSelect && (name == "input" || name == "keygen" ||
			name == "textarea" || name == "table") {
			inSelect = false // these pop the select element
		}
		switch {
		case name == "plaintext" && !inSelect &&
			framesetDepth == 0 && !framesetDone:
			return "", false // the rest is text
		case name == "select" && framesetDepth == 0 && !framesetDone:
			// A nested <select> start tag is treated
			// as its end tag in "in select" mode.
			inSelect = !inSelect
		case name == "frameset" && !inSelect && !framesetDone:
			framesetDepth++
		case name == "base":
			if href, present := attrs["href"]; present && !inSelect &&
				framesetDepth == 0 && !framesetDone {
				return href, true
			}
			// target-only base does not re-root; keep looking
		case name == "svg" || name == "math":
			// Ignored in "in select" mode, like base.
			if !selfClosing && !inSelect {
				stack = append(stack, context{name: name})
			}
		case name == "template":
			i = skipTemplate(body, lower, i)
		case rawTextElements[name]:
			i = rawTextClose(body, lower, i, name)
		}
	}
	return "", false
}

var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true,
	"title": true, "xmp": true, "iframe": true,
	"noembed": true, "noframes": true, "noscript": true,
}

// breakoutElements pop out of svg/math foreign content
// back to HTML when a browser meets them there.
var breakoutElements = map[string]bool{
	"b": true, "big": true, "blockquote": true, "body": true,
	"br": true, "center": true, "code": true, "dd": true,
	"div": true, "dl": true, "dt": true, "em": true,
	"embed": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"hr": true, "i": true, "img": true, "li": true,
	"listing": true, "menu": true, "meta": true, "nobr": true,
	"ol": true, "p": true, "pre": true, "ruby": true,
	"s": true, "small": true, "span": true, "strong": true,
	"strike": true, "sub": true, "sup": true, "table": true,
	"tt": true, "u": true, "ul": true, "var": true,
}

func hasAttr(attrs map[string]string, name string) bool {
	_, ok := attrs[name]
	return ok
}

// isIntegrationPoint reports HTML integration points and
// MathML text integration points inside foreign content.
func isIntegrationPoint(name string, attrs map[string]string) bool {
	switch name {
	case "foreignobject", "desc", "title",
		"mi", "mo", "mn", "ms", "mtext":
		return true
	case "annotation-xml":
		enc := strings.ToLower(strings.Trim(attrs["encoding"], " \t\n\f\r"))
		return enc == "text/html" || enc == "application/xhtml+xml"
	}
	return false
}

// commentEnd returns the index just past a comment close
// (--> or the incorrectly-closed --!>) at or after from,
// or -1 if the comment never closes.
func commentEnd(body string, from int) int {
	plain := strings.Index(body[from:], "-->")
	bang := strings.Index(body[from:], "--!>")
	switch {
	case plain < 0 && bang < 0:
		return -1
	case bang >= 0 && (plain < 0 || bang < plain):
		return from + bang + len("--!>")
	default:
		return from + plain + len("-->")
	}
}

// parseTag parses one opening tag at start: name,
// attributes (first duplicate winning, values
// entity-decoded, an attribute directly after a quoted
// value still recognised as browsers recover it), the
// index just past '>', whether it spelled a self-closing
// "/>", and whether it closed at all.
func parseTag(body string, start int) (string, map[string]string, int, bool, bool) {
	i := start + 1
	nameStart := i
	for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '/' && body[i] != '>' {
		i++
	}
	name := asciiLower(body[nameStart:i])
	attrs := map[string]string{}
	for i < len(body) {
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		if i >= len(body) {
			break
		}
		if body[i] == '>' {
			return name, attrs, i + 1, false, true
		}
		if body[i] == '/' {
			if i+1 < len(body) && body[i+1] == '>' {
				return name, attrs, i + 2, true, true
			}
			i++
			continue
		}
		attrStart := i
		for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '/' && body[i] != '>' {
			i++
		}
		attrName := asciiLower(body[attrStart:i])
		for i < len(body) && isHTMLSpace(body[i]) {
			i++
		}
		value := ""
		if i < len(body) && body[i] == '=' {
			i++
			for i < len(body) && isHTMLSpace(body[i]) {
				i++
			}
			if i < len(body) && (body[i] == '"' || body[i] == '\'') {
				quote := body[i]
				i++
				valueStart := i
				for i < len(body) && body[i] != quote {
					i++
				}
				value = body[valueStart:i]
				if i < len(body) {
					i++
				}
			} else {
				valueStart := i
				for i < len(body) && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				value = body[valueStart:i]
			}
		}
		if attrName != "" {
			if _, seen := attrs[attrName]; !seen {
				attrs[attrName] = html.UnescapeString(value)
			}
		}
	}
	return name, attrs, i, false, false
}

// parseAttrs returns a tag string's attributes.
func parseAttrs(tag string) map[string]string {
	if !strings.HasPrefix(tag, "<") {
		tag = "<x " + tag + ">"
	}
	_, attrs, _, _, _ := parseTag(tag, 0)
	return attrs
}

// skipTagRest returns the index just past the '>' ending
// a tag whose name ends at from, honouring quoted
// attribute values; len(body) if it never closes.
func skipTagRest(body string, from int) int {
	for i := from; i < len(body); i++ {
		switch body[i] {
		case '"', '\'':
			quote := body[i]
			i++
			for i < len(body) && body[i] != quote {
				i++
			}
		case '>':
			return i + 1
		}
	}
	return len(body)
}

func tagNameEnds(body string, pos int) bool {
	return pos >= len(body) || isHTMLSpace(body[pos]) ||
		body[pos] == '/' || body[pos] == '>'
}

// rawTextClose returns the index just past a raw-text
// element's closing tag (len(body) if it never closes,
// swallowing the rest as a browser does).
func rawTextClose(body, lower string, i int, name string) int {
	if name == "script" {
		return scriptClose(body, lower, i)
	}
	needle := "</" + name
	for {
		idx := strings.Index(lower[i:], needle)
		if idx < 0 {
			return len(body)
		}
		pos := i + idx
		if tagNameEnds(body, pos+len(needle)) {
			return skipTagRest(body, pos+len(needle))
		}
		i = pos + len(needle)
	}
}

// scriptClose finds a script element's close under the
// script-data escaped states: after <!-- a nested
// <script> double-escapes and the next </script> only
// ends the double escape; --> ends the escape.
func scriptClose(body, lower string, i int) int {
	escaped, doubleEscaped := false, false
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		dash := -1
		if escaped && !doubleEscaped {
			dash = strings.Index(body[i:], "-->")
		}
		if dash >= 0 && (lt < 0 || dash < lt) {
			escaped = false
			i += dash + len("-->")
			continue
		}
		if lt < 0 {
			break
		}
		pos := i + lt
		switch {
		case strings.HasPrefix(body[pos:], "<!--"):
			escaped = true
			i = pos + len("<!--")
		case strings.HasPrefix(lower[pos:], "</script") &&
			tagNameEnds(body, pos+len("</script")):
			if doubleEscaped {
				doubleEscaped = false
				i = skipTagRest(body, pos+len("</script"))
				continue
			}
			return skipTagRest(body, pos+len("</script"))
		case escaped && !doubleEscaped &&
			strings.HasPrefix(lower[pos:], "<script") &&
			tagNameEnds(body, pos+len("<script")):
			doubleEscaped = true
			i = pos + len("<script")
		default:
			i = pos + 1
		}
	}
	return len(body)
}

// skipTemplate skips template content in one pass,
// tracking nesting and stepping over comments and
// raw-text elements whose text may spell a fake
// </template>.
func skipTemplate(body, lower string, i int) int {
	depth := 1
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return len(body)
		}
		i += lt
		switch {
		case strings.HasPrefix(body[i:], "<!--"):
			rest := body[i:]
			switch {
			case strings.HasPrefix(rest, "<!-->"):
				i += len("<!-->")
			case strings.HasPrefix(rest, "<!--->"):
				i += len("<!--->")
			default:
				end := commentEnd(body, i+4)
				if end < 0 {
					return len(body)
				}
				i = end
			}
		case strings.HasPrefix(lower[i:], "</template") &&
			tagNameEnds(body, i+len("</template")):
			depth--
			i = skipTagRest(body, i+len("</template"))
			if depth == 0 {
				return i
			}
		case strings.HasPrefix(lower[i:], "<template") &&
			tagNameEnds(body, i+len("<template")):
			depth++
			i = skipTagRest(body, i+len("<template"))
		default:
			advanced := false
			if i+1 < len(body) && isASCIILetter(body[i+1]) {
				j := i + 1
				for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '/' && body[j] != '>' {
					j++
				}
				if name := lower[i+1 : j]; rawTextElements[name] {
					i = rawTextClose(body, lower, skipTagRest(body, j), name)
					advanced = true
				}
			}
			if !advanced {
				i++
			}
		}
	}
	return i
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isASCIILetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// validPort reports whether the URL port, if present, is
// one a browser accepts (0-65535); :99999 rejects the
// whole URL, so such a base never re-roots the page.
func validPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
}

// scrubLabel redacts a secret-shaped identity, method or
// shape as a stable hash: distinct secrets stay distinct
// without the value ever printing (wave 11, mirroring
// sri). Ordinary labels pass through unchanged.
func scrubLabel(s string) string {
	if s == "" || !secretShaped(s) {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

func scrubLabels(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, scrubLabel(capLabel(cleanLabel(v), 128)))
	}
	return out
}

// scrubTemplate folds each template segment for Detail:
// token-shaped segments redact, control bytes cannot
// inject lines, a normal template renders unchanged.
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		seg = cleanLabel(seg)
		if name, _, ok := strings.Cut(seg, "="); ok &&
			credentialSegmentName(name) {
			seg = strings.ToLower(name) + "={redacted}"
		} else if secretShaped(seg) {
			seg = "{redacted}"
		} else {
			seg = foldSegmentReview(seg)
		}
		parts[i] = capLabel(seg, 128)
	}
	return strings.Join(parts, "/")
}

func credentialSegmentName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "password", "passwd", "pwd", "token", "secret", "api_key",
		"apikey", "access_token", "session", "session_id",
		"credential", "credentials", "authorization", "auth":
		return true
	}
	return false
}

func secretShaped(s string) bool {
	lower := strings.ToLower(foldExtraString(s))
	if strings.ContainsAny(lower, ",;") {
		return true
	}
	for _, prefix := range []string{
		"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "rk_live",
		"sk-live-", "sk_live_", "sk-test-", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxs-", "akia", "asia", "aiza", "-----begin",
		"password=", "passwd=", "pwd=", "token=", "secret=",
		"api_key=", "apikey=", "access_token=", "session=",
		"session_id=", "credential=", "authorization=", "auth=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == '/' || r == ':' || r == '|' || r == ',' || r == ';'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.Index(field, "@"); at > 0 {
			return true
		}
	}
	return false
}

// capLabel truncates to at most max bytes without
// splitting a multi-byte rune.
func capLabel(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if special {
		// https:host and https:/host are https://host
		// to a browser (wave 38). Three or more slashes
		// keep the pinned unusable reading.
		colon := strings.Index(ref, ":")
		rest := ref[colon+1:]
		if strings.HasPrefix(rest, "?") || strings.HasPrefix(rest, "#") ||
			strings.HasPrefix(rest, ".") {
			// https:?q, https:#f and https:. are
			// same-document references, not an
			// authority named "?" or "." (wave 40).
			return rest
		}
		slashes := len(rest) - len(strings.TrimLeft(rest, "/\\"))
		if slashes <= 2 && strings.TrimLeft(rest, "/\\") != "" {
			ref = ref[:colon+1] + "//" + strings.TrimLeft(rest, "/\\")
		}
	}
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		// Review 2026-12-28: four or more leading
		// slashes still name an authority to a browser
		// (////evil.example.test/ loads from that
		// host), not a same-origin path.
		rest := ref[2:]
		if len(rest) >= 2 && (rest[0] == '/' || rest[0] == '\\') &&
			(rest[1] == '/' || rest[1] == '\\') {
			rest = strings.TrimLeft(rest, "/\\")
		}
		ref = "//" + rest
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

// isInvisibleRune reports zero-width, bidi-control,
// soft-hyphen and variation-selector runes: padding that
// must not split one identity or method into two, nor
// ride into a report as spoofing bytes.
func isInvisibleRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x2069 ||
		r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0100 && r <= 0xe01ef ||
		r == 0xfeff || r == 0x00ad || r == 0x061c || r == 0x180e
}

// homoglyphs folds Cyrillic/Greek letters that render as
// Latin ones to the letter they imitate, so a lookalike
// spelling cannot split one identity or route in two
// (the exposure/shadow direction; a legitimately
// non-Latin name partially folds — deliberate tradeoff).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

// foldLookalikes folds fullwidth ASCII to ASCII, drops
// invisible/format runes and folds homoglyph letters.
// Ideographic/fullwidth full stops fold to '.' only when
// dot is set (host spellings a browser's IDNA mapping
// treats as label separators).
func foldLookalikes(s string, dot bool) string {
	return foldLookalikesMode(s, dot, true)
}

// foldHostLookalikes is foldLookalikes without homoglyph
// folding: a Cyrillic homograph host is a different host
// a browser loads from, not the Latin one it imitates.
func foldHostLookalikes(s string) string {
	return foldLookalikesMode(s, true, false)
}

func foldLookalikesMode(s string, dot, homoglyph bool) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isInvisibleRune(r):
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case dot && (r == 0x3002 || r == 0xff61):
			return '.'
		}
		if homoglyph {
			if folded, ok := homoglyphs[r]; ok {
				return folded
			}
			return foldExtraRune(r)
		}
		return r
	}, s)
}

// parseWHATWGIPv4 parses the IPv4 spellings browsers
// accept (127.1, 0177.0.0.1, 0x7f000001, 2130706433).
// candidate reports whether the host ends in a number and
// so is read as an IPv4 attempt at all; a candidate that
// is not valid (999.1.1.1, example.123) is a host a
// browser rejects outright.
func parseWHATWGIPv4(host string) (ip net.IP, candidate, valid bool) {
	if strings.Contains(host, ":") {
		return nil, false, false // IPv6 literal, not IPv4
	}
	parts := strings.Split(host, ".")
	check := parts
	if len(check) > 1 && check[len(check)-1] == "" {
		check = check[:len(check)-1]
	}
	last := check[len(check)-1]
	if last == "" {
		return nil, false, false
	}
	if _, ok := parseIPv4Number(last); !ok && !isAllDigits(last) {
		return nil, false, false
	}
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return nil, true, false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, true, false
		}
		n, ok := parseIPv4Number(part)
		if !ok {
			return nil, true, false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return nil, true, false
		}
	}
	if nums[len(nums)-1] >= uint64(1)<<(8*(5-len(nums))) {
		return nil, true, false
	}
	addr := nums[len(nums)-1]
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)), true, true
}

// parseIPv4Number parses one WHATWG IPv4 part: 0x-prefixed
// hex, leading-zero octal, otherwise decimal. Values cap
// above 2^32 so range checks still reject them.
func parseIPv4Number(s string) (uint64, bool) {
	radix := uint64(10)
	switch {
	case len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
		radix, s = 16, s[2:]
	case len(s) >= 2 && s[0] == '0':
		radix, s = 8, s[1:]
	}
	if s == "" {
		return 0, true // "0x" and "0" both read as zero
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		var d uint64
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= radix {
			return 0, false
		}
		if n <= 0xffffffff {
			n = n*radix + d
		}
	}
	return n, true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492) so it compares equal to its unicode
// spelling. Bounded and total: any malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		// Bias adaptation (RFC 3492 section 6.1).
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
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
		if name, _, ok := strings.Cut(seg, "="); ok &&
			credentialSegmentName(name) {
			parts = append(parts, strings.ToLower(name)+"={redacted}")
		} else if secretShaped(seg) {
			parts = append(parts, "{redacted}")
		} else if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, foldSegmentReview(seg))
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
