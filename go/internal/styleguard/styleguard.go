// Package styleguard inventories CSS shapes in recorded
// responses: <style> blocks and inline style attributes
// in HTML, and served stylesheets (text/css or a .css
// path).
//
// Why it matters: a stylesheet is code-adjacent. An
// @import over http lets a network attacker rewrite the
// page's presentation — clickjacking overlays, credential
// -form restyling, exfiltration via attribute selectors —
// and a cross-origin @import hands that power to a third
// party permanently. expression() and javascript: URLs
// are legacy script-execution shapes inside CSS. A plain
// url(http://...) reference from an https page is mixed
// content the browser blocks or upgrades — inventoried
// quietly as breakage/downgrade surface.
//
// Verdicts:
//   - styleguard_http_import (loud): @import of an http
//     stylesheet on a non-loopback host.
//   - styleguard_dangerous_css (loud): expression() or a
//     javascript: url() in CSS.
//   - styleguard_cross_origin_import (quiet): @import of
//     an https stylesheet from another host — third-party
//     presentation control, inventoried.
//   - styleguard_http_url_in_https (quiet): url(http://)
//     reference (outside @import) on an https page.
//   - styleguard_same_origin_import (quiet): same-host
//     https (or loopback http) @import — the ordinary
//     shape.
//
// Context (style-block/inline-style/served-css), feature
// and origin categories are recorded; stylesheet URLs,
// hosts and CSS bodies never are. CSS comments are
// stripped before judging, so a commented-out @import is
// not a shape. Signals, not findings: a cross-origin
// font import may be a deliberate, pinned dependency.
package styleguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPImport        = "styleguard_http_import"
	VerdictDangerousCSS      = "styleguard_dangerous_css"
	VerdictCrossOriginImport = "styleguard_cross_origin_import"
	VerdictHTTPURLInHTTPS    = "styleguard_http_url_in_https"
	VerdictSameOriginImport  = "styleguard_same_origin_import"
)

// maxBodyScan bounds the HTML/CSS scanned per response.
const maxBodyScan = 256 * 1024

var (
	// References are string placeholders (\x01N\x02, see
	// lexCSS) or unquoted text. url(/expression( are
	// function tokens: the parenthesis must be immediate,
	// so url ( and expression ( are inert shapes.
	// An @import target is a string or a url() token:
	// a bare @import http://... or @import url (...)
	// (space before the parenthesis) is invalid CSS a
	// browser drops, not an import.
	importRe = regexp.MustCompile(
		`(?is)@import\s*(?:url\(\s*(?:\x01([0-9]+)\x02|([^\s;)"']+))\s*\)|\x01([0-9]+)\x02)`)
	urlRe = regexp.MustCompile(
		`(?is)(?:^|[^a-zA-Z0-9_-])url\(\s*(?:\x01([0-9]+)\x02|([^)]*))\)`)
	// An @namespace URI is a name, never fetched: the
	// url() inside it is not a reference.
	namespaceRe = regexp.MustCompile(
		`(?is)@namespace[^a-zA-Z0-9_;{-][^;{]*(?:;|\{)`)
	expressionRe = regexp.MustCompile(
		`(?is)(?:^|[^a-zA-Z0-9_-])expression\(`)
)

// Entry is one aggregated styleguard signal. Shapes
// carries "style-block:import:http" style shapes only —
// never stylesheet URLs, hosts or CSS bodies.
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
	method := reviewMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	ids := strings.Join(reviewDedupeLabels(e.Identities), ", ")
	shapeList := []string{}
	for _, s := range e.Shapes {
		shapeList = append(shapeList, reviewScrubShape(s))
	}
	shapes := strings.Join(shapeList, ", ")
	hits := reviewClampNonNeg(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictHTTPImport:
		return fmt.Sprintf("%s %s imports a stylesheet (%s) over http — a network attacker can rewrite the page's presentation; %d hit(s), identities %s, statuses %v — signal only: confirm the import is intended; fix if confirmed: import over https same-origin",
			method, template, shapes, hits, ids, statuses)
	case VerdictDangerousCSS:
		return fmt.Sprintf("%s %s carries CSS (%s) with expression() or a javascript: url() — legacy script-execution shapes inside a stylesheet; %d hit(s), identities %s, statuses %v — signal only: confirm the CSS is first-party; fix if confirmed: remove the expression/javascript: shape",
			method, template, shapes, hits, ids, statuses)
	case VerdictCrossOriginImport:
		return fmt.Sprintf("%s %s imports a stylesheet (%s) cross-origin over https — a third party controls part of the page's presentation; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictHTTPURLInHTTPS:
		return fmt.Sprintf("%s %s references url(http://) (%s) from an https page — mixed content the browser blocks or upgrades; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictSameOriginImport:
		return fmt.Sprintf("%s %s imports a same-origin stylesheet (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s carries CSS (%s) with an unrecognised verdict — not judged; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
}

// Analyze inventories CSS shapes in served responses,
// loud first, then method, template and verdict. Hits
// count occurrences of each shape.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethod(ex.Method)
		pageURL, _ := review28bParsePage(ex.URL)
		origin := ""
		if pageURL != nil {
			origin = reviewOrigin(pageURL)
		}
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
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
		if id := normalizeLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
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
		page, err := review28bParsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		type chunk struct {
			context, css string
			base         *url.URL
		}
		var chunks []chunk
		if isServedCSS(ex, page) {
			chunks = append(chunks, chunk{"served-css", body, page})
		} else {
			// Only markup a browser acts on: style blocks
			// and exact style attributes on real tags.
			// Commented, templated, raw-text or quoted
			// lookalikes (data-style, title text) are inert.
			// A <base href> rebases the relative CSS
			// references that follow it (2026-12-29
			// review): the first base element with an href
			// sets the document base for later chunks,
			// earlier chunks keep the page URL, and a
			// non-http(s) or unparseable href leaves the
			// base at the page, as browsers do.
			// An <iframe srcdoc> carries a nested HTML
			// document the browser renders (2026-12-29b
			// review): its style blocks and inline styles
			// are fetched exactly like the outer page's,
			// so collection recurses into srcdoc (depth
			// capped; each level is an attribute value
			// inside the last, so nesting shrinks fast).
			// The nested document inherits the base in
			// effect at the iframe, and its own first
			// <base href> rebases from there.
			var collect func(doc string, startBase *url.URL, depth int)
			collect = func(doc string, startBase *url.URL, depth int) {
				base := startBase
				baseSeen := false
				for _, tag := range scanTags(doc) {
					if tag.name == "style" && styleApplies(tag) {
						chunks = append(chunks, chunk{"style-block", tag.content, base})
					}
					if value, ok := tag.attrs["style"]; ok && value != "" {
						chunks = append(chunks, chunk{"inline-style", value, base})
					}
					if tag.name == "base" && !baseSeen {
						if href, ok := tag.attrs["href"]; ok {
							baseSeen = true
							if resolved, err := resolveRef(startBase, trimC0Space(href)); err == nil &&
								(resolved.Scheme == "http" || resolved.Scheme == "https") &&
								resolved.Host != "" {
								base = resolved
							}
						}
					}
					if tag.name == "iframe" && depth < 8 {
						if srcdoc, ok := tag.attrs["srcdoc"]; ok && srcdoc != "" {
							collect(srcdoc, base, depth+1)
						}
					}
				}
			}
			collect(body, page, 0)
		}

		for _, c := range chunks {
			// Keyword prefilter before lexing: escape-only
			// spellings still carry a backslash.
			lower := asciiLower(c.css)
			if !strings.Contains(lower, "import") &&
				!strings.Contains(lower, "url") &&
				!strings.Contains(lower, "expression") &&
				!strings.Contains(lower, "image-set") &&
				!strings.Contains(c.css, "\\") {
				continue
			}
			css, literals := lexCSS(c.css)

			// @import first; remember its spans so the
			// url() inside an import is not double-counted
			// as a plain http url reference. @namespace
			// spans suppress their never-fetched URI too.
			var importSpans [][2]int
			for _, loc := range namespaceRe.FindAllStringIndex(css, -1) {
				importSpans = append(importSpans, [2]int{loc[0], loc[1]})
			}
			for _, loc := range importRe.FindAllStringSubmatchIndex(css, -1) {
				// @importx is a different at-rule, not an import.
				if at := loc[0] + len("@import"); at < len(css) &&
					(css[at] == '-' || css[at] == '_' ||
						css[at] >= 'a' && css[at] <= 'z' ||
						css[at] >= 'A' && css[at] <= 'Z' ||
						css[at] >= '0' && css[at] <= '9') {
					continue
				}
				importSpans = append(importSpans, [2]int{loc[0], loc[1]})
				// @import is not a declaration: inside a
				// style attribute it is invalid and never
				// fetched (its url() is still suppressed
				// below via importSpans).
				if c.context == "inline-style" {
					continue
				}
				// An @import must precede every other rule
				// (except @charset and empty @layer
				// statements) and cannot nest inside a
				// conditional group: a late or nested
				// @import is dropped and never fetched
				// (wave 42).
				if !importPreambleOK(css, loc[0]) {
					continue
				}
				placeholder := groupAt(css, loc, 1)
				if placeholder == "" {
					placeholder = groupAt(css, loc, 3)
				}
				ref := cssRef(literals, placeholder, groupAt(css, loc, 2))
				ref = trimC0Space(ref)
				if ref == "" || strings.Contains(ref, "\x00") ||
					strings.HasPrefix(asciiLower(ref), "data:") {
					continue
				}
				resolved, cross, ok := classify(page, c.base, ref)
				if !ok {
					continue
				}
				plainHTTP := strings.EqualFold(resolved.Scheme, "http") &&
					!isLoopback(resolved.Hostname())
				switch {
				case plainHTTP:
					add(ex, template, VerdictHTTPImport, true,
						c.context+":import:http")
				case cross:
					add(ex, template, VerdictCrossOriginImport, false,
						c.context+":import:cross-origin")
				default:
					add(ex, template, VerdictSameOriginImport, false,
						c.context+":import:same-origin")
				}
			}

			for range expressionRe.FindAllString(css, -1) {
				add(ex, template, VerdictDangerousCSS, true,
					c.context+":expression")
			}
			for _, loc := range urlRe.FindAllStringSubmatchIndex(css, -1) {
				if insideSpans(loc[0], importSpans) {
					continue
				}
				ref := cssRef(literals, groupAt(css, loc, 1), groupAt(css, loc, 2))
				ref = trimC0Space(perfReplacer1.Replace(ref))
				if strings.HasPrefix(asciiLower(ref), "javascript:") {
					add(ex, template, VerdictDangerousCSS, true,
						c.context+":javascript-url")
					continue
				}
				// An unquoted url() with internal
				// whitespace, a quote or a parenthesis is
				// a bad-url token: the declaration is
				// dropped and nothing is fetched. The
				// javascript: shape above is judged first
				// because it is a legacy-execution signal,
				// where url(javascript:alert(1)) is the
				// canonical spelling.
				if groupAt(css, loc, 1) == "" &&
					isBadUnquotedURL(groupAt(css, loc, 2)) {
					continue
				}
				if !strings.EqualFold(page.Scheme, "https") {
					continue
				}
				resolved, _, ok := classify(page, c.base, ref)
				if ok && strings.EqualFold(resolved.Scheme, "http") &&
					!isLoopback(resolved.Hostname()) {
					add(ex, template, VerdictHTTPURLInHTTPS, false,
						c.context+":url:http-in-https")
				}
			}
			// String-form image-set() options are fetched
			// references with no url() token (review
			// 2026-12-28); judged like url() references.
			for _, ref := range imageSetStringRefs(css, literals) {
				ref = trimC0Space(perfReplacer1.Replace(ref))
				if strings.HasPrefix(asciiLower(ref), "javascript:") {
					add(ex, template, VerdictDangerousCSS, true,
						c.context+":javascript-url")
					continue
				}
				if !strings.EqualFold(page.Scheme, "https") {
					continue
				}
				resolved, _, ok := classify(page, c.base, ref)
				if ok && strings.EqualFold(resolved.Scheme, "http") &&
					!isLoopback(resolved.Hostname()) {
					add(ex, template, VerdictHTTPURLInHTTPS, false,
						c.context+":url:http-in-https")
				}
			}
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

func insideSpans(pos int, spans [][2]int) bool {
	for _, s := range spans {
		if pos >= s[0] && pos < s[1] {
			return true
		}
	}
	return false
}

// isServedCSS reports whether the response itself is a
// stylesheet rather than HTML carrying style blocks/
// attributes: a text/css content-type essence, or a
// .css path with no content type. A .css path served as
// text/html is an HTML document, and a note parameter
// mentioning text/css does not make a stylesheet.
func isServedCSS(ex models.Exchange, page *url.URL) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type"); ok {
		if i := strings.Index(ct, ";"); i >= 0 {
			ct = ct[:i]
		}
		return asciiLower(strings.TrimSpace(ct)) == "text/css"
	}
	return strings.HasSuffix(asciiLower(page.Path), ".css")
}

// styleApplies reports whether a <style> element's sheet
// is applied: no disabled attribute, and a type that is
// absent, empty or exactly text/css (a parameterised or
// other type is a data block a browser does not apply).
func styleApplies(tag htmlTag) bool {
	if _, disabled := tag.attrs["disabled"]; disabled {
		return false
	}
	typ, ok := tag.attrs["type"]
	return !ok || typ == "" || asciiLower(typ) == "text/css"
}

// trimC0Space trims leading/trailing C0 controls and
// spaces, the URL-parser cleanup. A non-breaking space
// is not URL whitespace and stays, keeping the target
// relative.
func trimC0Space(ref string) string {
	return strings.Trim(ref,
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"+
			"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
}

func firstGroup(groups []string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
}

// isLoopback reports whether host is a loopback name or
// address, where browsers treat http as a secure context.
func isLoopback(host string) bool {
	return isLoopbackHost(host)
}

func groupAt(css string, loc []int, group int) string {
	if loc[2*group] < 0 {
		return ""
	}
	return css[loc[2*group]:loc[2*group+1]]
}

// classify resolves ref against base (the document base:
// the page URL, or a <base href> target for chunks after
// it) and reports cross-origin against the page itself,
// so a relative reference rebased onto another host is
// the cross-origin fetch the browser makes.
func classify(page, base *url.URL, ref string) (resolved *url.URL, cross, ok bool) {
	resolved, err := resolveRef(base, trimC0Space(ref))
	if err != nil {
		return nil, false, false
	}
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false
	}
	if resolved.Host == "" {
		return nil, false, false
	}
	// Cross-origin for presentation control is host/port:
	// canonical host spellings and default ports fold.
	cross = canonicalHost(resolved.Hostname()) != canonicalHost(page.Hostname()) ||
		normalizedPortOf(resolved) != normalizedPortOf(page)
	return resolved, cross, true
}

func normalizedPortOf(u *url.URL) string {
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	switch asciiLower(u.Scheme) {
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

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := review28bParsePage(raw)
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
			if r >= 0x200b && r <= 0x200f || r == 0xfeff ||
				r >= 0x202a && r <= 0x202e || r == 0x2028 ||
				r == 0x2029 || r >= 0x2060 && r <= 0x2064 {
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

// cleanSegment percent-encodes control bytes in a path
// segment so a decoded %0A cannot inject a detail line.
func cleanSegment(seg string) string {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		if c := seg[i]; c < 0x20 || c == 0x7f {
			const hex = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
