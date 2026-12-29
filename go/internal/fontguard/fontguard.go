// Package fontguard inventories @font-face shapes in
// recorded HTML and CSS: where each declared font is
// loaded from, and whether the block declares a
// font-display policy. Font preload links belong to
// relguard; this module reads the CSS declaration
// itself, which no other module parses.
//
// Why it matters: fonts are always fetched in CORS
// mode, so a cross-origin font without a matching
// crossorigin preconnect hint pays a cold connection
// and fails outright if the font origin sends no
// Access-Control-Allow-Origin; an http font on an
// https page is mixed content a network attacker can
// swap (glyph substitution can change what text says);
// and a missing font-display leaves text invisible or
// shifting while the font loads.
//
// Verdicts (one judgement per src source):
//   - fontguard_http_font (loud): http font source on
//     an https page — mixed content, swappable glyphs.
//   - fontguard_cross_origin_no_cors_hint (quiet):
//     cross-origin font with no crossorigin preconnect
//     hint to that origin in the same recording.
//   - fontguard_cross_origin_font (quiet): cross-origin
//     font with a matching crossorigin preconnect hint.
//   - fontguard_data_font (quiet): data: font source —
//     inline, no fetch, page weight instead of risk.
//   - fontguard_same_origin_font (quiet): relative,
//     https same-origin, or local() source — the good
//     shape.
//   - fontguard_no_font_display (quiet): an @font-face
//     block with sources but no font-display descriptor.
//   - fontguard_malformed (quiet): an @font-face block
//     with no parseable src source.
//
// Shapes carry src:form:relation[:format][:display]
// categories only — font-family names, URLs, hosts and
// local() names are never recorded. Signals, not
// findings: the font origin may send CORS headers the
// recording does not show, and a hint may live in a
// header rather than the HTML.
package fontguard

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictHTTPFont              = "fontguard_http_font"
	VerdictCrossOriginNoCORSHint = "fontguard_cross_origin_no_cors_hint"
	VerdictCrossOriginFont       = "fontguard_cross_origin_font"
	VerdictDataFont              = "fontguard_data_font"
	VerdictSameOriginFont        = "fontguard_same_origin_font"
	VerdictNoFontDisplay         = "fontguard_no_font_display"
	VerdictMalformed             = "fontguard_malformed"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

var (
	urlSrcRe   = regexp.MustCompile(`(?is)url\(\s*(?:"([^"]*)"|'([^']*)'|((?:\\.|[^)])*))\)\s*(?:format\(\s*["']?([a-zA-Z0-9-]+)["']?\s*\))?`)
	localSrcRe = regexp.MustCompile(`(?is)local\(\s*(?:"[^"]*"|'[^']*'|[^)]*)\)`)
	displayRe  = regexp.MustCompile(`(?is)(?:^|;)\s*font-display\s*:\s*([a-zA-Z-]+)`)
)

// Entry is one aggregated fontguard signal. Shapes
// carries "src:https:cross-origin:woff2:display-swap"
// style categories only — never families or URLs.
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
	e = review28cCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTTPFont:
		return fmt.Sprintf("%s %s loads a font over plain http on an https page (%s) — mixed content whose glyphs a network attacker can swap; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: serve fonts over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginNoCORSHint:
		return fmt.Sprintf("%s %s loads cross-origin fonts with no crossorigin preconnect hint (%s) — cold CORS-mode fetch, and the font fails if that origin sends no CORS header; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginFont:
		return fmt.Sprintf("%s %s loads cross-origin fonts with a crossorigin preconnect hint (%s) — supply-chain inventory; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDataFont:
		return fmt.Sprintf("%s %s inlines fonts as data: sources (%s) — no fetch, page weight instead of risk; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNoFontDisplay:
		return fmt.Sprintf("%s %s declares @font-face without font-display (%s) — text may stay invisible or shift while the font loads; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMalformed:
		return fmt.Sprintf("%s %s declares @font-face with no parseable src (%s) — browsers skip the face; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s loads same-origin or local fonts (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// displayCategory returns "display-<value>" for a known
// font-display keyword, "display-other" for an unknown
// one, or "no-display" when the descriptor is absent.
func displayCategory(block string) string {
	// A font-display named inside a string or comment is
	// not a descriptor. Duplicate descriptors cascade:
	// the last valid keyword wins and an invalid later
	// value is dropped (lane AP 2026-12-29).
	matches := displayRe.FindAllStringSubmatch(decodeCSSIdents(
		blankCSSStrings(blankCSSComments(block))), -1)
	if len(matches) == 0 {
		return "no-display"
	}
	for i := len(matches) - 1; i >= 0; i-- {
		switch strings.ToLower(matches[i][1]) {
		case "auto", "block", "swap", "fallback", "optional":
			return "display-" + strings.ToLower(matches[i][1])
		}
	}
	return "display-other"
}

// formatCategory returns the format() category, or
// "no-format"/"other-format" — never a raw unknown.
func formatCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "no-format"
	case "woff2", "woff", "truetype", "opentype",
		"embedded-opentype", "svg", "collection":
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return "other-format"
}

// corsHintHosts returns the normalised scheme|host
// origins (internal comparison only) that the recording
// preconnects to with an anonymous crossorigin
// attribute: a preconnect warms one origin in one
// credentials mode, so an http hint does not cover an
// https font and use-credentials does not cover the
// anonymous font fetch (review 2026-12-29).
// Commented-out links and title lookalikes do not count.
func corsHintHosts(page *url.URL, body string) map[string]bool {
	hosts := map[string]bool{}
	for _, tag := range extractTags(body, "link") {
		rel, ok := attrValue(tag, "rel")
		crossorigin, hasCrossorigin := attrValue(tag, "crossorigin")
		if !ok || !hasCrossorigin ||
			strings.EqualFold(crossorigin, "use-credentials") {
			continue
		}
		isPreconnect := false
		for _, token := range strings.Fields(strings.ToLower(rel)) {
			if token == "preconnect" {
				isPreconnect = true
			}
		}
		if !isPreconnect {
			continue
		}
		href, ok := attrValue(tag, "href")
		if !ok {
			continue
		}
		if t := classifyTarget(page, href); t.Host != "" &&
			t.Relation != "opaque" && t.Relation != "malformed" {
			hosts[t.Scheme+"|"+t.Host] = true
		}
	}
	return hosts
}

// srcDecls returns each src declaration value in an
// @font-face block. Declarations split at top-level
// semicolons only, honouring strings and parentheses, so
// a data: URI's own semicolon, a second src declaration
// (the old IE pattern) and a font-family string naming a
// descriptor are all read as CSS reads them.
func srcDecls(block string) []string {
	block = blankCSSComments(block)
	var out []string
	depth := 0
	start := 0
	flush := func(end int) {
		decl := strings.TrimSpace(block[start:end])
		colon := strings.Index(decl, ":")
		if colon < 0 {
			return
		}
		if strings.EqualFold(cssUnescape(strings.TrimSpace(decl[:colon])), "src") {
			out = append(out, decodeCSSIdents(strings.TrimSpace(decl[colon+1:])))
		}
	}
	for i := 0; i < len(block); i++ {
		switch block[i] {
		case '"', '\'':
			i = skipCSSString(block, i) - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ';':
			if depth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(len(block))
	return out
}

// blankCSSComments replaces /* */ spans with a space,
// honouring strings; an unterminated comment swallows
// the rest, as in CSS.
func blankCSSComments(css string) string {
	var out strings.Builder
	for i := 0; i < len(css); {
		if css[i] == '"' || css[i] == '\'' {
			end := skipCSSString(css, i)
			out.WriteString(css[i:end])
			i = end
			continue
		}
		if css[i] == '/' && i+1 < len(css) && css[i+1] == '*' {
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				break
			}
			out.WriteByte(' ')
			i += 2 + end + 2
			continue
		}
		out.WriteByte(css[i])
		i++
	}
	return out.String()
}

// blankCSSStrings replaces string contents with spaces,
// keeping the quotes, so descriptor-shaped text inside a
// string is inert.
func blankCSSStrings(css string) string {
	b := []byte(css)
	for i := 0; i < len(b); i++ {
		if b[i] == '"' || b[i] == '\'' {
			end := skipCSSString(css, i)
			for j := i + 1; j < end-1 && j < len(b); j++ {
				b[j] = ' '
			}
			i = end - 1
		}
	}
	return string(b)
}

// skipCSSString returns the index just past the string
// starting at css[i] (a quote), honouring escapes.
func skipCSSString(css string, i int) int {
	quote := css[i]
	for j := i + 1; j < len(css); j++ {
		if css[j] == '\\' {
			j++
			continue
		}
		if css[j] == quote {
			return j + 1
		}
		if css[j] == '\n' {
			return j
		}
	}
	return len(css)
}

// fontFaceBlocks returns the contents of every real
// @font-face block in a stylesheet: occurrences inside
// comments or strings are inert, a comment may sit
// between the at-keyword and its block, and an unclosed
// block is closed by EOF, as CSS parses it.
func fontFaceBlocks(css string) []string {
	var blocks []string
	for i := 0; i < len(css); {
		switch {
		case css[i] == '"' || css[i] == '\'':
			i = skipCSSString(css, i)
		case css[i] == '/' && i+1 < len(css) && css[i+1] == '*':
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return blocks
			}
			i += 2 + end + 2
		case css[i] == '@' && isFontFaceAtKeyword(css, i):
			_, j := parseCSSIdent(css, i+1)
			// Skip whitespace and comments before {.
			for j < len(css) {
				if isHTMLSpace(css[j]) {
					j++
				} else if css[j] == '/' && j+1 < len(css) && css[j+1] == '*' {
					end := strings.Index(css[j+2:], "*/")
					if end < 0 {
						j = len(css)
						break
					}
					j += 2 + end + 2
				} else {
					break
				}
			}
			if j >= len(css) || css[j] != '{' {
				i = j
				continue
			}
			depth := 0
			k := j
			for k < len(css) {
				switch {
				case css[k] == '"' || css[k] == '\'':
					k = skipCSSString(css, k)
					continue
				case css[k] == '/' && k+1 < len(css) && css[k+1] == '*':
					end := strings.Index(css[k+2:], "*/")
					if end < 0 {
						k = len(css)
						continue
					}
					k += 2 + end + 2
					continue
				case css[k] == '{':
					depth++
				case css[k] == '}':
					depth--
					if depth == 0 {
						blocks = append(blocks, css[j+1:k])
						k++
						goto next
					}
				}
				k++
			}
			blocks = append(blocks, css[j+1:])
		next:
			i = k
		default:
			i++
		}
	}
	return blocks
}

func isCSSIdent(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_' || c >= 0x80
}

// extractCSS returns the stylesheets in a body: <style>
// contents for HTML, or the whole body for a CSS
// response. Commented-out styles, style spellings
// inside script/raw-text/RCDATA/template/noscript
// content, and style elements whose type is not CSS
// are inert and never apply (review 2026-12-29).
func extractCSS(body string) []string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		return []string{body}
	}
	lower := lowerASCII(body)
	var out []string
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := commentEnd(body, i)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?') {
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		k := i + 1
		opening := true
		if k < len(body) && body[k] == '/' {
			opening = false
			k++
		}
		start := k
		if k < len(body) && !isASCIIAlpha(body[k]) {
			if !opening && body[k] != '>' {
				// </ not followed by a letter is a bogus
				// comment ending at the first >.
				end := strings.IndexByte(body[i:], '>')
				if end < 0 {
					break
				}
				i += end + 1
			} else {
				i++ // tag open needs an ASCII letter
			}
			continue
		}
		k = scanTagName(body, k)
		end := tagEnd(body, k)
		if end >= len(body) {
			break
		}
		name := lower[start:k]
		tag := body[i : end+1]
		i = end + 1
		if !opening || start == k {
			continue
		}
		switch {
		case name == "style":
			contentStart := i
			close := inertClose(lower, contentStart, "style")
			contentEnd := len(body)
			next := len(body)
			if close >= 0 {
				contentEnd = close
				next = skipInertContent(body, lower, contentStart, "style")
			}
			if styleTypeIsCSS(tag) {
				out = append(out, body[contentStart:contentEnd])
			}
			i = next
		case isInertContent(name):
			i = skipInertContent(body, lower, i, name)
		}
	}
	return out
}

// cssUnescape decodes CSS escapes in a url() argument:
// \68 ttp is http, \: is a colon, a backslash-newline
// vanishes.
func cssUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out.WriteByte(s[i])
			continue
		}
		c := s[i+1]
		if c == '\n' || c == '\f' {
			i++
			continue
		}
		if c == '\r' {
			i++
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			continue
		}
		if isHex(c) {
			j := i + 1
			value := 0
			for j < len(s) && j < i+7 && isHex(s[j]) {
				value = value*16 + hexValue(s[j])
				j++
			}
			if j < len(s) && isHTMLSpace(s[j]) {
				if s[j] == '\r' && j+1 < len(s) && s[j+1] == '\n' {
					j++
				}
				j++
			}
			if value == 0 || value > 0x10FFFF {
				out.WriteRune('\ufffd')
			} else {
				out.WriteRune(rune(value))
			}
			i = j - 1
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

// Analyze inventories @font-face shapes in served
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, origin, template, verdict string, loud bool, shape string) {
		method := review28cMethod(ex.Method)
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
		if label := review28cLabel(ex.IdentityLabel); label != "" {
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
		page, err := parsePageURL(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		origin := review28cOriginKey(page)
		hints := corsHintHosts(page, body)
		pageHTTPS := strings.EqualFold(page.Scheme, "https")

		var blocks []string
		for _, css := range extractCSS(body) {
			blocks = append(blocks, fontFaceBlocks(css)...)
		}
		for _, block := range blocks {
			display := displayCategory(block)
			sources := 0
			for _, decl := range srcDecls(block) {
				// Mask local(...) first: a local name that
				// looks like url(...) is not a fetch.
				for range localSrcRe.FindAllString(decl, -1) {
					sources++
					add(ex, origin, template, VerdictSameOriginFont, false,
						"src:local:"+display)
				}
				decl = localSrcRe.ReplaceAllString(decl, " ")
				for _, m := range urlSrcRe.FindAllStringSubmatch(decl, -1) {
					raw := m[1]
					if raw == "" {
						raw = m[2]
					}
					if raw == "" {
						raw = strings.TrimSpace(m[3])
					}
					sources++
					t := classifyTarget(page, cssUnescape(strings.TrimSpace(raw)))
					shape := "src:" + t.Form + ":" + t.Relation +
						":" + formatCategory(m[4]) + ":" + display
					switch {
					case t.Form == "data":
						add(ex, origin, template, VerdictDataFont, false,
							"src:data:"+formatCategory(m[4])+":"+display)
					case t.Relation == "opaque" || t.Relation == "malformed":
						add(ex, origin, template, VerdictMalformed, false, shape)
					case t.Scheme == "http" && pageHTTPS:
						add(ex, origin, template, VerdictHTTPFont, true, shape)
					case t.Relation == "cross-origin" &&
						hints[t.Scheme+"|"+t.Host]:
						add(ex, origin, template, VerdictCrossOriginFont, false, shape)
					case t.Relation == "cross-origin":
						add(ex, origin, template, VerdictCrossOriginNoCORSHint, false, shape)
					default:
						add(ex, origin, template, VerdictSameOriginFont, false, shape)
					}
				}
			}
			if sources == 0 {
				add(ex, origin, template, VerdictMalformed, false,
					"font-face:no-src:"+display)
				continue
			}
			if display == "no-display" {
				add(ex, origin, template, VerdictNoFontDisplay, false,
					"font-face:no-display")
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
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if a, b := strings.Join(out[i].Identities, "\x00"),
			strings.Join(out[j].Identities, "\x00"); a != b {
			return a < b
		}
		return out[i].Hits < out[j].Hits
	})
	return out
}

// target is the category-only classification of one
// referenced URL. Host is kept for internal comparison
// only (for example matching a preconnect hint) and is
// never recorded in a shape or detail. It is normalised:
// lower-case hostname, trailing dot folded, and a
// non-default port appended.
type target struct {
	Form     string // relative, protocol-relative, http, https, data, blob, other-scheme, malformed
	Scheme   string // resolved scheme for http/https forms, else the literal scheme
	Relation string // same-origin, cross-origin, opaque, malformed
	Host     string
}

var schemeRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*):`)

// cleanURLReference applies WHATWG URL cleanup: leading
// and trailing C0 controls/space trimmed, tab/LF/CR
// removed everywhere.
func cleanURLReference(raw string) string {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	return wsStripReplacer.Replace(raw)
}

// normalizeAuthority rewrites a special-scheme or
// protocol-relative reference so Go's parser sees the
// authority a browser sees: backslashes are slashes, and
// https:\\host, https:/host and https:host all name host.
func normalizeAuthority(raw string) string {
	raw = strings.ReplaceAll(raw, `\`, "/")
	if i := strings.Index(raw, ":"); i > 0 {
		rest := strings.TrimLeft(raw[i+1:], "/")
		return raw[:i+1] + "//" + rest
	}
	if strings.HasPrefix(raw, "/") {
		return "//" + strings.TrimLeft(raw, "/")
	}
	return raw
}

func normalizedHost(u *url.URL) string {
	host := hostKey(u.Hostname())
	if host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := effectivePort(u)
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") || port == "" {
		return host
	}
	return host + ":" + port
}

// classifyTarget categorises raw against the page origin
// without retaining the URL itself in any output.
func classifyTarget(page *url.URL, raw string) target {
	raw = cleanURLReference(raw)
	if raw == "" {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if m := schemeRe.FindStringSubmatch(raw); m != nil {
		scheme := strings.ToLower(m[1])
		if scheme != "http" && scheme != "https" {
			form := "other-scheme"
			if scheme == "data" || scheme == "blob" {
				form = scheme
			}
			return target{Form: form, Scheme: scheme, Relation: "opaque"}
		}
		ref, err := parsePageURL(normalizeAuthority(raw))
		if err != nil || ref.Host == "" {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: normalizedHost(ref)}
	}
	// No scheme: relative to a special-scheme page, where
	// backslashes are slashes (\\host is protocol-relative).
	ref, err := parsePageURL(strings.ReplaceAll(raw, `\`, "/"))
	if err != nil {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		resolved := *ref
		resolved.Scheme = strings.ToLower(page.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(page.Scheme),
			Relation: originRelation(page, &resolved), Host: normalizedHost(&resolved)}
	}
	return target{Form: "relative",
		Scheme:   strings.ToLower(page.Scheme),
		Relation: "same-origin", Host: normalizedHost(page)}
}

// originRelation classifies ref against page. A scheme
// change is a different origin, default ports (leading
// zeros included) are equivalent to no port, and a
// trailing-dot host is the same host.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		hostKey(page.Hostname()) == hostKey(ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// parseTagAttrs tokenises a tag's attributes: exact names
// (lower-cased, first duplicate wins), quoted values
// consumed whole (a lookalike inside a title value is
// inert) and entity-decoded.
func parseTagAttrs(tag string) map[string]string {
	s := tag
	if strings.HasPrefix(s, "<") {
		s = s[1:]
		// Skip the tag name.
		i := 0
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '/' && s[i] != '>' {
			i++
		}
		s = s[i:]
	}
	attrs := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) || s[i] == '>' {
			break
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' && s[i] != '>' {
			i++
		}
		name := lowerASCII(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		value := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				vstart := i
				for i < len(s) && s[i] != q {
					i++
				}
				value = s[vstart:i]
				if i < len(s) {
					i++
				}
			} else {
				vstart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				value = s[vstart:i]
			}
		}
		if name != "" {
			if _, dup := attrs[name]; !dup {
				attrs[name] = decodeAttrValue(value)
			}
		}
	}
	return attrs
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// decodeAttrValue entity-decodes an attribute value as
// browsers do: numeric references decode with or
// without a semicolon, but a legacy named reference
// without a semicolon followed by = or an alphanumeric
// is literal text in an attribute (the historical
// exception), so &copy=2 keeps its spelling while
// &copy; decodes. html.UnescapeString has no attribute
// context, so literal spellings are protected before
// it runs (lane AP 2026-12-29).
func decodeAttrValue(v string) string {
	if !strings.Contains(v, "&") {
		return v
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); {
		if v[i] != '&' {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i + 1
		for j < len(v) && isASCIIAlnum(v[j]) {
			j++
		}
		run := v[i+1 : j]
		protect := false
		if run != "" && !(j < len(v) && v[j] == ';' && knownEntity(run)) {
			for p := min(len(run), 10); p >= 2; p-- {
				if !legacyEntity(run[:p]) {
					continue
				}
				protect = p < len(run) || j < len(v) && v[j] == '='
				break
			}
		}
		if protect {
			b.WriteString("&amp;")
			b.WriteString(run)
			i = j
			continue
		}
		b.WriteByte('&')
		i++
	}
	return html.UnescapeString(b.String())
}

// knownEntity reports whether &name; is a named
// character reference; legacyEntity whether &name
// decodes without a semicolon.
func knownEntity(name string) bool {
	s := "&" + name + ";"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 1
}

func legacyEntity(name string) bool {
	// Exactness matters: &copyx! decodes its copy
	// prefix, but copyx is not itself a legacy name.
	s := "&" + name + "!"
	out := html.UnescapeString(s)
	return out != s && len([]rune(out)) == 2
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
func attrValue(tag, name string) (string, bool) {
	value, ok := parseTagAttrs(tag)[lowerASCII(name)]
	return value, ok
}

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	_, ok := parseTagAttrs(tag)[lowerASCII(name)]
	return ok
}

// extractTags returns the opening-tag texts for name in a
// body, skipping HTML comments and inert content
// (script/raw-text/RCDATA/template/noscript spellings
// are not tags) and honouring quoted values (a > inside
// quotes does not end the tag). Review 2026-12-29.
func extractTags(body, name string) []string {
	lower := lowerASCII(body)
	var out []string
	for i := 0; i < len(body); {
		j := strings.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if strings.HasPrefix(body[i:], "<!--") {
			end := commentEnd(body, i)
			if end < 0 {
				break
			}
			i = end
			continue
		}
		if i+1 < len(body) && (body[i+1] == '!' || body[i+1] == '?') {
			end := strings.IndexByte(body[i:], '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		k := i + 1
		opening := true
		if k < len(body) && body[k] == '/' {
			opening = false
			k++
		}
		start := k
		if k < len(body) && !isASCIIAlpha(body[k]) {
			if !opening && body[k] != '>' {
				end := strings.IndexByte(body[i:], '>')
				if end < 0 {
					break
				}
				i += end + 1
			} else {
				i++ // tag open needs an ASCII letter
			}
			continue
		}
		k = scanTagName(body, k)
		end := tagEnd(body, k)
		if end >= len(body) {
			break
		}
		tagName := lower[start:k]
		if opening && start < k && tagName == name {
			out = append(out, body[i:end+1])
		}
		i = end + 1
		if opening && start < k && tagName != name &&
			(tagName == "style" || tagName == "script" ||
				isInertContent(tagName)) {
			i = skipInertContent(body, lower, i, tagName)
		}
	}
	return out
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := parsePageURL(raw)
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
