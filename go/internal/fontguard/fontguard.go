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
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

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
	fontFaceRe   = regexp.MustCompile(`(?is)@font-face\s*\{(.*?)\}`)
	srcStartRe   = regexp.MustCompile(`(?is)(?:^|;)\s*src\s*:`)
	descriptorRe = regexp.MustCompile(`(?is);\s*(?:src|font-[a-z-]+|unicode-range)\s*:`)
	urlSrcRe     = regexp.MustCompile(`(?is)url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\)\s*(?:format\(\s*["']?([a-zA-Z0-9-]+)["']?\s*\))?`)
	localSrcRe   = regexp.MustCompile(`(?is)local\(\s*(?:"[^"]*"|'[^']*'|[^)]*)\)`)
	displayRe    = regexp.MustCompile(`(?is)(?:^|;)\s*font-display\s*:\s*([a-zA-Z-]+)`)
	linkRe       = regexp.MustCompile(`(?is)<link\b[^>]*>`)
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
	m := displayRe.FindStringSubmatch(block)
	if m == nil {
		return "no-display"
	}
	switch strings.ToLower(m[1]) {
	case "auto", "block", "swap", "fallback", "optional":
		return "display-" + strings.ToLower(m[1])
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

// corsHintHosts returns the hosts (lower-cased, internal
// comparison only) that the recording preconnects to
// with a crossorigin attribute.
func corsHintHosts(page *url.URL, body string) map[string]bool {
	hosts := map[string]bool{}
	for _, tag := range linkRe.FindAllString(body, -1) {
		rel, ok := attrValue(tag, "rel")
		if !ok || !hasAttr(tag, "crossorigin") {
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
		if t := classifyTarget(page, href); t.Host != "" {
			hosts[strings.ToLower(t.Host)] = true
		}
	}
	return hosts
}

// srcDecls returns each src declaration value in an
// @font-face block. A declaration ends at the next
// descriptor, not at the first semicolon: a data: URI
// contains one itself, and a second src declaration
// (the old IE pattern) must not be consumed as the
// first one's terminator.
func srcDecls(block string) []string {
	var out []string
	for _, loc := range srcStartRe.FindAllStringIndex(block, -1) {
		rest := block[loc[1]:]
		if m := descriptorRe.FindStringIndex(rest); m != nil {
			rest = rest[:m[0]]
		}
		out = append(out, strings.TrimSuffix(strings.TrimSpace(rest), ";"))
	}
	return out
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
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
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
		if !strings.Contains(strings.ToLower(body), "@font-face") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		hints := corsHintHosts(page, body)
		pageHTTPS := strings.EqualFold(page.Scheme, "https")

		for _, block := range fontFaceRe.FindAllStringSubmatch(body, -1) {
			display := displayCategory(block[1])
			sources := 0
			for _, decl := range srcDecls(block[1]) {
				for _, m := range urlSrcRe.FindAllStringSubmatch(decl, -1) {
					raw := m[1]
					if raw == "" {
						raw = m[2]
					}
					if raw == "" {
						raw = strings.TrimSpace(m[3])
					}
					sources++
					t := classifyTarget(page, raw)
					shape := "src:" + t.Form + ":" + t.Relation +
						":" + formatCategory(m[4]) + ":" + display
					switch {
					case t.Form == "data":
						add(ex, template, VerdictDataFont, false,
							"src:data:"+formatCategory(m[4])+":"+display)
					case t.Relation == "opaque" || t.Relation == "malformed":
						add(ex, template, VerdictMalformed, false, shape)
					case t.Scheme == "http" && pageHTTPS:
						add(ex, template, VerdictHTTPFont, true, shape)
					case t.Relation == "cross-origin" &&
						hints[strings.ToLower(t.Host)]:
						add(ex, template, VerdictCrossOriginFont, false, shape)
					case t.Relation == "cross-origin":
						add(ex, template, VerdictCrossOriginNoCORSHint, false, shape)
					default:
						add(ex, template, VerdictSameOriginFont, false, shape)
					}
				}
				for range localSrcRe.FindAllString(decl, -1) {
					sources++
					add(ex, template, VerdictSameOriginFont, false,
						"src:local:"+display)
				}
			}
			if sources == 0 {
				add(ex, template, VerdictMalformed, false,
					"font-face:no-src:"+display)
				continue
			}
			if display == "no-display" {
				add(ex, template, VerdictNoFontDisplay, false,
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// target is the category-only classification of one
// referenced URL. Host is kept for internal comparison
// only (for example matching a preconnect hint) and is
// never recorded in a shape or detail.
type target struct {
	Form     string // relative, protocol-relative, http, https, data, blob, other-scheme, malformed
	Scheme   string // resolved scheme for http/https forms, else the literal scheme
	Relation string // same-origin, cross-origin, opaque, malformed
	Host     string
}

var schemeRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*):`)

// classifyTarget categorises raw against the page origin
// without retaining the URL itself in any output.
func classifyTarget(page *url.URL, raw string) target {
	raw = strings.TrimSpace(raw)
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
		ref, err := url.Parse(raw)
		if err != nil || ref.Host == "" {
			return target{Form: "malformed", Scheme: scheme, Relation: "malformed"}
		}
		return target{Form: scheme, Scheme: scheme,
			Relation: originRelation(page, ref), Host: ref.Host}
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return target{Form: "malformed", Relation: "malformed"}
	}
	if ref.Host != "" {
		// Protocol-relative inherits the page scheme.
		resolved := *ref
		resolved.Scheme = strings.ToLower(page.Scheme)
		return target{Form: "protocol-relative",
			Scheme:   strings.ToLower(page.Scheme),
			Relation: originRelation(page, &resolved), Host: ref.Host}
	}
	return target{Form: "relative",
		Scheme:   strings.ToLower(page.Scheme),
		Relation: "same-origin", Host: page.Host}
}

// originRelation classifies ref against page. A scheme
// change is a different origin, and default ports are
// equivalent to no port (https://h == https://h:443).
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		strings.EqualFold(page.Hostname(), ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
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

// attrValue returns the value of attribute name in a tag,
// quoted or unquoted. The boolean reports presence, so an
// empty value is distinguishable from a missing attribute.
func attrValue(tag, name string) (string, bool) {
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name +
		`\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	for _, g := range m[1:] {
		if g != "" {
			return g, true
		}
	}
	return "", true
}

// hasAttr reports whether a boolean-style attribute is
// present at all (for example crossorigin with no value).
func hasAttr(tag, name string) bool {
	if _, ok := attrValue(tag, name); ok {
		return true
	}
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name + `(?:\s|/?>|$)`)
	return re.MatchString(tag)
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
