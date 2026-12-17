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
	importRe = regexp.MustCompile(
		`(?is)@import\s*(?:url\(\s*)?(?:\x01([0-9]+)\x02|([^\s;)"']+))`)
	urlRe = regexp.MustCompile(
		`(?is)(?:^|[^a-zA-Z0-9_-])url\(\s*(?:\x01([0-9]+)\x02|([^)]*))\)`)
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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTTPImport:
		return fmt.Sprintf("%s %s imports a stylesheet (%s) over http — a network attacker can rewrite the page's presentation; %d hit(s), identities %s, statuses %v — signal only: confirm the import is intended; fix if confirmed: import over https same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDangerousCSS:
		return fmt.Sprintf("%s %s carries CSS (%s) with expression() or a javascript: url() — legacy script-execution shapes inside a stylesheet; %d hit(s), identities %s, statuses %v — signal only: confirm the CSS is first-party; fix if confirmed: remove the expression/javascript: shape",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginImport:
		return fmt.Sprintf("%s %s imports a stylesheet (%s) cross-origin over https — a third party controls part of the page's presentation; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPURLInHTTPS:
		return fmt.Sprintf("%s %s references url(http://) (%s) from an https page — mixed content the browser blocks or upgrades; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s imports a same-origin stylesheet (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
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
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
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
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		type chunk struct{ context, css string }
		var chunks []chunk
		if isServedCSS(ex, page) {
			chunks = append(chunks, chunk{"served-css", body})
		} else {
			// Only markup a browser acts on: style blocks
			// and exact style attributes on real tags.
			// Commented, templated, raw-text or quoted
			// lookalikes (data-style, title text) are inert.
			for _, tag := range scanTags(body) {
				if tag.name == "style" {
					chunks = append(chunks, chunk{"style-block", tag.content})
				}
				if value, ok := tag.attrs["style"]; ok && value != "" {
					chunks = append(chunks, chunk{"inline-style", value})
				}
			}
		}

		for _, c := range chunks {
			// Keyword prefilter before lexing: escape-only
			// spellings still carry a backslash.
			lower := strings.ToLower(c.css)
			if !strings.Contains(lower, "import") &&
				!strings.Contains(lower, "url") &&
				!strings.Contains(lower, "expression") &&
				!strings.Contains(c.css, "\\") {
				continue
			}
			css, literals := lexCSS(c.css)

			// @import first; remember its spans so the
			// url() inside an import is not double-counted
			// as a plain http url reference.
			var importSpans [][2]int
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
				ref := cssRef(literals, groupAt(css, loc, 1), groupAt(css, loc, 2))
				ref = strings.TrimSpace(ref)
				if ref == "" || strings.Contains(ref, "\x00") ||
					strings.HasPrefix(strings.ToLower(ref), "data:") {
					continue
				}
				resolved, cross, ok := classify(page, ref)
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
				ref = strings.TrimSpace(strings.NewReplacer(
					"\t", "", "\r", "", "\n", "").Replace(ref))
				if strings.HasPrefix(strings.ToLower(ref), "javascript:") {
					add(ex, template, VerdictDangerousCSS, true,
						c.context+":javascript-url")
					continue
				}
				if !strings.EqualFold(page.Scheme, "https") {
					continue
				}
				resolved, _, ok := classify(page, ref)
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
// stylesheet, by content type or .css path, rather than
// HTML carrying style blocks/attributes.
func isServedCSS(ex models.Exchange, page *url.URL) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type"); ok &&
		strings.Contains(strings.ToLower(ct), "text/css") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(page.Path), ".css")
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

func classify(page *url.URL, ref string) (resolved *url.URL, cross, ok bool) {
	resolved, err := resolveRef(page, strings.TrimSpace(ref))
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

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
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
