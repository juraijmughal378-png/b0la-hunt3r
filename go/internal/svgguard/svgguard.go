// Package svgguard inventories SVG shapes in recorded
// responses: inline <svg> in HTML and served SVG
// documents (image/svg+xml or a .svg path).
//
// Why it matters: SVG is XML that can carry script. An
// SVG served as a document — or inlined into a page —
// executes its <script>, on* event handlers and
// javascript: links with the serving origin's
// privileges, which makes an "image" upload a stored-XSS
// vector. <foreignObject> embeds arbitrary HTML inside
// the SVG and is inventoried quietly: legitimate in
// diagrams, but exactly where HTML injection hides. A
// clean SVG is inventoried as coverage.
//
// Verdicts:
//   - svgguard_script_in_svg (loud): <script> element
//     inside an SVG block.
//   - svgguard_event_handler (loud): on* event-handler
//     attribute inside an SVG block.
//   - svgguard_javascript_href (loud): href/xlink:href
//     with a javascript: target (entity/whitespace
//     obfuscation normalised before judging).
//   - svgguard_foreign_object (quiet): <foreignObject>
//     element — embedded HTML surface.
//   - svgguard_clean_svg (quiet): SVG block with none of
//     the above.
//
// Context (inline/served), feature and handler-name
// categories are recorded; attribute values, link
// targets and script bodies never are. Hits count
// occurrences for loud/foreignObject verdicts and SVG
// blocks for the clean verdict. Signals, not findings:
// a served SVG loaded only via <img> does not execute,
// and a first-party diagram may carry its own script.
package svgguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictScriptInSVG    = "svgguard_script_in_svg"
	VerdictEventHandler   = "svgguard_event_handler"
	VerdictJavaScriptHref = "svgguard_javascript_href"
	VerdictForeignObject  = "svgguard_foreign_object"
	VerdictCleanSVG       = "svgguard_clean_svg"
)

var knownSVGEvents = map[string]bool{
	"onload": true, "onerror": true, "onclick": true,
	"onmouseover": true, "onmouseout": true, "onfocus": true,
	"onblur": true, "onbegin": true, "onend": true,
	"onrepeat": true, "onactivate": true, "onresize": true,
	"onscroll": true, "onunload": true, "onabort": true,
	"onkeydown": true, "onkeyup": true, "onkeypress": true,
	"onmousedown": true, "onmouseup": true, "onmousemove": true,
	"onanimationstart": true, "onanimationend": true,
	"ontransitionend": true, "onpointerdown": true,
	"onpointerup": true, "ontouchstart": true, "ontouchend": true,
}

// maxBodyScan bounds the HTML/SVG scanned per response.
const maxBodyScan = 256 * 1024

var (
	svgBlockRe = regexp.MustCompile(`(?is)<svg\b.*?</svg\s*>`)
	svgOpenRe  = regexp.MustCompile(`(?is)<svg\b`)
	scriptRe   = regexp.MustCompile(`(?is)<script\b`)
	handlerRe  = regexp.MustCompile(`(?is)[\s/](on[a-z]+)\s*=`)
	hrefRe     = regexp.MustCompile(`(?is)\b(?:xlink:href|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	foreignRe  = regexp.MustCompile(`(?is)<foreignobject\b`)
	entityRe   = regexp.MustCompile(`&#(x[0-9a-fA-F]+|[0-9]+);?`)
)

// Entry is one aggregated svgguard signal. Shapes carries
// "inline:script"/"served:event-handler:onload" style
// shapes only — never attribute values or script bodies.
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
	case VerdictScriptInSVG:
		return fmt.Sprintf("%s %s carries SVG (%s) with a <script> element — script in an SVG document or inline SVG runs with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip script from uploaded SVG or serve it from a separate origin with a sandboxing CSP",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictEventHandler:
		return fmt.Sprintf("%s %s carries SVG (%s) with on* event handlers — handlers in an SVG document or inline SVG run with the serving origin's privileges; %d hit(s), identities %s, statuses %v — signal only: confirm the SVG is first-party and never user-uploaded; fix if confirmed: strip event handlers from uploaded SVG",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictJavaScriptHref:
		return fmt.Sprintf("%s %s carries SVG (%s) with a javascript: href — clicking it runs script in the serving origin; %d hit(s), identities %s, statuses %v — signal only: confirm the link is intended; fix if confirmed: remove javascript: targets from SVG links",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictForeignObject:
		return fmt.Sprintf("%s %s carries SVG (%s) with <foreignObject> — embedded HTML inside the SVG, inventoried as injection surface; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries clean SVG (%s) with no script, handlers or javascript: links; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories SVG shapes in served responses,
// loud first, then method, template and verdict.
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
		if !svgOpenRe.MatchString(body) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		context := "inline"
		if isServedSVG(ex, page) {
			context = "served"
		}

		blocks := svgBlockRe.FindAllString(body, -1)
		if len(blocks) == 0 && context == "served" {
			// A served SVG document with no closing tag
			// is still one SVG document to inventory.
			blocks = []string{body}
		}
		for _, block := range blocks {
			found := false
			for range scriptRe.FindAllString(block, -1) {
				add(ex, template, VerdictScriptInSVG, true, context+":script")
				found = true
			}
			for _, m := range handlerRe.FindAllStringSubmatch(block, -1) {
				// Handler name is allowlisted (audit
				// 2026-12-14): arbitrary on<word>= tokens
				// are recorded as "other", never verbatim.
				name := strings.ToLower(m[1])
				if !knownSVGEvents[name] {
					name = "other"
				}
				add(ex, template, VerdictEventHandler, true,
					context+":event-handler:"+name)
				found = true
			}
			for _, m := range hrefRe.FindAllStringSubmatch(block, -1) {
				if isJavaScriptTarget(firstGroup(m[1:4])) {
					add(ex, template, VerdictJavaScriptHref, true,
						context+":javascript-href")
					found = true
				}
			}
			for range foreignRe.FindAllString(block, -1) {
				add(ex, template, VerdictForeignObject, false,
					context+":foreign-object")
				found = true
			}
			if !found {
				add(ex, template, VerdictCleanSVG, false, context+":clean")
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

// isServedSVG reports whether the response itself is an
// SVG document, by content type or .svg path, rather than
// HTML carrying inline SVG.
func isServedSVG(ex models.Exchange, page *url.URL) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "Content-Type"); ok &&
		strings.Contains(strings.ToLower(ct), "image/svg") {
		return true
	}
	return strings.HasSuffix(strings.ToLower(page.Path), ".svg")
}

// isJavaScriptTarget normalises a link target the way a
// browser's scheme check effectively does — numeric
// character references decoded, whitespace/control
// characters removed — then judges the scheme.
func isJavaScriptTarget(raw string) bool {
	decoded := entityRe.ReplaceAllStringFunc(raw, func(m string) string {
		sub := entityRe.FindStringSubmatch(m)
		var n int64
		var err error
		if strings.HasPrefix(strings.ToLower(sub[1]), "x") {
			n, err = strconv.ParseInt(sub[1][1:], 16, 32)
		} else {
			n, err = strconv.ParseInt(sub[1], 10, 32)
		}
		if err != nil || n < 0 || n > 0x10FFFF {
			return m
		}
		return string(rune(n))
	})
	var b strings.Builder
	for _, r := range decoded {
		if r > ' ' && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.HasPrefix(strings.ToLower(b.String()), "javascript:")
}

func firstGroup(groups []string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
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
