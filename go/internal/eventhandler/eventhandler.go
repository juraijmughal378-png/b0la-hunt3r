// Package eventhandler inventories inline on* event
// handler attributes in recorded HTML: which handlers a
// page wires directly in markup, and whether any of them
// reach for a dangerous sink. Handlers inside inline SVG
// are left to the svgguard module.
//
// Why it matters: inline handlers are the surface a
// strict Content-Security-Policy (no 'unsafe-inline')
// breaks first, so their count and kinds measure how far
// a page is from a deployable CSP. A handler that calls
// eval(), document.write() or assigns location turns any
// injection that reaches the attribute — or the values
// interpolated into it — straight into script execution
// or an open redirect.
//
// Verdicts:
//   - eventhandler_dangerous_handler (loud): inline
//     handler whose body calls eval(), document.write()
//     or assigns/navigates location.
//   - eventhandler_inline_handlers (quiet): ordinary
//     inline handlers, inventoried by kind — the CSP
//     'unsafe-inline' debt. A page with no inline
//     handlers produces no entry at all.
//
// Handler-name and sink categories are recorded; handler
// bodies never are. Only known event names count, so
// lookalike attributes (once=, data-onclick=) are not
// handlers. Signals, not findings: a first-party handler
// may legitimately navigate or evaluate its own code.
package eventhandler

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictDangerousHandler = "eventhandler_dangerous_handler"
	VerdictInlineHandlers   = "eventhandler_inline_handlers"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	svgBlockRe = regexp.MustCompile(`(?is)<svg\b.*?</svg\s*>`)
	tagRe      = regexp.MustCompile(`(?is)<[a-z][^>]*>`)
	// The attribute name must start the attribute (after
	// whitespace), so data-onclick is not a handler.
	handlerRe = regexp.MustCompile(
		`(?is)\s(on[a-z]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	evalRe     = regexp.MustCompile(`(?i)\beval\s*\(`)
	docWriteRe = regexp.MustCompile(`(?i)\bdocument\s*\.\s*write(?:ln)?\s*\(`)
	locationRe = regexp.MustCompile(
		`(?i)(?:\bwindow\s*\.\s*|\bdocument\s*\.\s*)?\blocation(?:\s*\.\s*href)?\s*=(?:[^=]|$)` +
			`|\blocation\s*\.\s*(?:assign|replace)\s*\(`)
)

// knownEvents is the set of real HTML event-handler
// attribute names this inventory recognises; anything
// else starting with "on" is some other attribute.
var knownEvents = map[string]bool{
	"onabort": true, "onanimationend": true, "onbeforeunload": true,
	"onblur": true, "oncanplay": true, "onchange": true,
	"onclick": true, "oncontextmenu": true, "oncopy": true,
	"oncut": true, "ondblclick": true, "ondrag": true,
	"ondragend": true, "ondragenter": true, "ondragleave": true,
	"ondragover": true, "ondragstart": true, "ondrop": true,
	"onended": true, "onerror": true, "onfocus": true,
	"onhashchange": true, "oninput": true, "oninvalid": true,
	"onkeydown": true, "onkeypress": true, "onkeyup": true,
	"onload": true, "onloadeddata": true, "onmessage": true,
	"onmousedown": true, "onmouseenter": true, "onmouseleave": true,
	"onmousemove": true, "onmouseout": true, "onmouseover": true,
	"onmouseup": true, "onoffline": true, "ononline": true,
	"onpaste": true, "onpause": true, "onplay": true,
	"onpointerdown": true, "onpointerenter": true,
	"onpointerleave": true, "onpointermove": true,
	"onpointerout": true, "onpointerover": true,
	"onpointerup": true, "onpopstate": true, "onreset": true,
	"onresize": true, "onscroll": true, "onsearch": true,
	"onselect": true, "onshow": true, "onstorage": true,
	"onsubmit": true, "ontoggle": true, "ontouchend": true,
	"ontouchmove": true, "ontouchstart": true,
	"ontransitionend": true, "onunload": true, "onwheel": true,
}

// Entry is one aggregated eventhandler signal. Shapes
// carries "onclick:inline"/"onsubmit:dangerous:eval"
// style shapes only — never handler bodies.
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
	if e.Verdict == VerdictDangerousHandler {
		return fmt.Sprintf("%s %s carries inline event handlers (%s) reaching eval/document.write/location — any injection reaching the attribute becomes script execution or navigation; %d hit(s), identities %s, statuses %v — signal only: confirm the handler is first-party and no user data is interpolated into it; fix if confirmed: move the handler to an external script and drop the sink",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s carries inline event handlers (%s) — CSP 'unsafe-inline' debt inventoried by kind; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories inline event-handler shapes in
// served HTML responses, loud first, then method,
// template and verdict. Hits count handler occurrences.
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
		if !strings.Contains(strings.ToLower(body), " on") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		// Inline SVG handlers belong to svgguard.
		body = svgBlockRe.ReplaceAllString(body, " ")
		for _, tag := range tagRe.FindAllString(body, -1) {
			for _, m := range handlerRe.FindAllStringSubmatch(tag, -1) {
				name := strings.ToLower(m[1])
				if !knownEvents[name] {
					continue
				}
				handlerBody := firstGroup(m[2:5])
				if sink := dangerousSink(handlerBody); sink != "" {
					add(ex, template, VerdictDangerousHandler, true,
						name+":dangerous:"+sink)
				} else {
					add(ex, template, VerdictInlineHandlers, false,
						name+":inline")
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

// dangerousSink classifies a handler body by the first
// dangerous sink it reaches, or "" for an ordinary
// handler. The body itself is never recorded.
func dangerousSink(body string) string {
	switch {
	case evalRe.MatchString(body):
		return "eval"
	case docWriteRe.MatchString(body):
		return "document-write"
	case locationRe.MatchString(body) &&
		(strings.Contains(strings.ToLower(body), "javascript:") ||
			strings.Contains(strings.ToLower(body), "data:") ||
			(!strings.Contains(body, "'") && !strings.Contains(body, "\""))):
		// Ordinary navigation handlers
		// (location.href='/home') are not dangerous
		// (audit 2026-12-14); script-scheme or dynamic
		// targets are.
		return "location"
	default:
		return ""
	}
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
