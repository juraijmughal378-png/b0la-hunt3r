// Package domsink inventories DOM XSS sink and source
// shapes in recorded HTML/JS response bodies.
//
// Why it matters: DOM XSS happens entirely in the
// browser — attacker-controlled data (a source such as
// location.hash or postMessage data) reaches a sink that
// interprets it as HTML or code (innerHTML, document.write,
// eval). Server-side scanners and header checks never see
// it; the recorded body is the only place the dangerous
// pairing is visible before a browser runs it. Sinks alone
// are everywhere in legitimate code, so a sink without a
// source in the same body is quiet inventory; a source and
// a sink sharing a body is the signal worth a human look,
// and code-execution sinks (eval family) are loud on their
// own because any data reaching them is code execution.
//
// Verdicts:
//   - domsink_source_and_sink (loud): at least one
//     attacker-controllable source and at least one sink
//     in the same served body.
//   - domsink_eval_family (loud): eval, new Function, or
//     a string-argument setTimeout/setInterval present,
//     regardless of source.
//   - domsink_javascript_uri (loud): href/src/action
//     attribute carrying a javascript: URI — script
//     execution on click/navigation (panel 2026-12-13).
//   - domsink_sink_only (quiet): HTML sinks present with
//     no known source in the same body — inventoried.
//
// Sink and source names are recorded; body excerpts are
// not. Signals, not findings: co-occurrence in one body
// does not prove data flows from source to sink, and
// sanitisation (e.g. DOMPurify) is not judged here.
package domsink

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictSourceAndSink = "domsink_source_and_sink"
	VerdictEvalFamily    = "domsink_eval_family"
	VerdictSinkOnly      = "domsink_sink_only"
	VerdictJavaScriptURI = "domsink_javascript_uri"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

var javascriptURIRe = regexp.MustCompile(
	`(?is)\b(?:href|src|action)\s*=\s*["']\s*javascript:`)

type namedPattern struct {
	name string
	re   *regexp.Regexp
	eval bool
}

var sinkPatterns = []namedPattern{
	{"innerHTML", regexp.MustCompile(`\.innerHTML\s*\+?=`), false},
	{"outerHTML", regexp.MustCompile(`\.outerHTML\s*\+?=`), false},
	{"document.write", regexp.MustCompile(`\bdocument\.write\s*\(`), false},
	{"document.writeln", regexp.MustCompile(`\bdocument\.writeln\s*\(`), false},
	{"insertAdjacentHTML", regexp.MustCompile(`\.insertAdjacentHTML\s*\(`), false},
	{"eval", regexp.MustCompile(`\beval\s*\(`), true},
	{"new Function", regexp.MustCompile(`\bnew\s+Function\s*\(`), true},
	{"setTimeout(string)", regexp.MustCompile("\\bsetTimeout\\s*\\(\\s*[\"'`]"), true},
	{"setInterval(string)", regexp.MustCompile("\\bsetInterval\\s*\\(\\s*[\"'`]"), true},
}

var sourcePatterns = []namedPattern{
	{"location.hash", regexp.MustCompile(`\blocation\.hash\b`), false},
	{"location.search", regexp.MustCompile(`\blocation\.search\b`), false},
	{"document.URL", regexp.MustCompile(`\bdocument\.URL\b`), false},
	{"document.referrer", regexp.MustCompile(`\bdocument\.referrer\b`), false},
	{"window.name", regexp.MustCompile(`\bwindow\.name\b`), false},
	{"event.data", regexp.MustCompile(`\b(?:event|e)\.data\b`), false},
}

// Entry is one aggregated domsink signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Sinks      []string
	Sources    []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	sinks := strings.Join(e.Sinks, ", ")
	sources := strings.Join(e.Sources, ", ")
	switch e.Verdict {
	case VerdictSourceAndSink:
		return fmt.Sprintf("%s %s serves a body with DOM source(s) %s and sink(s) %s — possible DOM XSS flow; %d hit(s), identities %s, statuses %v — signal only: co-occurrence does not prove data flow or absence of sanitisation; fix if confirmed: prefer textContent, sanitise with DOMPurify before any HTML sink, and validate source data",
			e.Method, e.Template, sources, sinks, e.Hits, ids, e.Statuses)
	case VerdictJavaScriptURI:
		return fmt.Sprintf("%s %s serves a javascript: URI in a link/frame attribute — script runs in page origin on activation; %d hit(s), identities %s, statuses %v — signal only: confirm the URI is first-party and deliberate; fix if not: remove javascript: URIs and bind click handlers in script under CSP",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictEvalFamily:
		return fmt.Sprintf("%s %s serves a body with code-execution sink(s) %s — any data reaching them runs as code; %d hit(s), identities %s, statuses %v — signal only: confirm no untrusted data reaches them; fix if confirmed: remove eval/new Function/string timers, pass functions instead of strings, and enforce a CSP without unsafe-eval",
			e.Method, e.Template, sinks, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s serves a body with DOM sink(s) %s and no known source in the same body; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, sinks, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories DOM sink/source shapes in served
// bodies, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		sinks      map[string]bool
		sources    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, sinks, sources []string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				sinks:      map[string]bool{},
				sources:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		for _, s := range sinks {
			g.sinks[s] = true
		}
		for _, s := range sources {
			g.sources[s] = true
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
		var sinks, evalSinks, sources []string
		for _, p := range sinkPatterns {
			if p.re.MatchString(body) {
				sinks = append(sinks, p.name)
				if p.eval {
					evalSinks = append(evalSinks, p.name)
				}
			}
		}
		jsURI := javascriptURIRe.MatchString(body)
		if len(sinks) == 0 && !jsURI {
			continue
		}
		for _, p := range sourcePatterns {
			if p.re.MatchString(body) {
				sources = append(sources, p.name)
			}
		}
		template := templateOf(ex.URL)
		if jsURI {
			add(ex, template, VerdictJavaScriptURI, true, []string{"javascript-uri"}, nil)
		}
		if len(sinks) == 0 {
			continue
		}
		if len(evalSinks) > 0 {
			add(ex, template, VerdictEvalFamily, true, evalSinks, sources)
		}
		if len(sources) > 0 {
			add(ex, template, VerdictSourceAndSink, true, sinks, sources)
		} else if len(evalSinks) < len(sinks) {
			// Quiet only for the non-eval sinks; a body
			// whose sinks are all eval-family is already
			// covered by the loud verdict above.
			var htmlSinks []string
			for _, p := range sinkPatterns {
				if !p.eval && p.re.MatchString(body) {
					htmlSinks = append(htmlSinks, p.name)
				}
			}
			add(ex, template, VerdictSinkOnly, false, htmlSinks, nil)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Sinks = sortedKeys(g.sinks)
		g.entry.Sources = sortedKeys(g.sources)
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
