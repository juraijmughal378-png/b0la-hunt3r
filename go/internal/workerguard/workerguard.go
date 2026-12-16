// Package workerguard inventories dedicated and shared
// Web Worker construction shapes in recorded HTML/JS:
// which script a page hands to new Worker(...) or
// new SharedWorker(...). Service workers are left to the
// serviceworker module.
//
// Why it matters: a worker runs script with the page's
// origin privileges, off the main thread and largely out
// of sight. An http script URL means that code travels a
// network-writable channel; a cross-origin script is
// refused by browsers (workers must be same-origin), so
// its presence signals a broken or hijacked construction
// path. blob:/data: workers are built from inline code
// assembled at runtime — a shape worth inventorying
// because the executed code never appears as a fetchable
// file a reviewer can pin.
//
// Verdicts:
//   - workerguard_http_script (loud): worker script over
//     http on a non-loopback host.
//   - workerguard_cross_origin_script (loud): worker
//     script resolving to a different host than the page.
//   - workerguard_inline_script (quiet): blob: or data:
//     worker, including URL.createObjectURL(...) — code
//     assembled inline at runtime.
//   - workerguard_same_origin_script (quiet): same-host
//     https (or loopback http) script — the ordinary
//     shape.
//
// Worker-kind and origin-category shapes are recorded;
// script URLs, hosts and inline code never are. Only
// literal string arguments (and createObjectURL calls)
// are inventoried — a variable argument's value is
// unknowable offline and is skipped, never guessed.
// Signals, not findings: construction may be guarded by
// runtime checks the recording does not show.
package workerguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPScript        = "workerguard_http_script"
	VerdictCrossOriginScript = "workerguard_cross_origin_script"
	VerdictInlineScript      = "workerguard_inline_script"
	VerdictSameOriginScript  = "workerguard_same_origin_script"
)

// maxBodyScan bounds the HTML/JS scanned per response.
const maxBodyScan = 256 * 1024

// Worker identifiers are case-sensitive in JavaScript, so
// these patterns deliberately are too: new worker(...) is
// some other constructor, not a Web Worker. The constructor
// may be bare or on a global object, in dot, bracket or
// optional-chain notation; matches preceded by a member dot
// or $ (new foo.Worker is not matched, new $Worker neither)
// are filtered in scan.
const globalObject = `(?:window|self|globalThis|top|parent)`

func memberOf(name string) string {
	return `(?:\s*(?:\?\.|\.)\s*` + name +
		`|\s*(?:\?\.)?\s*\[\s*["']` + name + `["']\s*\])`
}

var (
	workerRe = regexp.MustCompile(
		`\bnew\s+(?:` + globalObject + memberOf(`(SharedWorker|Worker)`) +
			`|(SharedWorker|Worker))\s*\(`)
	createObjectURLRe = regexp.MustCompile(
		`^(?:` + globalObject + memberOf("URL") + `|URL)` +
			memberOf("createObjectURL") + `\s*\(`)
)

// Entry is one aggregated workerguard signal. Shapes
// carries "worker:http"/"sharedworker:blob" style shapes
// only — never script URLs, hosts or inline code.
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
	case VerdictHTTPScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from an http script URL — worker code over a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the construction is intended; fix if confirmed: serve and construct the worker over https same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from a cross-origin script URL — browsers refuse cross-origin workers, so this signals a broken or hijacked construction path; %d hit(s), identities %s, statuses %v — signal only: confirm the script origin is intended; fix if confirmed: host the worker same-origin over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictInlineScript:
		return fmt.Sprintf("%s %s constructs a Web Worker (%s) from inline blob:/data: code assembled at runtime — the executed code is not a fetchable file; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s constructs a same-origin Web Worker (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Web Worker construction shapes in
// served HTML/JS responses, loud first, then method,
// template and verdict.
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
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		scan(body, page, func(verdict string, loud bool, shape string) {
			add(ex, template, verdict, loud, shape)
		})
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

// scan inventories one body. add records one hit.
func scan(rawBody string, page *url.URL,
	add func(verdict string, loud bool, shape string)) {
	body := codeView(rawBody)
	for _, m := range workerRe.FindAllStringSubmatchIndex(body, -1) {
		if precededByMember(body, m[0]) {
			continue
		}
		kind := "worker"
		if strings.Contains(body[m[0]:m[1]], "SharedWorker") {
			kind = "sharedworker"
		}
		arg := body[m[1]:]
		trimmed := strings.TrimLeft(arg, " \t\n\r\f\v")
		if createObjectURLRe.MatchString(trimmed) {
			// new Worker(URL.createObjectURL(...)):
			// a blob worker by construction.
			add(VerdictInlineScript, false, kind+":blob")
			continue
		}
		script, end, ok := parseLiteralConcat(body, m[1])
		if !ok || !literalArgEnds(body, end) {
			continue // variable/dynamic argument: never guessed
		}
		script = strings.Trim(script, " \x00\x01\x02\x03\x04\x05\x06\x07\x08"+
			"\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19"+
			"\x1a\x1b\x1c\x1d\x1e\x1f")
		script = strings.NewReplacer("\t", "", "\r", "", "\n", "").
			Replace(script)
		if script == "" {
			continue
		}
		lower := strings.ToLower(script)
		switch {
		case strings.HasPrefix(lower, "blob:"):
			add(VerdictInlineScript, false, kind+":blob")
			continue
		case strings.HasPrefix(lower, "data:"):
			add(VerdictInlineScript, false, kind+":data")
			continue
		}
		resolved, cross, ok := classify(page, script)
		if !ok {
			continue // non-http(s) script: not inventoried
		}
		plainHTTP := strings.EqualFold(resolved.Scheme, "http") &&
			!isLoopback(resolved.Hostname())
		category := "same-origin"
		if cross {
			category = "cross-origin"
		}
		if plainHTTP {
			category = "http"
		}
		shape := kind + ":" + category
		loud := false
		if plainHTTP {
			add(VerdictHTTPScript, true, shape)
			loud = true
		}
		if cross {
			add(VerdictCrossOriginScript, true, shape)
			loud = true
		}
		if !loud {
			add(VerdictSameOriginScript, false, shape)
		}
	}
}

// literalArgEnds reports whether a parsed literal is the
// whole argument: the next token is , or ). A literal
// followed by .method() or another operator is a dynamic
// expression whose value is not the literal.
func literalArgEnds(body string, end int) bool {
	for end < len(body) && (body[end] == ' ' || body[end] == '\t' ||
		body[end] == '\n' || body[end] == '\r') {
		end++
	}
	return end < len(body) && (body[end] == ',' || body[end] == ')')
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
// address, where browsers treat http as a secure context:
// localhost and subdomains, the whole 127/8 range in any
// WHATWG spelling, and ::1.
func isLoopback(host string) bool {
	return isLoopbackCanonical(host)
}

// classify resolves a literal script reference against the
// page with browser URL cleanup, and judges cross-origin
// by canonical host:port (default ports and trailing dots
// fold, a non-default port is a different origin).
func classify(page *url.URL, ref string) (resolved *url.URL, cross, ok bool) {
	u, err := url.Parse(cleanURLRef(ref))
	if err != nil {
		return nil, false, false
	}
	resolved = page.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false
	}
	if resolved.Host == "" {
		return nil, false, false
	}
	cross = canonicalHostPort(resolved) != canonicalHostPort(page)
	return resolved, cross, true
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
