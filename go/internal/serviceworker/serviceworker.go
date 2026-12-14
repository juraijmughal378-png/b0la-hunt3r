// Package serviceworker inventories
// navigator.serviceWorker.register shapes in recorded
// HTML/JS: which script a page tries to install as its
// service worker, and with what scope.
//
// Why it matters: a service worker is a persistent,
// origin-wide network proxy that survives the tab. An http
// script URL means the worker code itself travels a
// network-writable channel (browsers refuse it outside
// loopback, so its presence signals a broken or downgraded
// deployment); a cross-origin script is likewise refused
// and signals the same. A root scope '/' hands the worker
// every path on the origin — inventoried quietly, because
// scope is where a small compromise becomes total.
//
// Verdicts:
//   - serviceworker_http_script (loud): register() with an
//     http script URL on a non-loopback host.
//   - serviceworker_cross_origin_script (loud): register()
//     script resolving to a different host than the page.
//   - serviceworker_broad_scope (quiet): explicit scope
//     resolving to the origin root '/'. Also emitted beside
//     a loud verdict for the same call.
//   - serviceworker_same_origin_script (quiet): same-host
//     https (or loopback http) script — the ordinary shape.
//
// Register/scope category shapes are recorded; script URLs,
// hosts and scope paths never are. Only literal string
// arguments are inventoried — a variable argument's value
// is unknowable offline and is skipped, never guessed.
// Signals, not findings: registration may be guarded by
// runtime checks the recording does not show.
package serviceworker

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTTPScript        = "serviceworker_http_script"
	VerdictCrossOriginScript = "serviceworker_cross_origin_script"
	VerdictBroadScope        = "serviceworker_broad_scope"
	VerdictSameOriginScript  = "serviceworker_same_origin_script"
)

// maxBodyScan bounds the HTML/JS scanned per response.
const maxBodyScan = 256 * 1024

var (
	registerRe = regexp.MustCompile("(?is)serviceWorker\\s*\\.\\s*register\\s*\\(\\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`$]*)`)\\s*(,\\s*\\{[^}]*\\})?")
	scopeRe    = regexp.MustCompile("(?is)\\bscope\\s*:\\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`$]*)`)")
)

// Entry is one aggregated serviceworker signal. Shapes
// carries "register:same-origin:scope-root" style shapes
// only — never script URLs or hosts.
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
		return fmt.Sprintf("%s %s registers a service worker (%s) from an http script URL — worker code over a network-writable channel, refused by browsers outside loopback; %d hit(s), identities %s, statuses %v — signal only: confirm the registration is intended; fix if confirmed: serve and register the worker over https same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginScript:
		return fmt.Sprintf("%s %s registers a service worker (%s) from a cross-origin script URL — browsers refuse cross-origin workers, so this signals a broken or hijacked registration path; %d hit(s), identities %s, statuses %v — signal only: confirm the script origin is intended; fix if confirmed: host the worker same-origin over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictBroadScope:
		return fmt.Sprintf("%s %s registers a service worker (%s) with root scope '/' — the worker proxies every path on the origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s registers a same-origin service worker (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories service-worker registration shapes in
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
		if !strings.Contains(body, "serviceWorker") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, m := range registerRe.FindAllStringSubmatch(body, -1) {
			script := firstGroup(m[1:4])
			if strings.TrimSpace(script) == "" {
				continue
			}
			resolved, cross, _, ok := classify(page, script)
			if !ok {
				continue // non-http(s) script: not inventoried
			}
			scopeKind, broad := scopeShape(page, m[4])
			plainHTTP := strings.EqualFold(resolved.Scheme, "http") &&
				!isLoopback(resolved.Hostname())
			kind := "same-origin"
			if cross {
				kind = "cross-origin"
			}
			if plainHTTP {
				kind = "http"
			}
			shape := "register:" + kind + ":" + scopeKind
			loud := false
			if plainHTTP {
				add(ex, template, VerdictHTTPScript, true, shape)
				loud = true
			}
			if cross {
				add(ex, template, VerdictCrossOriginScript, true, shape)
				loud = true
			}
			if !loud {
				add(ex, template, VerdictSameOriginScript, false, shape)
			}
			if broad {
				add(ex, template, VerdictBroadScope, false, shape)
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

// scopeShape classifies the options object of a register()
// call: no scope (browser default, the script's directory),
// an explicit root scope, or an explicit narrower path.
func scopeShape(page *url.URL, options string) (kind string, broad bool) {
	m := scopeRe.FindStringSubmatch(options)
	if m == nil {
		return "scope-default", false
	}
	scope := strings.TrimSpace(firstGroup(m[1:4]))
	if scope == "" {
		return "scope-default", false
	}
	resolved, _, _, ok := classify(page, scope)
	if !ok {
		return "scope-path", false
	}
	if resolved.Path == "" || resolved.Path == "/" {
		return "scope-root", true
	}
	return "scope-path", false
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
	host = strings.ToLower(strings.Trim(host, "[]"))
	return host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "127.0.0.1" || host == "::1"
}

func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	u, err := url.Parse(strings.TrimSpace(ref))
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
	cross = !strings.EqualFold(resolved.Host, page.Host)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http")
	return resolved, cross, downgrade, true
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
