// Package postmessageguard inventories postMessage
// shapes in recorded HTML/JS response bodies.
//
// Why it matters: window.postMessage is a cross-origin
// channel with no built-in authentication. A message
// listener that never checks event.origin will act on
// messages from any site that frames or opens the page —
// a classic route to DOM XSS and account actions. The
// mirror mistake is sending with targetOrigin '*', which
// delivers the payload (sometimes tokens or state) to
// whatever origin happens to hold the window reference.
// Both shapes are visible in the recorded body, so they
// can be inventoried without a browser.
//
// Verdicts:
//   - postmessageguard_listener_no_origin_check (loud):
//     a message listener with no origin-check pattern in
//     the same body.
//   - postmessageguard_wildcard_target (loud):
//     postMessage sent with '*' as targetOrigin.
//   - postmessageguard_listener_with_origin_check
//     (quiet): listener plus an origin-check pattern.
//   - postmessageguard_explicit_target (quiet):
//     postMessage sent to an explicit origin literal.
//
// Shape names are recorded; body excerpts and payloads
// are not. Signals, not findings: the origin check may
// live in another script, and '*' may carry only public
// data — a human confirms.
package postmessageguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictListenerNoOriginCheck   = "postmessageguard_listener_no_origin_check"
	VerdictWildcardTarget          = "postmessageguard_wildcard_target"
	VerdictListenerWithOriginCheck = "postmessageguard_listener_with_origin_check"
	VerdictExplicitTarget          = "postmessageguard_explicit_target"
	VerdictListenerJSONParse       = "postmessageguard_listener_json_parse_no_origin_check"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

var (
	listenerRe = regexp.MustCompile(`addEventListener\s*\(\s*["']message["']|\bonmessage\s*=`)
	// Origin-check shapes: direct comparison, allowlist
	// membership, or a named allowlist/trusted variable.
	originCheckRe = regexp.MustCompile(`\.origin\s*(?:===|!==|==|!=)|origin\.includes\s*\(|\ballowedOrigins?\b|\btrustedOrigins?\b`)
	// Bounded argument span: up to the first semicolon,
	// capped, so a later statement's string is not read
	// as this call's targetOrigin. RE2 has no
	// backreferences, so quote styles are separate.
	wildcardSingleRe = regexp.MustCompile(`postMessage\s*\([^;]{0,200}?,\s*'\*'\s*\)`)
	wildcardDoubleRe = regexp.MustCompile(`postMessage\s*\([^;]{0,200}?,\s*"\*"\s*\)`)
	explicitSingleRe = regexp.MustCompile(`postMessage\s*\([^;]{0,200}?,\s*'(https?://[^']*)'\s*\)`)
	explicitDoubleRe = regexp.MustCompile(`postMessage\s*\([^;]{0,200}?,\s*"(https?://[^"]*)"\s*\)`)
	jsonParseRe      = regexp.MustCompile(`JSON\.parse\s*\(`)
)

// Entry is one aggregated postmessageguard signal.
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
	case VerdictListenerNoOriginCheck:
		return fmt.Sprintf("%s %s serves a postMessage listener (%s) with no origin check in the same body — any framing/opening origin may drive it; %d hit(s), identities %s, statuses %v — signal only: the check may live in another script; fix if confirmed: validate event.origin against an exact allowlist before acting on event.data",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictListenerJSONParse:
		return fmt.Sprintf("%s %s serves a postMessage listener that JSON.parse()s message data with no origin check in the same body (%s) — any origin can feed structured payloads into the handler; %d hit(s), identities %s, statuses %v — signal only: the check may live in another script; fix if confirmed: validate event.origin against an exact allowlist before parsing event.data",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWildcardTarget:
		return fmt.Sprintf("%s %s sends postMessage with targetOrigin '*' (%s) — payload goes to whatever origin holds the window; %d hit(s), identities %s, statuses %v — signal only: confirm the payload is public; fix if not: pass the exact recipient origin as targetOrigin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictListenerWithOriginCheck:
		return fmt.Sprintf("%s %s serves a postMessage listener with an origin-check pattern (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s sends postMessage to an explicit origin (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories postMessage shapes in served
// bodies, loud first, then method, template and verdict.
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
		if !strings.Contains(body, "postMessage") &&
			!strings.Contains(body, "onmessage") &&
			!strings.Contains(body, "message") {
			continue
		}
		template := templateOf(ex.URL)
		if listenerRe.MatchString(body) {
			if originCheckRe.MatchString(body) {
				add(ex, template, VerdictListenerWithOriginCheck, false, "listener+origin-check")
			} else {
				add(ex, template, VerdictListenerNoOriginCheck, true, "listener")
				if jsonParseRe.MatchString(body) {
					// Panel 2026-12-13: parsing unchecked
					// message data is the sink shape.
					add(ex, template, VerdictListenerJSONParse, true, "listener+json-parse")
				}
			}
		}
		if wildcardSingleRe.MatchString(body) || wildcardDoubleRe.MatchString(body) {
			add(ex, template, VerdictWildcardTarget, true, "wildcard-target")
		}
		// Explicit target: record only the recipient host,
		// never the full origin string with any path.
		for _, re := range []*regexp.Regexp{explicitSingleRe, explicitDoubleRe} {
			for _, m := range re.FindAllStringSubmatch(body, -1) {
				host := m[1]
				if u, err := url.Parse(m[1]); err == nil && u.Host != "" {
					host = strings.ToLower(u.Hostname())
				}
				add(ex, template, VerdictExplicitTarget, false, "explicit-target:"+host)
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
