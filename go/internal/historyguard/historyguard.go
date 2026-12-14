// Package historyguard inventories History API shapes
// in recorded HTML/JS bodies: history.pushState and
// history.replaceState calls, the origin shape of their
// URL argument, and sensitive-looking keys in their
// state object.
//
// Why it matters: pushState rewrites the address bar
// without a navigation, so it is the primitive behind
// both legitimate SPA routing and URL-spoofing tricks.
// Browsers throw a SecurityError for a cross-origin URL
// argument, so recorded code attempting one is either
// broken or probing the boundary — either way a reviewer
// should see it. A javascript: URL argument is the same
// class of attempt. State objects are persisted in
// session history and readable by any script on the
// page, so token/password/session keys parked there
// widen the blast radius of any XSS.
//
// Verdicts:
//   - historyguard_cross_origin_url (loud): URL argument
//     is an absolute or protocol-relative URL whose
//     origin differs from the page origin.
//   - historyguard_javascript_url (loud): URL argument
//     is a javascript: URL.
//   - historyguard_foreign_scheme_url (loud): URL
//     argument carries another non-http(s) scheme
//     (data:, vbscript:, file:, ...).
//   - historyguard_same_origin_url (quiet): relative or
//     same-origin absolute URL — normal SPA routing.
//   - historyguard_dynamic_url (quiet): URL argument is
//     a variable or template expression this scan cannot
//     classify offline.
//   - historyguard_no_url (quiet): no URL argument, or
//     null/undefined — state-only update.
//   - historyguard_sensitive_state_key (quiet): state
//     object carries a sensitive-category key (token,
//     password, session, ...); category only.
//
// URL values, hosts, state values and full key names
// never are recorded. Signals, not findings: the call
// may sit in dead code or behind a guard, and the
// browser would refuse the loud shapes at runtime — a
// human confirms intent.
package historyguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginURL    = "historyguard_cross_origin_url"
	VerdictJavascriptURL     = "historyguard_javascript_url"
	VerdictForeignSchemeURL  = "historyguard_foreign_scheme_url"
	VerdictSameOriginURL     = "historyguard_same_origin_url"
	VerdictDynamicURL        = "historyguard_dynamic_url"
	VerdictNoURL             = "historyguard_no_url"
	VerdictSensitiveStateKey = "historyguard_sensitive_state_key"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated historyguard signal. Shapes
// carries category shapes only — never values or hosts.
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
	case VerdictCrossOriginURL:
		return fmt.Sprintf("%s %s calls the History API with a cross-origin URL argument (%s) — browsers refuse this with a SecurityError, so the code is broken or probing the URL-spoofing boundary; signal only: it may be dead code; fix if confirmed: keep pushState/replaceState URLs same-origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictJavascriptURL:
		return fmt.Sprintf("%s %s calls the History API with a javascript: URL argument (%s) — never a legitimate routing target; signal only: it may be dead code and browsers refuse it; fix if confirmed: remove the javascript: URL from history calls; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictForeignSchemeURL:
		return fmt.Sprintf("%s %s calls the History API with a non-http(s) scheme URL argument (%s) — browsers refuse foreign schemes here; signal only: it may be dead code; fix if confirmed: keep history URLs http(s) and same-origin; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginURL:
		return fmt.Sprintf("%s %s rewrites the URL same-origin via the History API (%s) — normal SPA routing, inventoried beside the loud shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDynamicURL:
		return fmt.Sprintf("%s %s calls the History API with a dynamic URL argument (%s) this offline scan cannot classify — a reviewer traces where the value comes from; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSensitiveStateKey:
		return fmt.Sprintf("%s %s parks a sensitive-category key in history state (%s) — state persists in session history and is readable by any script on the page; signal only: the value may be a harmless flag; fix if confirmed: keep secrets out of history state; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s updates history state without a URL argument (%s) — inventoried beside the URL shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories History API shapes in served
// HTML/JS responses, loud first, then method, template
// and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		lower := strings.ToLower(body)
		if !strings.Contains(lower, "history") ||
			!(strings.Contains(lower, "pushstate") ||
				strings.Contains(lower, "replacestate")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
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
		scan(body, page, add)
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

var (
	historyCallRe = regexp.MustCompile(`(?:\bwindow\s*\.\s*)?\bhistory\s*\.\s*(pushState|replaceState)\s*\(`)
	stateKeyRe    = regexp.MustCompile(`(?:["']([A-Za-z_$][\w$-]*)["']|\b([A-Za-z_$][\w$]*))\s*:`)
	schemeRe      = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
)

// scan inventories one body. add records one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, m := range historyCallRe.FindAllStringSubmatchIndex(body, -1) {
		method := body[m[2]:m[3]]
		args := splitTopLevel(callArgs(body, m[1]))
		if len(args) > 0 {
			seen := map[string]bool{}
			for _, km := range stateKeyRe.FindAllStringSubmatch(args[0], -1) {
				key := km[1]
				if key == "" {
					key = km[2]
				}
				if cat := categorizeKey(key); cat != "" && !seen[cat] {
					seen[cat] = true
					add(VerdictSensitiveStateKey, false,
						method+":state-key:"+cat)
				}
			}
		}
		verdict, loud, suffix := classifyCall(args, page)
		add(verdict, loud, method+":"+suffix)
	}
}

// classifyCall judges the URL argument (third) of one
// history call. The returned suffix completes the shape.
func classifyCall(args []string, page *url.URL) (string, bool, string) {
	if len(args) < 3 {
		return VerdictNoURL, false, "no-url"
	}
	raw := strings.TrimSpace(args[2])
	if raw == "null" || raw == "undefined" {
		return VerdictNoURL, false, "no-url"
	}
	literal, ok := stringLiteral(raw)
	if !ok {
		return VerdictDynamicURL, false, "dynamic-url"
	}
	return classifyURL(literal, page)
}

// classifyURL judges one literal URL argument against
// the page origin.
func classifyURL(literal string, page *url.URL) (string, bool, string) {
	trimmed := strings.TrimLeft(literal, " \t\r\n\x00")
	if trimmed == "" {
		// Empty string keeps the current URL.
		return VerdictSameOriginURL, false, "same-origin:empty"
	}
	if m := schemeRe.FindStringSubmatch(trimmed); m != nil {
		scheme := strings.ToLower(m[1])
		switch scheme {
		case "javascript":
			return VerdictJavascriptURL, true, "javascript-url"
		case "http", "https":
			u, err := url.Parse(trimmed)
			if err != nil || u.Host == "" {
				return VerdictDynamicURL, false, "dynamic-url"
			}
			if sameOrigin(u, page) {
				return VerdictSameOriginURL, false, "same-origin:absolute"
			}
			return VerdictCrossOriginURL, true, "cross-origin:absolute"
		default:
			return VerdictForeignSchemeURL, true, "foreign-scheme-url"
		}
	}
	// Protocol-relative, including the backslash forms
	// browsers normalise to "//" on special schemes.
	normalized := strings.ReplaceAll(trimmed, `\`, "/")
	if strings.HasPrefix(normalized, "//") {
		u, err := url.Parse(normalized)
		if err != nil || u.Host == "" {
			return VerdictDynamicURL, false, "dynamic-url"
		}
		u.Scheme = page.Scheme
		if sameOrigin(u, page) {
			return VerdictSameOriginURL, false, "same-origin:protocol-relative"
		}
		return VerdictCrossOriginURL, true, "cross-origin:protocol-relative"
	}
	return VerdictSameOriginURL, false, "same-origin:relative"
}

// sameOrigin compares scheme, host and effective port.
func sameOrigin(u, page *url.URL) bool {
	return strings.EqualFold(u.Scheme, page.Scheme) &&
		strings.EqualFold(u.Hostname(), page.Hostname()) &&
		effectivePort(u) == effectivePort(page)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// categorizeKey maps a state-object key to a sensitive
// category, or "" for ordinary keys. Only the category
// is ever recorded, never the key or its value.
func categorizeKey(key string) string {
	lower := strings.ToLower(key)
	compact := strings.NewReplacer("-", "", "_", "").Replace(lower)
	switch {
	case strings.Contains(lower, "password") ||
		strings.Contains(lower, "passwd"):
		return "password"
	case strings.Contains(compact, "apikey"):
		return "api-key"
	case strings.Contains(lower, "credential"):
		return "credential"
	case strings.Contains(lower, "token"):
		return "token"
	case strings.Contains(lower, "secret"):
		return "secret"
	case strings.Contains(lower, "session"):
		return "session"
	case strings.Contains(lower, "csrf"):
		return "csrf"
	case strings.Contains(lower, "authorization") ||
		lower == "auth" || strings.HasPrefix(lower, "auth_") ||
		strings.HasPrefix(lower, "auth-"):
		return "auth"
	case lower == "otp" || strings.HasPrefix(lower, "otp_") ||
		strings.HasSuffix(lower, "_otp"):
		return "otp"
	}
	return ""
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start, honouring quotes
// and nesting; unterminated calls run to the body end.
func callArgs(body string, start int) string {
	depth := 1
	var quote byte
	for i := start; i < len(body); i++ {
		c := body[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return body[start:i]
			}
		}
	}
	return body[start:]
}

// splitTopLevel splits an argument list on commas that
// are not nested or quoted.
func splitTopLevel(args string) []string {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	parts := []string{}
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, args[start:])
}

// stringLiteral extracts a plain quoted literal; a
// template literal with an interpolation is dynamic.
func stringLiteral(raw string) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	q := raw[0]
	if q != '\'' && q != '"' && q != '`' {
		return "", false
	}
	if raw[len(raw)-1] != q {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if q == '`' && strings.Contains(inner, "${") {
		return "", false
	}
	return inner, true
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
