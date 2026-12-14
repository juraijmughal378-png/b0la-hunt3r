// Package windowopenguard inventories window.open call
// shapes in recorded HTML/JS bodies: the URL category
// and whether the features string severs the opener.
//
// Why it matters: a window opened cross-origin without
// noopener historically kept a window.opener handle
// back to this page (reverse tabnabbing — the new page
// navigates the original tab to a phishing clone), and
// an explicit "opener" feature re-enables that handle
// even in modern browsers, which otherwise imply
// noopener for _blank. A javascript: URL handed to
// window.open executes script in the opener's context
// when the target is same-origin/about:blank — a DOM
// sink shape. targetblank inventories _blank links;
// domsink inventories javascript: attributes; neither
// reads window.open calls.
//
// Verdicts:
//   - windowopen_javascript_url (loud): literal
//     javascript: URL argument.
//   - windowopen_cross_origin_no_noopener (loud):
//     literal cross-origin URL, features without
//     noopener/noreferrer (explicit opener included).
//   - windowopen_protected (quiet): noopener or
//     noreferrer in the features string — the good
//     shape, any origin.
//   - windowopen_same_origin (quiet): literal
//     same-origin/relative URL without noopener.
//   - windowopen_same_window (quiet): literal
//     _self/_parent/_top target — no new window, opener
//     irrelevant.
//   - windowopen_dynamic_url (quiet): non-literal URL
//     argument — origin unjudgeable from the recording.
//   - windowopen_other_scheme (quiet): literal
//     non-http(s) URL (about:blank included).
//
// Shapes carry category only — URLs, hosts and feature
// values are never recorded. Signals, not findings: a
// match inside a comment/string is counted, modern
// browsers imply noopener for _blank, and a dynamic URL
// may be constant-folded safe at runtime.
package windowopenguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictJavaScriptURL         = "windowopen_javascript_url"
	VerdictCrossOriginNoNoopener = "windowopen_cross_origin_no_noopener"
	VerdictProtected             = "windowopen_protected"
	VerdictSameOrigin            = "windowopen_same_origin"
	VerdictSameWindow            = "windowopen_same_window"
	VerdictDynamicURL            = "windowopen_dynamic_url"
	VerdictOtherScheme           = "windowopen_other_scheme"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

var callRe = regexp.MustCompile(
	`(?i)\b(?:window|self|globalThis)\s*\.\s*open\s*\(`)

// Entry is one aggregated windowopenguard signal. Shapes
// carries category only — never URLs or hosts.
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
	case VerdictJavaScriptURL:
		return fmt.Sprintf("%s %s calls window.open with a javascript: URL (%s) — script execution in the opener context when the target inherits it; %d hit(s), identities %s, statuses %v — signal only: confirm the call is reachable and not a comment/string; fix if confirmed: navigate to a real URL and run code directly, never via a javascript: window",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginNoNoopener:
		return fmt.Sprintf("%s %s calls window.open cross-origin without noopener (%s) — reverse-tabnabbing shape, live on older browsers and wherever opener is explicit; %d hit(s), identities %s, statuses %v — signal only: modern browsers imply noopener for _blank; fix if confirmed: add \"noopener,noreferrer\" to the features string",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictProtected:
		return fmt.Sprintf("%s %s calls window.open with noopener/noreferrer (%s) — the opener is severed; the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOrigin:
		return fmt.Sprintf("%s %s calls window.open with a same-origin URL and no noopener (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameWindow:
		return fmt.Sprintf("%s %s calls window.open into the same window/frame (%s) — no new window, opener irrelevant; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDynamicURL:
		return fmt.Sprintf("%s %s calls window.open with a non-literal URL (%s) — origin unjudgeable from the recording; %d hit(s), identities %s, statuses %v — signal only: confirm user input cannot steer it cross-origin or to javascript:",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s calls window.open with a non-http(s) URL (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories window.open shapes in served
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
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "open") {
			continue
		}
		template := templateOf(ex.URL)
		for _, loc := range callRe.FindAllStringIndex(body, -1) {
			args, ok := splitArgs(body[loc[1]:])
			if !ok {
				continue // unbalanced: not a readable call
			}
			verdict, loud, shape := classifyCall(page, args)
			add(ex, template, verdict, loud, shape)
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

// splitArgs splits a call argument list starting just
// after "(", respecting quotes and nesting. ok is false
// when no closing paren is found.
func splitArgs(rest string) ([]string, bool) {
	args := []string{}
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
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
		case ')':
			if depth == 0 {
				args = append(args, rest[start:i])
				return args, true
			}
			depth--
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				args = append(args, rest[start:i])
				start = i + 1
			}
		}
	}
	return nil, false
}

// literalArg returns the string value of a quoted
// literal argument; ok is false for expressions and for
// template literals carrying ${} interpolation.
func literalArg(arg string) (string, bool) {
	s := strings.TrimSpace(arg)
	if len(s) < 2 {
		return "", false
	}
	q := s[0]
	if q != '\'' && q != '"' && q != '`' {
		return "", false
	}
	if s[len(s)-1] != q {
		return "", false
	}
	inner := s[1 : len(s)-1]
	if q == '`' && strings.Contains(inner, "${") {
		return "", false
	}
	return inner, true
}

// classifyCall judges one window.open call's arguments.
func classifyCall(page *url.URL, args []string) (string, bool, string) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return VerdictOtherScheme, false, "no-url-argument"
	}
	rawURL, isLiteral := literalArg(args[0])
	if !isLiteral {
		return VerdictDynamicURL, false, "dynamic-url"
	}
	features := ""
	if len(args) > 2 {
		if f, ok := literalArg(args[2]); ok {
			features = strings.ToLower(f)
		}
	}
	protected := hasFeature(features, "noopener") ||
		hasFeature(features, "noreferrer")
	explicitOpener := hasFeature(features, "opener") && !protected

	trimmed := strings.TrimSpace(rawURL)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "javascript:") {
		return VerdictJavaScriptURL, true, "javascript-url"
	}
	if len(args) > 1 {
		if target, ok := literalArg(args[1]); ok {
			switch strings.ToLower(strings.TrimSpace(target)) {
			case "_self", "_parent", "_top":
				return VerdictSameWindow, false,
					"target:" + strings.ToLower(strings.TrimSpace(target))
			}
		}
	}
	origin := originRelation(page, trimmed) // same|cross|other|blank
	switch {
	case protected:
		if origin == "same" || origin == "cross" {
			return VerdictProtected, false, origin + "-origin:noopener"
		}
		return VerdictProtected, false, origin + ":noopener"
	case origin == "cross":
		shape := "cross-origin:no-noopener"
		if explicitOpener {
			shape = "cross-origin:explicit-opener"
		}
		return VerdictCrossOriginNoNoopener, true, shape
	case origin == "same":
		return VerdictSameOrigin, false, "same-origin:no-noopener"
	default:
		return VerdictOtherScheme, false, origin + "-scheme"
	}
}

// hasFeature reports whether a window-features string
// carries the named token ("noopener", "width=800", …).
func hasFeature(features, name string) bool {
	for _, tok := range strings.FieldsFunc(features, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	}) {
		if tok == name || strings.HasPrefix(tok, name+"=") {
			return true
		}
	}
	return false
}

// originRelation classifies a literal URL against the
// page origin: "same", "cross", "other" (non-http(s))
// or "blank" (empty/about:blank).
func originRelation(page *url.URL, raw string) string {
	if raw == "" || strings.EqualFold(raw, "about:blank") {
		return "blank"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "other"
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "http" || scheme == "https":
		if strings.EqualFold(page.Scheme, scheme) &&
			strings.EqualFold(page.Hostname(), u.Hostname()) &&
			effectivePort(page) == effectivePort(u) {
			return "same"
		}
		return "cross"
	case scheme == "" && u.Host != "":
		// Protocol-relative inherits the page scheme,
		// and its port when none is named.
		if strings.EqualFold(page.Hostname(), u.Hostname()) &&
			(u.Port() == "" || u.Port() == effectivePort(page)) {
			return "same"
		}
		return "cross"
	case scheme == "":
		return "same" // relative URL
	default:
		return "other"
	}
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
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
