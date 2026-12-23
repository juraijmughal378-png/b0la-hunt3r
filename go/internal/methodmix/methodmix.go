// Package methodmix is the HTTP verb-mix inventory over
// recorded traffic: the fourth extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-d.md
// §2).
//
// HTTP verb tampering exploits authorisation scoped to
// specific verbs: Apache <Limit GET POST>, Tomcat
// <http-method> constraints and per-method route guards all
// enumerate the verbs they protect, and verbs not enumerated
// bypass entirely. HEAD is the classic case — the handler
// runs like GET, middleware sometimes short-circuits auth
// on it, and frameworks auto-map it onto GET routes.
// OPTIONS and TRACE are the forgotten legacy verbs.
// Resource-based authorisation regardless of verb is the
// fix; per-method auth is a whitelist with guaranteed gaps.
//
// This module inventories, per endpoint template, the
// methods the recordings actually used and their outcomes,
// separating standard methods (GET, POST, PUT, PATCH,
// DELETE) from unusual ones (HEAD, OPTIONS, TRACE,
// CONNECT, and anything non-standard). The signal is
// asymmetry: an unusual method succeeded on a template
// where a standard method was refused — the verb-scoped
// check shape, measurable offline.
//
// Verdicts per template with an unusual method observed:
//   - verb_asymmetry: an unusual method succeeded while a
//     standard method was refused (401/403/404) on the same
//     template.
//   - unusual_method_open: an unusual method succeeded with
//     no standard-method refusal recorded.
//   - unusual_method_refused: unusual methods observed but
//     never succeeded — the guarded shape.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis/
// tenantid/redirect/enumeration/errorleak rule. HEAD
// succeeding where GET succeeds is correct HTTP; the
// asymmetry only matters when the refused standard method
// and the open unusual method reach the same handler,
// which recordings cannot prove. Confirmation needs a
// verb sweep against the live route (Week 3 traffic,
// stopped by the user) and the Week 4 oracle checking the
// effect.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package methodmix

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	// versionRe is route structure (v2, v2.0, v10.3.1),
	// never an object ID: folding it merged distinct
	// API versions into one template and fabricated
	// verb asymmetry across them (Lane AA, 2026-12-23).
	versionRe = regexp.MustCompile(`(?i)^v\d+(?:\.\d+)*$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictAsymmetry = "verb_asymmetry"
	VerdictOpen      = "unusual_method_open"
	VerdictRefused   = "unusual_method_refused"
)

var standardMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		// Matrix parameters (;jsessionid=...) never
		// belong in a template.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControl(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// validMethodToken reports whether method is a plausible
// HTTP method token (RFC 9110 tchar, bounded length).
func validMethodToken(method string) bool {
	if len(method) == 0 || len(method) > 64 {
		return false
	}
	for _, r := range method {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// effectivePort is the explicit port (leading zeros folded)
// or the scheme default.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if trimmed := strings.TrimLeft(p, "0"); trimmed != "" {
			return trimmed
		}
		return "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// shortIDSegment: cust_42, abc123, 42.json — short
// identifier values the central opaque rule (8+) misses.
func shortIDSegment(seg string) bool {
	if versionRe.MatchString(seg) {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

// MethodStat is one method's outcome record on a template.
type MethodStat struct {
	Method    string
	Hits      int
	Successes int
	Refusals  int
	Unusual   bool
}

// Entry is one template's verb-mix record. Only templates
// where an unusual method was observed are reported.
type Entry struct {
	Template string
	Methods  []MethodStat
	Verdict  string
}

// secretMethodPrefixes are credential shapes that must
// never print as a "method", however they were recorded.
// A token-shaped method is a credential stuffed into the
// field, not a verb (Lane AA, 2026-12-23: a valid token
// spelling such as SK-LIVE-… passed validMethodToken and
// printed verbatim, unlike the sibling inventories).
var secretMethodPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxp-", "xoxa-", "xoxr-", "xoxs-", "npm_", "pypi-",
	"bearer",
}

func secretShapedMethod(method string) bool {
	lowered := strings.ToLower(method)
	for _, prefix := range secretMethodPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	// Cloud key IDs are prefix-shaped, but only at
	// credential length — a short verb merely starting
	// with the same letters is still a verb.
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		if strings.HasPrefix(lowered, prefix) && len(method) >= 16 {
			return true
		}
	}
	return models.IsTokenPathSegment(method)
}

// displayMethod renders a method for Detail: a malformed
// or secret-shaped value (a hand-built entry can carry
// anything, including newlines) redacts instead of
// printing. Real custom verbs (PROPFIND, M-SEARCH) pass.
func displayMethod(method string) string {
	if !validMethodToken(method) || secretShapedMethod(method) {
		return "{redacted}"
	}
	return method
}

// scrubTemplate applies templateOf's segment cleaning to
// a hand-built template before Detail renders it, so a
// secret segment or control character cannot ride into
// a report through a hand-built Entry.
func scrubTemplate(template string) string {
	segments := []string{}
	for _, seg := range strings.Split(template, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControl(seg)
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if isIDShaped(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	template := scrubTemplate(e.Template)
	unusual := []string{}
	for _, m := range e.Methods {
		if m.Unusual && m.Successes > 0 {
			unusual = append(unusual, displayMethod(m.Method))
		}
	}
	switch e.Verdict {
	case VerdictAsymmetry:
		return fmt.Sprintf("%s refused a standard method but served unusual method(s) %s — the verb-scoped authorisation shape; a live verb sweep must confirm both reach the same handler", template, strings.Join(unusual, ", "))
	case VerdictOpen:
		return fmt.Sprintf("%s served unusual method(s) %s with no standard-method refusal recorded", template, strings.Join(unusual, ", "))
	case VerdictRefused:
		return fmt.Sprintf("%s saw unusual methods but none succeeded — the guarded shape", template)
	default:
		return fmt.Sprintf("%s verb mix could not be judged from the recording", template)
	}
}

// Analyze inventories verb mix per template over the
// recordings, in verdict-severity order, then template
// order. Templates with only standard methods are omitted.
func Analyze(exchanges []models.Exchange) []Entry {
	templates := map[string]map[string]*MethodStat{}
	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		if template == "" {
			continue
		}
		fields := strings.Fields(ex.Method)
		if len(fields) == 0 {
			continue
		}
		method := strings.ToUpper(fields[0])
		if !validMethodToken(method) || secretShapedMethod(method) {
			// Not an HTTP method token (or absurdly long,
			// or a credential stuffed into the field):
			// whatever was recorded must not be
			// inventoried or printed as a verb.
			continue
		}
		// Group per origin: same path on two hosts, schemes
		// or ports is two surfaces, never one asymmetry. An
		// explicit default port and a trailing dot are the
		// same origin.
		origin := ""
		if parsed, err := url.Parse(ex.URL); err == nil {
			origin = strings.ToLower(parsed.Scheme) + "://" +
				strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".") +
				":" + effectivePort(parsed)
		}
		groupKey := origin + "\x00" + template
		byMethod, ok := templates[groupKey]
		if !ok {
			byMethod = map[string]*MethodStat{}
			templates[groupKey] = byMethod
		}
		stat, ok := byMethod[method]
		if !ok {
			stat = &MethodStat{Method: method, Unusual: !standardMethods[method]}
			byMethod[method] = stat
		}
		stat.Hits++
		if ex.Status >= 200 && ex.Status < 300 {
			stat.Successes++
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			stat.Refusals++
		}
	}
	out := []Entry{}
	for groupKey, byMethod := range templates {
		_, template, _ := strings.Cut(groupKey, "\x00")
		entry := Entry{Template: template}
		unusualSeen, unusualOpen, standardRefused := false, false, false
		for _, stat := range byMethod {
			entry.Methods = append(entry.Methods, *stat)
			if stat.Unusual {
				unusualSeen = true
				if stat.Successes > 0 {
					unusualOpen = true
				}
			} else if stat.Refusals > 0 {
				standardRefused = true
			}
		}
		if !unusualSeen {
			continue
		}
		sort.Slice(entry.Methods, func(i, j int) bool {
			return entry.Methods[i].Method < entry.Methods[j].Method
		})
		switch {
		case unusualOpen && standardRefused:
			entry.Verdict = VerdictAsymmetry
		case unusualOpen:
			entry.Verdict = VerdictOpen
		default:
			entry.Verdict = VerdictRefused
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictAsymmetry: 0, VerdictOpen: 1, VerdictRefused: 2}
	// Entries from different origins can share verdict and
	// template; the method signature breaks the tie so map
	// iteration order never leaks into the output.
	signature := func(e Entry) string {
		parts := make([]string, len(e.Methods))
		for i, m := range e.Methods {
			parts[i] = fmt.Sprintf("%s/%d/%d/%d", m.Method, m.Hits, m.Successes, m.Refusals)
		}
		return strings.Join(parts, ",")
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return signature(out[i]) < signature(out[j])
	})
	return out
}
