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

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	unusual := []string{}
	for _, m := range e.Methods {
		if m.Unusual && m.Successes > 0 {
			unusual = append(unusual, m.Method)
		}
	}
	switch e.Verdict {
	case VerdictAsymmetry:
		return fmt.Sprintf("%s refused a standard method but served unusual method(s) %s — the verb-scoped authorisation shape; a live verb sweep must confirm both reach the same handler", e.Template, strings.Join(unusual, ", "))
	case VerdictOpen:
		return fmt.Sprintf("%s served unusual method(s) %s with no standard-method refusal recorded", e.Template, strings.Join(unusual, ", "))
	case VerdictRefused:
		return fmt.Sprintf("%s saw unusual methods but none succeeded — the guarded shape", e.Template)
	default:
		return fmt.Sprintf("%s verb mix could not be judged from the recording", e.Template)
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
		method := strings.ToUpper(strings.TrimSpace(stripControl(ex.Method)))
		if fields := strings.Fields(method); len(fields) > 0 {
			method = fields[0]
		}
		if method == "" {
			continue
		}
		// Group per host: same path on two hosts is two
		// surfaces, never one asymmetry.
		host := ""
		if parsed, err := url.Parse(ex.URL); err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
		groupKey := host + "\x00" + template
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
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}
