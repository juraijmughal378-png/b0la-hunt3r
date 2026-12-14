// Package protocolhandlerguard inventories Protocol Handler shapes in recorded
// HTML/JS bodies: navigator.registerProtocolHandler.
//
// Why it matters: Registering a protocol handler makes the site the default
// opener for a scheme — a hijacked or unexpected
// registration reroutes other apps' links into this origin,
// so scheme and handler URL shapes are inventoried (never
// recorded).
//
// Verdicts:
//   - protocolhandlerguard_insecure_context (loud): a listed shape on
//     a page served over http:// (loopback hosts
//     excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - protocolhandlerguard_register (quiet): registerProtocolHandler shape.
//   - protocolhandlerguard_unregister (quiet): unregisterProtocolHandler shape.
//   - protocolhandlerguard_builtin_scheme (loud): registering for a
//     built-in scheme (mailto, tel, sms, bitcoin, geo, ...) instead of
//     a web+ custom scheme — reroutes other apps' links here.
//
// Category shapes are recorded; argument values, URLs
// and every other detail never are. Signals, not
// findings: a human confirms the flow is the
// product's own.
package protocolhandlerguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext = "protocolhandlerguard_insecure_context"
	VerdictRegister        = "protocolhandlerguard_register"
	VerdictUnregister      = "protocolhandlerguard_unregister"
	VerdictBuiltinScheme   = "protocolhandlerguard_builtin_scheme"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated protocolhandlerguard signal. Shapes carries
// category shapes only — never values or URLs.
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
	if e.Verdict == VerdictInsecureContext {
		return fmt.Sprintf("%s %s uses Protocol Handler (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets this run there inherits that risk; signal only: browsers normally gate this API behind secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
	return fmt.Sprintf("%s %s uses Protocol Handler (%s) — inventoried for review; signal only: this is usually the product working as designed, a human confirms the flow; %d hit(s), identities %s, statuses %v",
		e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
}

// Analyze inventories Protocol Handler shapes in served responses,
// loud first, then method, template and verdict.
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
		if !(strings.Contains(lower, "protocolhandler")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		insecure := strings.EqualFold(page.Scheme, "http") &&
			!isLoopbackHost(page.Hostname())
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
		for _, p := range patterns {
			for range p.re.FindAllStringIndex(body, -1) {
				if insecure {
					add(VerdictInsecureContext, true, p.shape)
				} else {
					add(p.verdict, p.loud, p.shape)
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

type pattern struct {
	re      *regexp.Regexp
	verdict string
	shape   string
	loud    bool
}

var patterns = []pattern{
	{regexp.MustCompile(`\bnavigator\s*(?:\?\.|\.)\s*registerProtocolHandler\s*\(`), VerdictRegister, "registerProtocolHandler", false},
	{regexp.MustCompile(`\bregisterProtocolHandler\s*\(\s*['"](?:mailto|tel|sms|bitcoin|geo|urn|im|irc|mid|mms|news|nntp|prospero|rtsp|service|sip|sips|snmp|ssh|telnet|tftp|xmpp)['"]`), VerdictBuiltinScheme, "registerProtocolHandler:builtin-scheme", true},
	{regexp.MustCompile(`\bnavigator\s*(?:\?\.|\.)\s*unregisterProtocolHandler\s*\(`), VerdictUnregister, "unregisterProtocolHandler", false},
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" ||
		host == "::1" || strings.HasSuffix(host, ".localhost")
}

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
