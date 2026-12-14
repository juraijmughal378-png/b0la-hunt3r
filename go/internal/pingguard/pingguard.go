// Package pingguard inventories hyperlink auditing
// (<a ping="…"> / <area ping="…">) shapes in recorded
// HTML.
//
// Why it matters: a ping attribute makes the browser
// POST to the listed URLs when the link is clicked —
// invisible to the user, not shown in the status bar,
// and not covered by the link's visible destination.
// Cross-origin pings are a tracking shape; an http ping
// target from an https page leaks the click (and the
// Ping-From / Ping-To headers) in cleartext and is
// mixed content; a non-http(s) ping scheme is never
// legitimate auditing. A same-origin https ping is the
// inventoried, expected shape.
//
// Verdicts:
//   - pingguard_ping_downgrade (loud): https page, http
//     ping target.
//   - pingguard_ping_bad_scheme (loud): ping target with
//     a scheme other than http/https (javascript:, data:,
//     file:, …).
//   - pingguard_cross_origin_ping (quiet): ping target
//     on another origin — tracking shape, inventoried.
//   - pingguard_multi_target_ping (quiet): one link
//     pings two or more distinct origins.
//   - pingguard_same_origin_ping (quiet): same-origin
//     (or relative) ping target — the expected shape.
//
// Only target relation classes are recorded — never ping
// URLs or hosts. Signals, not findings: first-party
// analytics may ping cross-origin deliberately.
package pingguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictPingDowngrade   = "pingguard_ping_downgrade"
	VerdictPingBadScheme   = "pingguard_ping_bad_scheme"
	VerdictCrossOriginPing = "pingguard_cross_origin_ping"
	VerdictMultiTargetPing = "pingguard_multi_target_ping"
	VerdictSameOriginPing  = "pingguard_same_origin_ping"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var linkRe = regexp.MustCompile(`(?is)<(?:a|area)\b[^>]*>`)

// Entry is one aggregated pingguard signal. Shapes
// carries target relation classes only — never URLs.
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
	case VerdictPingDowngrade:
		return fmt.Sprintf("%s %s carries a link whose ping target downgrades https to http (%s) — the click leaks in cleartext; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: ping https targets only, or drop the attribute",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPingBadScheme:
		return fmt.Sprintf("%s %s carries a link with a non-http(s) ping target (%s) — never legitimate hyperlink auditing; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: remove the ping attribute",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginPing:
		return fmt.Sprintf("%s %s carries a link that pings a cross-origin target on click (%s) — invisible tracking shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMultiTargetPing:
		return fmt.Sprintf("%s %s carries a link that pings multiple distinct origins on click (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin ping target (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories ping attribute shapes in served
// HTML responses, loud first, then method, template and
// verdict. Hits counts ping targets (multi-target counts
// links).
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
		if !strings.Contains(strings.ToLower(body), "ping") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, tag := range linkRe.FindAllString(body, -1) {
			ping, ok := attrValue(tag, "ping")
			if !ok {
				continue
			}
			targets := strings.Fields(ping)
			origins := map[string]bool{}
			for _, raw := range targets {
				verdict, loud, shape, origin := classifyTarget(page, raw)
				if origin != "" {
					origins[origin] = true
				}
				if verdict != "" {
					add(ex, template, verdict, loud, shape)
				}
			}
			if len(origins) >= 2 {
				add(ex, template, VerdictMultiTargetPing, false,
					fmt.Sprintf("origins=%d", len(origins)))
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

// classifyTarget judges one ping target against the page
// origin. origin is the target's scheme://host for
// multi-target counting (never recorded); "" for bad
// schemes and unparseable targets.
func classifyTarget(page *url.URL, raw string) (verdict string, loud bool, shape, origin string) {
	ref, err := url.Parse(raw)
	if err != nil {
		return VerdictPingBadScheme, true, "target:unparseable", ""
	}
	if ref.Scheme != "" && ref.Scheme != "http" && ref.Scheme != "https" {
		return VerdictPingBadScheme, true, "target:bad-scheme", ""
	}
	resolved := page.ResolveReference(ref)
	origin = resolved.Scheme + "://" + resolved.Host
	sameOrigin := strings.EqualFold(resolved.Scheme, page.Scheme) &&
		strings.EqualFold(resolved.Host, page.Host)
	switch {
	case strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http"):
		return VerdictPingDowngrade, true, "target:http-downgrade", origin
	case sameOrigin:
		return VerdictSameOriginPing, false, "target:same-origin", origin
	default:
		return VerdictCrossOriginPing, false, "target:cross-origin", origin
	}
}

var (
	attrRes   = map[string]*regexp.Regexp{}
	attrResMu sync.Mutex
)

// attrValue extracts an attribute value from a tag. The
// attribute name must start at a boundary that is not a
// hyphen, so data-ping never matches ping.
func attrValue(tag, name string) (string, bool) {
	attrResMu.Lock()
	re, ok := attrRes[name]
	attrResMu.Unlock()
	if !ok {
		re = regexp.MustCompile(`(?is)(?:^|[\s/])` + regexp.QuoteMeta(name) +
			`\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
		attrResMu.Lock()
		attrRes[name] = re
		attrResMu.Unlock()
	}
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	for _, v := range m[1:] {
		if v != "" {
			return v, true
		}
	}
	return "", true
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
