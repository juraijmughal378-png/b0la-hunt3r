// Package basetag inventories <base href> shapes in
// recorded HTML: the element that re-roots every relative
// URL on the page — links, form actions, scripts, images.
//
// Why it matters: one <base> tag silently retargets the
// whole page. A cross-origin base means relative form
// actions and script srcs resolve to another host: form
// data (credentials included) posts there, and relative
// scripts load from there. An http base on an https page
// downgrades all of those to a network-writable channel.
// It is also the payload an HTML injection wants most,
// which is why CSP base-uri exists (see cspguard); this
// module inventories the base actually served.
//
// Verdicts:
//   - basetag_cross_origin_base (loud): base href resolves
//     to a different host than the page.
//   - basetag_http_base (loud): https page with an http
//     base href (downgrade of every relative URL).
//   - basetag_same_origin_base (quiet): same-host or
//     relative base — the ordinary shape.
//
// Only the first <base> with an href counts, matching
// browser behaviour; later base tags are inert and ignored.
// Base category shapes are recorded; base URLs, hosts and
// paths never are. Signals, not findings: a cross-origin
// base may be a deliberate CDN/asset root the recording
// cannot judge.
package basetag

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginBase = "basetag_cross_origin_base"
	VerdictHTTPBase        = "basetag_http_base"
	VerdictSameOriginBase  = "basetag_same_origin_base"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var baseRe = regexp.MustCompile(`(?is)<base\b[^>]*>`)

// Entry is one aggregated basetag signal. Shapes carries
// "base:cross-origin" style shapes only — never base URLs
// or hosts.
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
	case VerdictCrossOriginBase:
		return fmt.Sprintf("%s %s carries a cross-origin <base href> (%s) — every relative link, form action and script on the page resolves to another host; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate asset root; fix if not: remove the base or point it same-origin, and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPBase:
		return fmt.Sprintf("%s %s is https but its <base href> (%s) is http — every relative URL on the page downgrades to a network-writable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the base is intended; fix if confirmed: use the https base and set CSP base-uri 'self'",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin <base href> (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories base-tag shapes in served HTML
// responses, loud first, then method, template and verdict.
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
		if !strings.Contains(strings.ToLower(body), "<base") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		for _, tag := range baseRe.FindAllString(body, -1) {
			href := strings.TrimSpace(attrValue(tag, "href"))
			if href == "" {
				continue // target-only base: does not re-root
			}
			_, cross, downgrade, ok := classify(page, href)
			if !ok {
				break // first href wins in browsers, even unusable
			}
			kind := "same-origin"
			if isRelativeRef(href) {
				kind = "relative"
			}
			if cross {
				kind = "cross-origin"
			}
			if downgrade {
				kind = "http"
			}
			shape := "base:" + kind
			loud := false
			if cross {
				add(ex, template, VerdictCrossOriginBase, true, shape)
				loud = true
			}
			if downgrade {
				add(ex, template, VerdictHTTPBase, true, shape)
				loud = true
			}
			if !loud {
				add(ex, template, VerdictSameOriginBase, false, shape)
			}
			break // only the first base href takes effect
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

// isRelativeRef reports whether href carries no scheme and
// no authority, so it can only re-root within the page's
// own origin.
func isRelativeRef(href string) bool {
	u, err := url.Parse(href)
	return err == nil && u.Scheme == "" && u.Host == ""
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

func attrValue(tag, name string) string {
	re := regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(name) +
		`\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, v := range m[1:] {
		if v != "" {
			return v
		}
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
