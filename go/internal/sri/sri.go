// Package sri inventories subresource-integrity and
// mixed-content shapes in recorded HTML responses:
// cross-origin scripts and stylesheets loaded without an
// integrity hash, and https pages pulling http
// subresources.
//
// Why it matters: a cross-origin script without SRI is a
// standing supply-chain delegation — whoever controls
// (or compromises) that origin runs code in the page's
// origin, with the victim's session. Mixed content
// downgrades an https page's transport for the
// subresource, and active mixed content (scripts) is
// script injection for any network attacker. Header
// policy modules judge response headers; this module
// reads what the body actually loads.
//
// Verdicts:
//   - sri_script_no_integrity (loud): cross-origin
//     <script src> with no integrity attribute on a
//     served page.
//   - sri_style_no_integrity (quiet): cross-origin
//     stylesheet without integrity — defacement-grade,
//     inventoried quiet.
//   - sri_mixed_active (loud): https page loading an
//     http script or stylesheet.
//   - sri_mixed_passive (quiet): https page loading http
//     images/media/frames.
//   - sri_integrity_observed (quiet): cross-origin
//     subresources carrying integrity hashes — the good
//     shape, inventoried so coverage is visible.
//
// Subresource hosts are recorded (they are page-visible
// infrastructure, not secrets); full URLs and query
// strings are not. Signals, not findings: a first-party
// CDN under the same control may be deliberate.
package sri

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictScriptNoIntegrity = "sri_script_no_integrity"
	VerdictStyleNoIntegrity  = "sri_style_no_integrity"
	VerdictMixedActive       = "sri_mixed_active"
	VerdictMixedPassive      = "sri_mixed_passive"
	VerdictIntegrityObserved = "sri_integrity_observed"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	scriptTagRe = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>`)
	linkTagRe   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	imgTagRe    = regexp.MustCompile(`(?is)<(?:img|iframe|video|audio|source)\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>`)
	hrefRe      = regexp.MustCompile(`(?is)\bhref\s*=\s*["']([^"']+)["']`)
	relRe       = regexp.MustCompile(`(?is)\brel\s*=\s*["']([^"']*)["']`)
	integrityRe = regexp.MustCompile(`(?is)\bintegrity\s*=`)
)

// Entry is one aggregated sri signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictScriptNoIntegrity:
		return fmt.Sprintf("%s %s loads cross-origin scripts without integrity hashes (%s) — supply-chain delegation into the page origin; %d hit(s), identities %s, statuses %v — signal only: a first-party CDN may be deliberate; fix if not: pin SRI hashes and a CSP script-src allowlist",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictStyleNoIntegrity:
		return fmt.Sprintf("%s %s loads cross-origin stylesheets without integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictMixedActive:
		return fmt.Sprintf("%s %s is https but loads active subresources over http (%s) — transport downgrade on executable content; %d hit(s), identities %s, statuses %v — signal only: confirm the page is really served over https in production; fix if confirmed: serve every subresource over https and add upgrade-insecure-requests",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictMixedPassive:
		return fmt.Sprintf("%s %s is https but loads passive subresources over http (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s loads cross-origin subresources with integrity hashes (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories SRI/mixed-content shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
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
		if !strings.Contains(strings.ToLower(body), "<") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")

		judge := func(rawSrc, kind string, hasIntegrity bool) {
			src := strings.TrimSpace(rawSrc)
			if src == "" || strings.HasPrefix(strings.ToLower(src), "data:") {
				return
			}
			resolved := resolve(page, src)
			if resolved == nil || resolved.Host == "" {
				return
			}
			host := strings.ToLower(resolved.Hostname())
			crossOrigin := !strings.EqualFold(resolved.Host, page.Host)
			if httpsPage && strings.EqualFold(resolved.Scheme, "http") {
				if kind == "script" || kind == "style" {
					add(ex, template, VerdictMixedActive, true, host)
				} else {
					add(ex, template, VerdictMixedPassive, false, host)
				}
			}
			if !crossOrigin {
				return
			}
			switch {
			case hasIntegrity:
				add(ex, template, VerdictIntegrityObserved, false, host)
			case kind == "script":
				add(ex, template, VerdictScriptNoIntegrity, true, host)
			case kind == "style":
				add(ex, template, VerdictStyleNoIntegrity, false, host)
			}
		}

		for _, m := range scriptTagRe.FindAllStringSubmatch(body, -1) {
			judge(m[1], "script", integrityRe.MatchString(m[0]))
		}
		for _, tag := range linkTagRe.FindAllString(body, -1) {
			rel := relRe.FindStringSubmatch(tag)
			if rel == nil || !strings.Contains(strings.ToLower(rel[1]), "stylesheet") {
				continue
			}
			href := hrefRe.FindStringSubmatch(tag)
			if href == nil {
				continue
			}
			judge(href[1], "style", integrityRe.MatchString(tag))
		}
		for _, m := range imgTagRe.FindAllStringSubmatch(body, -1) {
			judge(m[1], "passive", false)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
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

// resolve parses a subresource reference against the page
// URL, handling protocol-relative //host/path spellings.
func resolve(page *url.URL, src string) *url.URL {
	ref, err := url.Parse(src)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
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

// isIDShaped reports whether a segment is a numeric, UUID
// or ObjectId identifier rather than route structure.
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
