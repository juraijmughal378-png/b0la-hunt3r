// Package frameguard inventories iframe framing shapes
// in recorded HTML responses: who the page frames, and
// with what sandbox.
//
// Why it matters: an unsandboxed cross-origin iframe
// can run scripts, submit forms, open popups and
// navigate the top page — a compromised or malicious
// framed origin gets real capabilities in the victim's
// browsing context. A sandbox carrying both
// allow-scripts and allow-same-origin on a cross-origin
// frame is the classic self-defeating combination: the
// framed document can reach its own sandbox attribute
// through the parent when same-origin treatment is
// granted. Header-policy modules judge who may frame
// us; this module judges who we frame.
//
// Verdicts:
//   - frameguard_cross_origin_unsandboxed (loud):
//     cross-origin iframe with no sandbox attribute.
//   - frameguard_sandbox_escape_combo (loud): sandbox
//     with allow-scripts + allow-same-origin on a
//     cross-origin frame.
//   - frameguard_http_frame (loud): https page framing
//     an http origin (mixed framing).
//   - frameguard_opaque_src (loud): unsandboxed iframe
//     with a data:/blob: src — opaque-origin documents
//     whose treatment varies by browser (panel review
//     2026-12-12).
//   - frameguard_sandboxed (quiet): cross-origin iframe
//     with a restrictive sandbox — the good shape.
//   - frameguard_same_origin (quiet): same-origin
//     iframes inventoried.
//
// Framed hosts are recorded; full URLs are not. Signals,
// not findings: payment and embed widgets are often
// deliberate unsandboxed frames.
package frameguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginUnsandboxed = "frameguard_cross_origin_unsandboxed"
	VerdictSandboxEscapeCombo     = "frameguard_sandbox_escape_combo"
	VerdictHTTPFrame              = "frameguard_http_frame"
	VerdictOpaqueSrc              = "frameguard_opaque_src"
	VerdictSandboxed              = "frameguard_sandboxed"
	VerdictSameOrigin             = "frameguard_same_origin"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	iframeTagRe = regexp.MustCompile(`(?is)<iframe\b[^>]*>`)
	srcRe       = regexp.MustCompile(`(?is)\bsrc\s*=\s*["']([^"']*)["']`)
	sandboxRe   = regexp.MustCompile(`(?is)\bsandbox(?:\s*=\s*["']([^"']*)["'])?`)
)

// Entry is one aggregated frameguard signal.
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
	case VerdictCrossOriginUnsandboxed:
		return fmt.Sprintf("%s %s frames cross-origin content without a sandbox (%s) — framed origin keeps script/form/popup/top-navigation capabilities; %d hit(s), identities %s, statuses %v — signal only: payment/embed widgets may be deliberate; fix if not: sandbox with the minimum allow-* tokens",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictSandboxEscapeCombo:
		return fmt.Sprintf("%s %s frames cross-origin content with allow-scripts + allow-same-origin (%s) — the self-defeating sandbox combination; %d hit(s), identities %s, statuses %v — signal only: confirm the framed origin is fully trusted; fix if not: drop one of the two tokens",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictHTTPFrame:
		return fmt.Sprintf("%s %s is https but frames an http origin (%s) — mixed framing downgrade; %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: frame over https only",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictOpaqueSrc:
		return fmt.Sprintf("%s %s frames an unsandboxed data:/blob: document — opaque-origin treatment varies by browser; %d hit(s), identities %s, statuses %v — signal only: confirm the content is first-party; fix if not: sandbox it or serve it from a real origin",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictSandboxed:
		return fmt.Sprintf("%s %s frames cross-origin content with a restrictive sandbox (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s frames same-origin content (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories iframe framing shapes in served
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
		if !strings.Contains(strings.ToLower(body), "<iframe") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")

		for _, tag := range iframeTagRe.FindAllString(body, -1) {
			src := srcRe.FindStringSubmatch(tag)
			if src == nil || strings.TrimSpace(src[1]) == "" {
				continue // srcdoc/about:blank: no framed origin
			}
			lowerSrc := strings.ToLower(strings.TrimSpace(src[1]))
			if strings.HasPrefix(lowerSrc, "data:") ||
				strings.HasPrefix(lowerSrc, "blob:") {
				if sandboxRe.FindStringSubmatch(tag) == nil {
					add(ex, template, VerdictOpaqueSrc, true, "")
				}
				continue
			}
			resolved := resolve(page, strings.TrimSpace(src[1]))
			if resolved == nil || resolved.Host == "" {
				continue
			}
			host := strings.ToLower(resolved.Hostname())
			crossOrigin := !strings.EqualFold(resolved.Host, page.Host)
			if httpsPage && strings.EqualFold(resolved.Scheme, "http") {
				add(ex, template, VerdictHTTPFrame, true, host)
			}
			if !crossOrigin {
				add(ex, template, VerdictSameOrigin, false, host)
				continue
			}
			sandbox := sandboxRe.FindStringSubmatch(tag)
			if sandbox == nil {
				add(ex, template, VerdictCrossOriginUnsandboxed, true, host)
				continue
			}
			tokens := map[string]bool{}
			for _, tok := range strings.Fields(strings.ToLower(sandbox[1])) {
				tokens[tok] = true
			}
			if tokens["allow-scripts"] && tokens["allow-same-origin"] {
				add(ex, template, VerdictSandboxEscapeCombo, true, host)
			} else {
				add(ex, template, VerdictSandboxed, false, host)
			}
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

// resolve parses an iframe src against the page URL.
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
