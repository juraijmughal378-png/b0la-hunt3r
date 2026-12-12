// Package referrerleak inventories referrer-leakage
// shapes in recorded HTML responses: pages whose own URL
// carries a sensitive parameter and which load
// cross-origin subresources.
//
// Why it matters: browsers send the page URL in the
// Referer header to subresource origins. Modern default
// policy (strict-origin-when-cross-origin) trims that to
// the origin cross-site, but same-site cross-origin
// loads, older policies, explicit referrerpolicy
// attributes and http downgrades still leak path+query —
// and a session ID or reset token in the query is then
// handed to every CDN, analytics and widget origin on
// the page. sessionfix judges the ID in the URL, sri
// judges the subresources; this module joins them.
//
// Verdicts:
//   - referrerleak_sensitive_url_cross_origin (loud):
//     page URL carries a sensitive parameter name
//     (session/token/reset/otp/...) and the page loads
//     cross-origin subresources.
//   - referrerleak_sensitive_url (quiet): sensitive
//     parameter in the page URL, no cross-origin
//     subresources observed.
//   - referrerleak_policy_unsafe (quiet): page sets
//     referrerpolicy="unsafe-url" or "no-referrer-when-
//     downgrade" while loading cross-origin subresources.
//
// Parameter names and subresource hosts are recorded;
// values never are. Signals, not findings: the effective
// browser policy decides what actually leaks.
package referrerleak

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictSensitiveCrossOrigin = "referrerleak_sensitive_url_cross_origin"
	VerdictSensitiveURL         = "referrerleak_sensitive_url"
	VerdictPolicyUnsafe         = "referrerleak_policy_unsafe"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// sensitiveParams are query parameter names whose values
// are credentials or capability tokens.
var sensitiveParams = map[string]bool{
	"sessionid": true, "session_id": true, "jsessionid": true,
	"phpsessid": true, "sid": true, "sessid": true,
	"token": true, "access_token": true, "refresh_token": true,
	"reset_token": true, "auth_token": true, "api_key": true,
	"apikey": true, "password": true, "passwd": true,
	"otp": true, "code": true, "secret": true, "key": true,
}

var (
	subresourceRe = regexp.MustCompile(`(?is)<(?:script|link|img|iframe|video|audio|source)\b[^>]*(?:src|href)\s*=\s*["']([^"']+)["'][^>]*>`)
	policyRe      = regexp.MustCompile(`(?is)\breferrerpolicy\s*=\s*["']([^"']*)["']`)
	metaPolicyRe  = regexp.MustCompile(`(?is)<meta\b[^>]*name\s*=\s*["']referrer["'][^>]*content\s*=\s*["']([^"']*)["'][^>]*>`)
)

// Entry is one aggregated referrerleak signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Params     []string
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	params := strings.Join(e.Params, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictSensitiveCrossOrigin:
		return fmt.Sprintf("%s %s carries sensitive URL parameters (%s) and loads cross-origin subresources (%s) — Referer leakage shape; %d hit(s), identities %s, statuses %v — signal only: the effective referrer policy decides what leaks; fix if confirmed: keep tokens out of URLs and set Referrer-Policy: strict-origin-when-cross-origin or stricter",
			e.Method, e.Template, params, hosts, e.Hits, ids, e.Statuses)
	case VerdictSensitiveURL:
		return fmt.Sprintf("%s %s carries sensitive URL parameters (%s) with no cross-origin subresources observed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s sets an unsafe referrer policy while loading cross-origin subresources (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories referrer-leakage shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		params     map[string]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, params, hosts []string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				params:     map[string]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		for _, p := range params {
			g.params[p] = true
		}
		for _, h := range hosts {
			g.hosts[h] = true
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
		var params []string
		for name := range page.Query() {
			if sensitiveParams[strings.ToLower(name)] {
				params = append(params, strings.ToLower(name))
			}
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		var hosts []string
		seenHost := map[string]bool{}
		for _, m := range subresourceRe.FindAllStringSubmatch(body, -1) {
			resolved := resolve(page, strings.TrimSpace(m[1]))
			if resolved == nil || resolved.Host == "" {
				continue
			}
			if strings.EqualFold(resolved.Host, page.Host) {
				continue
			}
			host := strings.ToLower(resolved.Hostname())
			if !seenHost[host] {
				seenHost[host] = true
				hosts = append(hosts, host)
			}
		}
		template := templateOf(ex.URL)
		switch {
		case len(params) > 0 && len(hosts) > 0:
			add(ex, template, VerdictSensitiveCrossOrigin, true, params, hosts)
		case len(params) > 0:
			add(ex, template, VerdictSensitiveURL, false, params, nil)
		}
		if len(hosts) > 0 && unsafePolicy(body) {
			add(ex, template, VerdictPolicyUnsafe, false, params, hosts)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Params = sortedKeys(g.params)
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

// unsafePolicy reports whether the page declares a
// referrer policy that sends the full URL cross-origin.
func unsafePolicy(body string) bool {
	for _, re := range []*regexp.Regexp{metaPolicyRe, policyRe} {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			switch strings.ToLower(strings.TrimSpace(m[1])) {
			case "unsafe-url", "no-referrer-when-downgrade":
				return true
			}
		}
	}
	return false
}

// resolve parses a subresource reference against the
// page URL.
func resolve(page *url.URL, src string) *url.URL {
	if src == "" || strings.HasPrefix(strings.ToLower(src), "data:") {
		return nil
	}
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
