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

// sensitiveParams are normalised parameter names (lower
// case, "_", "-" and "." dropped, so resetToken,
// reset_token and reset-token are one name) whose values
// are credentials or capability tokens. Any longer name
// ending in "token" counts too; "tokenizer" does not.
var sensitiveParams = map[string]bool{
	"sessionid": true, "jsessionid": true,
	"phpsessid": true, "sid": true, "sessid": true,
	"token": true, "apikey": true,
	"password": true, "passwd": true,
	"otp": true, "otpcode": true, "verificationcode": true,
	"code": true, "secret": true, "clientsecret": true,
	"key": true, "privatekey": true,
}

func isSensitiveParam(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "", ".", "").
		Replace(strings.ToLower(name))
	if sensitiveParams[norm] {
		return true
	}
	return len(norm) > len("token") && strings.HasSuffix(norm, "token")
}

// sensitiveParamNames reads sensitive names from the query
// ("&" and ";" separators both honoured) and from matrix
// path parameters (;jsessionid=…), which ride in the
// Referer path exactly like the query. Names only.
func sensitiveParamNames(page *url.URL) []string {
	found := map[string]bool{}
	for _, pair := range strings.FieldsFunc(page.RawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		// An empty value carries no credential for a
		// Referer to leak (?token, ?token=), matching
		// the matrix-parameter rule below.
		if value != "" && isSensitiveParam(name) {
			found[strings.TrimSpace(foldForDetail(strings.ToLower(name)))] = true
		}
	}
	for _, seg := range strings.Split(page.Path, "/") {
		for _, matrix := range strings.Split(seg, ";")[1:] {
			name, value, _ := strings.Cut(matrix, "=")
			if value != "" && isSensitiveParam(name) {
				found[strings.TrimSpace(foldForDetail(strings.ToLower(name)))] = true
			}
		}
	}
	return sortedKeys(found)
}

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

// foldForDetail replaces control and bidi/zero-width format
// characters so recorded text cannot forge report lines or
// visually reorder the sentence.
func foldForDetail(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f ||
			(r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return ' '
		}
		return r
	}, s)
}

func foldJoin(items []string) string {
	folded := make([]string, len(items))
	for i, item := range items {
		folded[i] = foldForDetail(item)
	}
	return strings.Join(folded, ", ")
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := foldJoin(e.Identities)
	params := foldJoin(e.Params)
	hosts := foldJoin(e.Hosts)
	e.Method = foldForDetail(e.Method)
	e.Template = foldForDetail(e.Template)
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
		params := sensitiveParamNames(page)
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		unprotected, unsafe := crossOriginHosts(page, body)
		template := templateOf(ex.URL)
		switch {
		case len(params) > 0 && len(unprotected) > 0:
			add(ex, template, VerdictSensitiveCrossOrigin, true, params, unprotected)
		case len(params) > 0:
			add(ex, template, VerdictSensitiveURL, false, params, nil)
		}
		if len(unsafe) > 0 {
			add(ex, template, VerdictPolicyUnsafe, false, params, unsafe)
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

// Referrer policies that keep path+query from cross-origin
// loads, and the two that send the full URL.
var (
	safePolicies = map[string]bool{
		"no-referrer": true, "same-origin": true,
		"strict-origin": true, "strict-origin-when-cross-origin": true,
		"origin": true, "origin-when-cross-origin": true,
	}
	unsafePolicies = map[string]bool{
		"unsafe-url": true, "no-referrer-when-downgrade": true,
	}
)

func validPolicy(raw string) string {
	policy := strings.ToLower(strings.TrimSpace(raw))
	if safePolicies[policy] || unsafePolicies[policy] {
		return policy
	}
	return "" // invalid values are ignored by browsers
}

// crossOriginHosts returns the cross-origin subresource
// hosts whose effective referrer policy does not protect
// the page URL, and the subset with an explicitly unsafe
// policy. Only real fetched elements count (see
// htmlscan.go): comments, data-src lookalikes, duplicate
// second attributes, dns-prefetch/canonical links and
// non-JS script blocks fetch nothing. A document
// <meta name="referrer"> policy applies unless the
// element carries its own referrerpolicy.
func crossOriginHosts(page *url.URL, body string) (unprotected, unsafe []string) {
	base := ""
	docPolicy := ""
	type load struct{ ref, policy string }
	var loads []load
	scanTags(body, func(tag htmlTag) {
		switch tag.name {
		case "base":
			if base == "" {
				base = tag.attrs["href"]
			}
		case "meta":
			if docPolicy == "" && strings.EqualFold(tag.attrs["name"], "referrer") {
				docPolicy = validPolicy(tag.attrs["content"])
			}
		case "script":
			if isJSScriptType(tag.attrs["type"]) {
				loads = append(loads, load{tag.attrs["src"], tag.attrs["referrerpolicy"]})
			}
		case "link":
			if linkFetches(tag.attrs["rel"]) {
				loads = append(loads, load{tag.attrs["href"], tag.attrs["referrerpolicy"]})
			}
		case "img", "source":
			loads = append(loads, load{tag.attrs["src"], tag.attrs["referrerpolicy"]})
			for _, ref := range srcsetRefs(tag.attrs["srcset"]) {
				loads = append(loads, load{ref, tag.attrs["referrerpolicy"]})
			}
		case "video":
			loads = append(loads,
				load{tag.attrs["src"], tag.attrs["referrerpolicy"]},
				load{tag.attrs["poster"], tag.attrs["referrerpolicy"]})
		case "audio", "iframe", "embed", "track":
			loads = append(loads, load{tag.attrs["src"], tag.attrs["referrerpolicy"]})
		case "object":
			loads = append(loads, load{tag.attrs["data"], tag.attrs["referrerpolicy"]})
		case "input":
			if strings.EqualFold(tag.attrs["type"], "image") {
				loads = append(loads, load{tag.attrs["src"], tag.attrs["referrerpolicy"]})
			}
		}
	})
	seenUnprotected := map[string]bool{}
	seenUnsafe := map[string]bool{}
	for _, l := range loads {
		resolved := resolveRef(page, base, l.ref)
		if resolved == nil || resolved.Host == "" || !isCrossOrigin(page, resolved) {
			continue
		}
		policy := validPolicy(l.policy)
		if policy == "" {
			policy = docPolicy
		}
		host := canonicalHostname(resolved.Hostname())
		if !safePolicies[policy] && !seenUnprotected[host] {
			seenUnprotected[host] = true
			unprotected = append(unprotected, host)
		}
		if unsafePolicies[policy] && !seenUnsafe[host] {
			seenUnsafe[host] = true
			unsafe = append(unsafe, host)
		}
	}
	return unprotected, unsafe
}

func isJSScriptType(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "module", "text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript":
		return true
	}
	return false
}

// linkFetches reports whether a link rel actually fetches
// its href (stylesheet/icon/preload family), as opposed to
// dns-prefetch/preconnect/canonical hints and metadata.
func linkFetches(rel string) bool {
	for _, tok := range strings.Fields(strings.ToLower(rel)) {
		switch tok {
		case "stylesheet", "icon", "apple-touch-icon",
			"apple-touch-icon-precomposed", "mask-icon",
			"preload", "modulepreload", "manifest":
			return true
		}
	}
	return false
}

// srcsetRefs extracts candidate URLs from a srcset value,
// following the WHATWG candidate shape: a URL runs to the
// next whitespace (so a data: URI's comma stays inside it
// instead of inventing a relative candidate), a trailing
// comma ends the candidate with no descriptors, otherwise
// descriptors run to the next comma.
func srcsetRefs(srcset string) []string {
	var refs []string
	rest := srcset
	for {
		rest = strings.TrimLeft(rest, " \t\n\f\r,")
		if rest == "" {
			return refs
		}
		end := strings.IndexAny(rest, " \t\n\f\r")
		if end < 0 {
			refs = append(refs, strings.TrimRight(rest, ","))
			return refs
		}
		candidate := rest[:end]
		rest = rest[end:]
		if strings.HasSuffix(candidate, ",") {
			refs = append(refs, strings.TrimRight(candidate, ","))
			continue
		}
		refs = append(refs, candidate)
		if i := strings.Index(rest, ","); i >= 0 {
			rest = rest[i+1:]
		} else {
			return refs
		}
	}
}

// isCrossOrigin compares canonical host, effective port
// and scheme: an explicit default port or trailing dot is
// the same origin, an https->http same-host load is not.
func isCrossOrigin(page, resolved *url.URL) bool {
	if canonicalHostname(page.Hostname()) != canonicalHostname(resolved.Hostname()) {
		return true
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		return true
	}
	return effectivePort(page) != effectivePort(resolved)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return strings.TrimLeft(p, "0")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// resolveRef resolves a subresource reference against the
// document base when present, else the page.
func resolveRef(page *url.URL, base, ref string) *url.URL {
	if base != "" && cleanURLRef(ref) != "" {
		if baseURL := resolve(page, base); baseURL != nil {
			return resolve(baseURL, ref)
		}
	}
	return resolve(page, ref)
}

// resolve parses a subresource reference against the
// page URL, with browser URL cleanup.
func resolve(page *url.URL, src string) *url.URL {
	src = cleanURLRef(src)
	lower := strings.ToLower(src)
	if src == "" || strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "blob:") ||
		strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "about:") {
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
