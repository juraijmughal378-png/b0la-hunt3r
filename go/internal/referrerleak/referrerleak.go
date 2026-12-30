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
//   - referrerleak_policy_unsafe (quiet): effective
//     policy is "unsafe-url" or "no-referrer-when-
//     downgrade" (Referrer-Policy header, meta referrer
//     or element referrerpolicy, in that precedence)
//     while loading cross-origin subresources.
//
// Parameter names and subresource hosts are recorded;
// values never are. Signals, not findings: the effective
// browser policy decides what actually leaks.
package referrerleak

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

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
	// 2026-12-19: credential names sibling inventories
	// already flag; exact normalised names only, so
	// author/secretary/token_count stay quiet.
	"pwd": true, "passphrase": true, "passcode": true,
	"totp": true, "pin": true, "pincode": true,
	"signature": true, "secretkey": true, "apisecret": true,
	"appsecret": true, "consumersecret": true,
	"accesskey": true, "encryptionkey": true,
	"signingkey": true, "auth": true, "authorization": true,
	"jwt": true, "session": true, "sessionkey": true,
	"resetcode": true, "authcode": true, "logincode": true,
	"securitycode": true, "mfacode": true,
	"credential": true, "credentials": true,
	// 2026-12-28: bare CSRF/bearer names and invite /
	// SAML capability parameters (normalised names).
	"csrf": true, "xsrf": true, "bearer": true,
	"invitecode": true, "samlresponse": true,
	// 2026-12-28b: magic-link / recovery / backup.
	"magiclink": true, "recoverycode": true,
	"backupcode": true,
	// 2026-12-30 lane AV: AWS key pair, ssh key, PKCE
	// verifier and SAML/OAuth assertion parameters.
	"accesskeyid": true, "secretaccesskey": true,
	"sshkey": true, "codeverifier": true,
	"samlassertion": true, "clientassertion": true,
}

func isSensitiveParam(name string) bool {
	for _, candidate := range paramNameCandidates(name) {
		// Leading padding folds (wave-28 pin), but a
		// control character inside or after the name
		// (token%00) is not the sensitive name
		// server-side; format characters fold, controls
		// disqualify.
		candidate = strings.TrimLeftFunc(candidate, func(r rune) bool {
			return r <= 0x20 || r == 0x7f
		})
		if strings.ContainsFunc(candidate, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}) {
			continue
		}
		norm := perfReplacer1.
			Replace(strings.ToLower(foldLookalikes(candidate)))
		if sensitiveParams[norm] {
			return true
		}
		// A credential word carried as a suffix names
		// the same material as the exact spelling
		// (webhook_secret, db_password, x-api-key);
		// lookalikes carrying it as a prefix
		// (tokenizer, secretary, passwordless) do not
		// end in it and stay quiet (2026-12-30 lane AV).
		for _, suffix := range []string{
			"token", "secret", "password", "passwd",
			"apikey", "accesskey", "privatekey",
			"credential", "credentials",
		} {
			if len(norm) > len(suffix) &&
				strings.HasSuffix(norm, suffix) {
				return true
			}
		}
	}
	return false
}

// paramNameCandidates returns a parameter name plus any
// bracketed inner names (token[], data[token]), the
// carriers frameworks use for the same credential.
func paramNameCandidates(name string) []string {
	out := []string{name}
	if open := strings.Index(name, "["); open > 0 {
		out = append(out, name[:open])
	}
	rest := name
	for {
		open := strings.Index(rest, "[")
		if open < 0 {
			return out
		}
		rest = rest[open+1:]
		close := strings.Index(rest, "]")
		if close < 0 {
			return out
		}
		if inner := rest[:close]; inner != "" {
			out = append(out, inner)
		}
		rest = rest[close+1:]
	}
}

// displayParamName renders a recorded parameter name: a
// secret glued into the name, or an unbounded name, never
// prints whole.
func displayParamName(name string) string {
	display := strings.TrimSpace(strings.ToLower(foldLookalikes(name)))
	if containsSecretShape(display) ||
		utf8.RuneCountInString(display) > 64 {
		return "{redacted}"
	}
	return display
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
			found[displayParamName(name)] = true
		}
	}
	for _, seg := range strings.Split(page.Path, "/") {
		for _, matrix := range strings.Split(seg, ";")[1:] {
			name, value, _ := strings.Cut(matrix, "=")
			if value != "" && isSensitiveParam(name) {
				found[displayParamName(name)] = true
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
	// Hand-built entries get the same scrubbing Analyze
	// applies, so a secret-shaped identity, method, host,
	// parameter name or template segment cannot ride
	// through Detail verbatim.
	ids := foldJoin(dedupeReviewStrings(mapStrings(e.Identities, displayIdentity)))
	params := foldJoin(dedupeReviewStrings(mapStrings(e.Params, displayParamName)))
	hosts := foldJoin(dedupeReviewStrings(mapStrings(e.Hosts, displayHost)))
	e.Method = displayMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	e.Hits = clampReviewHits(e.Hits)
	e.Statuses = cleanReviewStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictSensitiveCrossOrigin:
		return fmt.Sprintf("%s %s carries sensitive URL parameters (%s) and loads cross-origin subresources (%s) — Referer leakage shape; %d hit(s), identities %s, statuses %v — signal only: the effective referrer policy decides what leaks; fix if confirmed: keep tokens out of URLs and set Referrer-Policy: strict-origin-when-cross-origin or stricter",
			e.Method, e.Template, params, hosts, e.Hits, ids, e.Statuses)
	case VerdictSensitiveURL:
		return fmt.Sprintf("%s %s carries sensitive URL parameters (%s) with no cross-origin subresources observed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictPolicyUnsafe:
		return fmt.Sprintf("%s %s sets an unsafe referrer policy while loading cross-origin subresources (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s inventoried referrer shape — unrecognised verdict, no claim made; signal only; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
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
		method := displayMethod(ex.Method)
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
		if id := displayIdentity(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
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
		if err != nil || page.Host == "" ||
			!strings.EqualFold(page.Scheme, "http") &&
				!strings.EqualFold(page.Scheme, "https") ||
			!validPort(page) {
			continue
		}
		params := sensitiveParamNames(page)
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		unprotected, unsafe := crossOriginHosts(page, body, headerPolicy(ex))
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

// headerPolicy reads the recorded Referrer-Policy
// response header: a comma list resolves to its last
// valid token. A present-but-valueless record (value not
// recorded) proves nothing and yields "".
func headerPolicy(ex models.Exchange) string {
	policy := ""
	for _, value := range models.HeaderValues(ex.ResponseHeaders, "referrer-policy") {
		for _, tok := range strings.Split(value, ",") {
			if valid := validPolicy(tok); valid != "" {
				policy = valid
			}
		}
	}
	return policy
}

func validPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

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
// non-JS script blocks fetch nothing. CSS url()/@import,
// form actions, frames and link imagesrcset fetch too.
// The recorded Referrer-Policy header is the document
// policy until a valid <meta name="referrer"> after it
// replaces it; an element referrerpolicy wins over both.
// Meta and <base> govern only loads after them.
func crossOriginHosts(page *url.URL, body, headerDocPolicy string) (unprotected, unsafe []string) {
	// Document state applies in document order: the
	// header policy stands until a valid meta replaces
	// it (last valid meta wins, invalid changes nothing),
	// and the first <base href> governs only loads after
	// it. Each load snapshots the state at its position.
	base := ""
	baseSet := false
	docPolicy := headerDocPolicy
	type load struct{ ref, policy, base, docPolicy string }
	var loads []load
	addLoad := func(ref, policy string) {
		loads = append(loads, load{ref, policy, base, docPolicy})
	}
	scanTags(body, func(tag htmlTag) {
		if style, ok := tag.attrs["style"]; ok {
			for _, ref := range cssRefs(style) {
				addLoad(ref, "")
			}
		}
		switch tag.name {
		case "base":
			if href, ok := tag.attrs["href"]; ok && !baseSet {
				base, baseSet = href, true
			}
		case "meta":
			if strings.EqualFold(tag.attrs["name"], "referrer") {
				if policy := validPolicy(tag.attrs["content"]); policy != "" {
					docPolicy = policy
				}
			}
		case "style":
			for _, ref := range cssRefs(tag.content) {
				addLoad(ref, "")
			}
		case "script":
			if isJSScriptType(tag.attrs["type"]) {
				addLoad(tag.attrs["src"], tag.attrs["referrerpolicy"])
			}
		case "link":
			if linkFetches(tag.attrs["rel"]) {
				addLoad(tag.attrs["href"], tag.attrs["referrerpolicy"])
				for _, ref := range srcsetRefs(tag.attrs["imagesrcset"]) {
					addLoad(ref, tag.attrs["referrerpolicy"])
				}
			}
		case "img", "source":
			addLoad(tag.attrs["src"], tag.attrs["referrerpolicy"])
			for _, ref := range srcsetRefs(tag.attrs["srcset"]) {
				addLoad(ref, tag.attrs["referrerpolicy"])
			}
		case "video":
			addLoad(tag.attrs["src"], tag.attrs["referrerpolicy"])
			addLoad(tag.attrs["poster"], tag.attrs["referrerpolicy"])
		case "audio", "iframe", "embed", "track", "frame":
			addLoad(tag.attrs["src"], tag.attrs["referrerpolicy"])
		case "object":
			addLoad(tag.attrs["data"], tag.attrs["referrerpolicy"])
		case "body", "table", "td", "th":
			// The legacy background attribute still
			// fetches cross-origin as a presentational
			// hint (2026-12-30 lane AV).
			addLoad(tag.attrs["background"], "")
		case "form":
			addLoad(tag.attrs["action"], "")
		case "button":
			addLoad(tag.attrs["formaction"], "")
		case "input":
			if strings.EqualFold(tag.attrs["type"], "image") {
				addLoad(tag.attrs["src"], tag.attrs["referrerpolicy"])
			}
			addLoad(tag.attrs["formaction"], "")
		}
	})
	seenUnprotected := map[string]bool{}
	seenUnsafe := map[string]bool{}
	for _, l := range loads {
		resolved := resolveRef(page, l.base, l.ref)
		if resolved == nil || resolved.Host == "" || !validPort(resolved) ||
			!isCrossOrigin(page, resolved) {
			continue
		}
		policy := validPolicy(l.policy)
		if policy == "" {
			policy = l.docPolicy
		}
		host := displayHost(canonicalHostname(resolved.Hostname()))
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

// cssRefs extracts fetched URLs from CSS text: url(...)
// and @import "..." forms. Comments and ordinary strings
// fetch nothing and are skipped.
func cssRefs(css string) []string {
	css = stripCSSComments(css)
	var refs []string
	lower := asciiLower(css)
	for i := 0; i < len(css); {
		c := css[i]
		if c == '"' || c == '\'' {
			value, next := cssString(css, i)
			if strings.HasSuffix(strings.TrimSpace(lower[:i]), "@import") {
				refs = append(refs, value)
			}
			i = next
			continue
		}
		if strings.HasPrefix(lower[i:], "url(") &&
			(i == 0 || !isCSSIdentByte(css[i-1])) {
			j := i + len("url(")
			for j < len(css) && isHTMLSpace(css[j]) {
				j++
			}
			if j < len(css) && (css[j] == '"' || css[j] == '\'') {
				value, next := cssString(css, j)
				refs = append(refs, value)
				i = next
				continue
			}
			end := strings.IndexByte(css[j:], ')')
			if end < 0 {
				break
			}
			refs = append(refs, cssUnescape(strings.TrimSpace(css[j:j+end])))
			i = j + end + 1
			continue
		}
		i++
	}
	return refs
}

func stripCSSComments(css string) string {
	var b strings.Builder
	for i := 0; i < len(css); {
		if css[i] == '"' || css[i] == '\'' {
			_, next := cssString(css, i)
			b.WriteString(css[i:next])
			i = next
			continue
		}
		if strings.HasPrefix(css[i:], "/*") {
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(css[i])
		i++
	}
	return b.String()
}

// cssString reads a quoted CSS string at i, returning its
// unescaped value and the index just past the close quote.
func cssString(css string, i int) (string, int) {
	quote := css[i]
	var b strings.Builder
	j := i + 1
	for j < len(css) && css[j] != quote {
		if css[j] == '\\' && j+1 < len(css) {
			b.WriteByte(css[j+1])
			j += 2
			continue
		}
		b.WriteByte(css[j])
		j++
	}
	if j < len(css) {
		j++
	}
	return b.String(), j
}

func cssUnescape(s string) string {
	return perfReplacer2.Replace(s)
}

func isCSSIdentByte(c byte) bool {
	return isASCIIAlnum(c) || c == '-' || c == '_'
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
		if isIDShaped(foldLookalikes(seg)) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, scrubSegment(seg))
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

// --- 2026-12-19 display scrubbing helpers ---

func mapStrings(items []string, fn func(string) string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if mapped := fn(item); mapped != "" {
			out = append(out, mapped)
		}
	}
	return out
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// foldLookalikes folds fullwidth and Cyrillic/Greek
// homoglyph letters to the Latin letter they imitate and
// drops control/format characters, so lookalike spellings
// aggregate and cannot spoof a report line.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r == 0x7f || r == 0x00ad ||
			(r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2060 && r <= 0x2069) ||
			(r >= 0xfe00 && r <= 0xfe0f) ||
			r == 0xfeff || r == 0x061c || r == 0x180e:
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if r >= 0x300 && r <= 0x36f {
			return -1
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'ο': 'o', 'ν': 'v', 'κ': 'k', 'ι': 'i', 'ω': 'w', 'ρ': 'p', 'τ': 't',
	'χ': 'x', 'α': 'a', 'ε': 'e', 'Ο': 'O', 'Ν': 'N', 'Κ': 'K', 'Ι': 'I',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "glpat-", "-----begin",
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-",
}

func hasSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) {
				return true
			}
		}
	}
	return false
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, glued to other text or not.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isASCIIAlnum(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return strings.ContainsRune(" /:\\|,;=", r)
	}) {
		if hasSecretPrefix(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// displayIdentity renders an identity label for output:
// lookalikes fold to one identity, secret/email-shaped
// labels redact with a distinguishing hash, length is
// bounded. Empty/invisible labels mint no identity.
func displayIdentity(label string) string {
	folded := strings.Join(strings.Fields(foldLookalikes(label)), " ")
	folded = strings.ToLower(folded)
	if folded == "" {
		return ""
	}
	if strings.Contains(folded, "@") || strings.ContainsAny(label, ",;") ||
		reviewSecretShape(label) || containsSecretShape(label) ||
		models.IsTokenPathSegment(folded) {
		return "{redacted}~" + shortHash(label)
	}
	if utf8.RuneCountInString(folded) > 128 {
		return string([]rune(folded)[:128]) + "~" + shortHash(label)
	}
	return folded
}

// displayMethod renders a recorded method: fullwidth
// folds, a credential recorded as the method redacts.
func displayMethod(method string) string {
	folded := strings.ToUpper(strings.TrimSpace(foldLookalikes(method)))
	if folded == "" {
		return ""
	}
	if containsSecretShape(method) ||
		models.IsTokenPathSegment(folded) ||
		utf8.RuneCountInString(folded) > 16 {
		return "{redacted}"
	}
	for _, r := range folded {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return folded
}

// displayHost renders a subresource host: token/secret
// shaped labels redact, ordinary labels stay readable.
func displayHost(host string) string {
	host = canonicalHostname(host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if containsSecretShape(label) ||
			models.IsTokenPathSegment(label) ||
			utf8.RuneCountInString(label) > 63 {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

// scrubSegment renders one template segment safely.
func scrubSegment(seg string) string {
	seg = foldLookalikes(seg)
	if seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if name, _, ok := strings.Cut(seg, "="); ok && isSensitiveParam(name) {
		return "{redacted}"
	}
	if containsSecretShape(seg) || utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if folded, ok := reviewTemplateSegment(seg); ok {
		return folded
	}
	return models.FoldPathSegment(seg)
}

func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg != "" {
			parts[i] = scrubSegment(seg)
		}
	}
	return foldForDetail(strings.Join(parts, "/"))
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "", ".", "", " ", "")
var perfReplacer2 = strings.NewReplacer("\\/", "/", "\\:", ":")
