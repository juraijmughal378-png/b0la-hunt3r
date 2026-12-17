// Package cachedeception is the web-cache-deception shape
// inventory over recorded traffic: private-looking paths
// dressed up as static assets.
//
// Web cache deception tricks a cache into storing an
// authenticated response under a static-asset URL: the
// origin ignores the appended suffix and serves the
// private page, the cache keys on the .css/.png spelling
// and stores it as a public asset, and the next
// unauthenticated request for that URL is served someone
// else's account data from cache. The classic spellings
// are a static suffix appended to the private path
// (/account.css, /api/me.js, /orders/anything.png) and
// the path-parameter form (/account;.css), where the
// origin strips the ;-parameter and the cache does not.
//
// This package inventories recorded exchanges whose URL
// path carries an authenticated-looking private segment
// (account, profile, settings, me, dashboard, orders,
// wallet, billing — exact segment match, never substring,
// so /accounting and /myaccount.css are ordinary traffic)
// and whose final segment ends in a static-asset suffix
// (.css, .js, .png, .jpg, .svg, .ico, .woff2) or the
// ;<suffix> path-parameter form. Normal static assets on
// public paths (/static/app.css, /assets/logo.png) carry
// no private segment and are ignored entirely; a normal
// asset under a private-looking prefix
// (/profile/avatar.png) is inventoried at the quiet
// middle verdict, never loud on shape alone. Entries are
// grouped by method, endpoint template and suffix — the
// endpoint is scheme://host/path with numeric and UUID
// segments folded to {id}, the deception suffix stripped
// into Suffix, and query string, fragment and userinfo
// stripped — and judged, loudest first:
//
//   - private_with_static_suffix_served: at least one
//     recorded exchange was served 200 with a
//     private-looking JSON body — valid JSON carrying an
//     email, balance or token field name (email_address,
//     accountBalance, access_token and friends; field
//     names only, values never recorded). The origin
//     answered a static-spelled private path with private
//     data: the exact response a cache must never store.
//   - static_suffix_served: a 2xx response was recorded
//     but no 200 carried private-looking JSON (a real
//     asset, an empty body, a non-JSON body, or private
//     JSON at another 2xx). Shape only.
//   - static_suffix_refused: no 2xx serve was recorded
//     (401, 403, 404, redirects, 5xx, …) — the deception
//     spelling was not served in the recordings.
//
// Limit, stated plainly: models.Exchange records NO
// headers, so cache headers are unobservable — there is
// no Cache-Control, Vary, Set-Cookie, Content-Type, Age
// or X-Cache in the recording. This module therefore
// cannot prove a response was cacheable, was stored by
// any cache, or would be served to an unauthenticated
// request, and cannot tell an authenticated serve from an
// unauthenticated one. private_with_static_suffix_served
// is a signal to confirm live (request the suffixed URL
// authenticated, then unauthenticated, and inspect the
// cache headers) — the oracle, never this inventory,
// decides findings. The private-body test is likewise a
// field-name heuristic: a public email field produces
// the same shape.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, values never
// recorded — the query string is stripped from the
// endpoint and Detail carries endpoint, suffix, identity
// labels and statuses only, never a body or query value.
package cachedeception

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictPrivateWithStaticSuffixServed = "private_with_static_suffix_served"
	VerdictStaticSuffixServed            = "static_suffix_served"
	VerdictStaticSuffixRefused           = "static_suffix_refused"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
)

// privateSegments are the authenticated-looking path
// segments. Matching is exact (after stripping a static
// suffix or ;-parameter from the segment), never
// substring.
var privateSegments = map[string]bool{
	"account": true, "profile": true, "settings": true,
	"me": true, "dashboard": true, "orders": true,
	"wallet": true, "billing": true,
}

// staticSuffixes are the static-asset suffixes a cache is
// likely to treat as a public, storable asset. Suffixes
// outside this set (.jpeg, .json, .html, …) are not
// inventoried.
var staticSuffixes = map[string]bool{
	".css": true, ".js": true, ".png": true, ".jpg": true,
	".svg": true, ".ico": true, ".woff2": true,
}

// privateFieldParts are the JSON field-name parts that
// mark a body as private-looking: a key whose name splits
// (on separators and camelCase) into one of these parts,
// e.g. email, email_address, userEmail, account_balance,
// access_token, authToken. Names only — values are never
// recorded.
var privateFieldParts = map[string]bool{
	"email": true, "emails": true,
	"balance": true, "balances": true,
	"token": true, "tokens": true,
}

// Entry is one (method, endpoint template, suffix)
// inventory row: who hit it, the statuses seen, and the
// loudest verdict. Endpoint is the underlying path with
// the deception suffix stripped; Endpoint+Suffix
// reconstructs the requested spelling.
type Entry struct {
	Method     string   // uppercased request method
	Endpoint   string   // scheme://host/path template; no query, no userinfo, no suffix
	Verdict    string   // one of the Verdict* constants
	Suffix     string   // static suffix as requested, lowercased: ".css" or ";.css"
	Identities []string // every identity that hit it, sorted
	Hits       int      // recorded exchanges in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: endpoint template, suffix, identity labels
// and statuses only, never a query, body or credential
// value.
func (e Entry) Detail() string {
	subject := strings.TrimSpace(e.Method + " " + e.Endpoint + e.Suffix)
	switch e.Verdict {
	case VerdictPrivateWithStaticSuffixServed:
		return fmt.Sprintf("%s: private-looking path with static suffix %s served 200 with private-looking JSON field name(s) (email/balance/token; names only, values not recorded) (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module, so declared cache policy is judged by header-policy, not here, and caching is not proven; confirm live whether the suffixed URL is stored and served unauthenticated; fix if confirmed: send Cache-Control: private, no-store on authenticated responses, vary on Cookie/Authorization, and reject or normalise static suffixes on dynamic routes so the cache key cannot diverge from the origin route",
			subject, e.Suffix, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictStaticSuffixServed:
		return fmt.Sprintf("%s: private-looking path with static suffix %s served a 2xx response but no 200 carried private-looking JSON (%d hit(s), identities %s, statuses %s) — shape only, consistent with a normal asset under a private-looking prefix; headers are not judged by this module, so check cacheability live before treating it as exposure",
			subject, e.Suffix, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	default: // VerdictStaticSuffixRefused
		return fmt.Sprintf("%s: private-looking path with static suffix %s showed no 2xx serve in the recordings (statuses %s) — the deception spelling was not served",
			subject, e.Suffix, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories web-cache-deception-shaped traffic
// in the recordings, loudest verdict first, then endpoint,
// method and suffix order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		private    bool // a 200 with private-looking JSON was recorded
		served     bool // any 2xx was recorded
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		endpoint, suffix, ok := parseDeceptionExchange(ex)
		if !ok {
			continue
		}
		method := normalizeMethod(ex.Method)
		key := method + "\x00" + endpoint + "\x00" + suffix
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Method: method, Endpoint: endpoint, Suffix: suffix},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
		if ex.Status >= 200 && ex.Status < 300 {
			agg.served = true
		}
		if ex.Status == 200 && privateLookingJSON(ex.ResponseBody) {
			agg.private = true
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.private:
			entry.Verdict = VerdictPrivateWithStaticSuffixServed
		case agg.served:
			entry.Verdict = VerdictStaticSuffixServed
		default:
			entry.Verdict = VerdictStaticSuffixRefused
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Suffix < out[j].Suffix
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictPrivateWithStaticSuffixServed:
		return 0
	case VerdictStaticSuffixServed:
		return 1
	default: // VerdictStaticSuffixRefused
		return 2
	}
}

// parseDeceptionExchange reports whether a recorded
// exchange is cache-deception-shaped, returning its
// endpoint template (suffix stripped) and the suffix as
// requested, lowercased (".css" or ";.css"). The URL must
// be absolute http(s), the final segment must end in a
// static suffix or the ;<suffix> path-parameter form, and
// some segment must be an exact private name once any
// static suffix or ;-parameter is stripped from it.
// Everything else — public static assets, private paths
// with no suffix, other schemes, relative or malformed
// URLs — is ignored.
func parseDeceptionExchange(ex models.Exchange) (endpoint, suffix string, ok bool) {
	parsed, err := parseURLLoose(normaliseRecordedURL(ex.URL))
	if err != nil || parsed.Host == "" {
		return "", "", false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return "", "", false
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		segments = append(segments, seg)
	}
	if len(segments) == 0 {
		return "", "", false
	}
	stem, suffix, ok := splitStaticSuffix(segments[len(segments)-1])
	if !ok {
		return "", "", false
	}
	private := stem != "" && privateSegmentName(stem)
	for _, seg := range segments[:len(segments)-1] {
		if privateSegmentName(seg) {
			private = true
			break
		}
	}
	if !private {
		return "", "", false
	}
	if stem == "" {
		// The /account/.css spelling (also what a browser makes
		// of /account\.css): the suffix is its own segment.
		segments = segments[:len(segments)-1]
		if len(segments) == 0 {
			return "", "", false
		}
		suffix = "/" + suffix
	} else {
		segments[len(segments)-1] = stem
	}
	return endpointTemplate(parsed, segments), suffix, true
}

// normaliseRecordedURL applies the cleanup a browser applies
// to an http(s) URL before fetching it: tab/LF/CR are removed
// everywhere, and backslashes in the scheme/authority/path head
// are slashes. The query and fragment are left byte-exact (they
// are stripped from the endpoint anyway).
func normaliseRecordedURL(raw string) string {
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)
	colon := strings.Index(raw, ":")
	if colon < 0 {
		return raw
	}
	switch strings.ToLower(raw[:colon]) {
	case "http", "https":
	default:
		return raw
	}
	head, tail := raw, ""
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		head, tail = raw[:i], raw[i:]
	}
	return strings.ReplaceAll(head, `\`, "/") + tail
}

// splitStaticSuffix splits a final path segment into its
// stem and static suffix: "account.css" -> ("account",
// ".css") and the path-parameter form "account;.css" ->
// ("account", ";.css"). A ;-parameter that is not exactly
// a static suffix ("account;foo.css", "account;v=1") is
// not the deception spelling and does not split.
func splitStaticSuffix(segment string) (stem, suffix string, ok bool) {
	if semi := strings.Index(segment, ";"); semi >= 0 {
		param := strings.ToLower(segment[semi+1:])
		if !staticSuffixes[param] {
			return "", "", false
		}
		return segment[:semi], ";" + param, true
	}
	dot := strings.LastIndex(segment, ".")
	if dot < 0 {
		return "", "", false
	}
	suffix = strings.ToLower(segment[dot:])
	if !staticSuffixes[suffix] {
		return "", "", false
	}
	return segment[:dot], suffix, true
}

// privateSegmentName reports whether a path segment names
// a private surface: the segment itself, or the segment
// with a static suffix or ;-parameter stripped, equals a
// private name case-insensitively. Exact match only —
// "accounting", "my-account" and "account.min" (from
// account.min.css) do not qualify.
func privateSegmentName(segment string) bool {
	name := segment
	if semi := strings.Index(name, ";"); semi >= 0 {
		name = name[:semi]
	}
	if dot := strings.LastIndex(name, "."); dot >= 0 && staticSuffixes[strings.ToLower(name[dot:])] {
		name = name[:dot]
	}
	return privateSegments[strings.ToLower(name)]
}

// endpointTemplate renders scheme://host/path from the
// (suffix-stripped) segments, with numeric and UUID
// segments folded to {id} — including a numeric or UUID
// final stem, so /orders/123.css and /orders/456.css
// group together. The query string, fragment and any
// userinfo are stripped, so no value can land in an
// entry; scheme and host are lowercased with the default
// port and trailing root dot folded, private segments are
// lowercased in any position, matrix parameters (a
// ;jsessionid=… value) are dropped, and a decoded
// separator or control in a segment is re-escaped so it
// cannot forge path segments or report lines.
func endpointTemplate(parsed *url.URL, segments []string) string {
	rendered := make([]string, 0, len(segments))
	for _, seg := range segments {
		if semi := strings.Index(seg, ";"); semi >= 0 {
			seg = seg[:semi]
		}
		switch {
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg):
			rendered = append(rendered, "{id}")
		case privateSegments[strings.ToLower(seg)]:
			rendered = append(rendered, strings.ToLower(seg))
		default:
			rendered = append(rendered, escapeSegment(models.FoldPathSegment(seg)))
		}
	}
	scheme := strings.ToLower(parsed.Scheme)
	return scheme + "://" + foldHost(scheme, parsed.Host) +
		"/" + strings.Join(rendered, "/")
}

// foldHost lowercases a host and folds the spellings that name
// the same authority: a trailing root dot, the scheme's
// default port (with or without leading zeros),
// percent-encoded hostnames and loopback spellings
// (wave 43).
func foldHost(scheme, host string) string {
	hostname, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, port = h, p
	} else {
		hostname = strings.Trim(hostname, "[]")
	}
	hostname = canonicalHostname(hostname)
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	if code, err := strconv.Atoi(port); port == "" ||
		err == nil && (scheme == "https" && code == 443 ||
			scheme == "http" && code == 80) {
		return hostname
	}
	return hostname + ":" + strings.TrimLeft(port, "0")
}

// escapeSegment percent-escapes a rendered segment carrying
// characters that would change the template's shape (a decoded
// slash, control, space, ?/#/% or backslash). Folded
// placeholders and ordinary segments pass through unchanged.
func escapeSegment(seg string) string {
	if seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	for _, r := range seg {
		if r <= ' ' || r == 0x7f || strings.ContainsRune(`/?#%\`, r) {
			return url.PathEscape(seg)
		}
	}
	return seg
}

// privateLookingJSON reports whether a body is valid JSON
// carrying a private-looking field name (email, balance
// or token as a name part) at any nesting depth. Only key
// names are inspected; values are never recorded, and a
// private word inside a string value or a non-JSON body
// does not count.
func privateLookingJSON(body string) bool {
	// Bounded scan (wave 43): an oversized body is not
	// decoded unbounded in the roll-up; the exchange is
	// still inventoried by shape, just never loud on a
	// body that was not judged.
	if len(body) > 8<<20 {
		return false
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return false
	}
	var decoded any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return false
	}
	return hasPrivateField(decoded)
}

func hasPrivateField(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for name, nested := range typed {
			if privateFieldName(name) || hasPrivateField(nested) {
				return true
			}
		}
	case []any:
		for _, nested := range typed {
			if hasPrivateField(nested) {
				return true
			}
		}
	}
	return false
}

// privateFieldName splits a JSON key on separators and
// camelCase boundaries and reports whether any part is a
// private field part: access_token, accessToken, Access-Token
// and acronym-prefixed IDToken/APIToken all split to a "token"
// part, while tokenized stays one part and does not match.
func privateFieldName(name string) bool {
	runes := []rune(name)
	var part strings.Builder
	flush := func() bool {
		matched := privateFieldParts[strings.ToLower(part.String())]
		part.Reset()
		return matched
	}
	for i, r := range runes {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			if flush() {
				return true
			}
		case unicode.IsUpper(r) && i > 0 &&
			(unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]) ||
				// Acronym boundary: IDToken splits before the T,
				// the last capital of the acronym run.
				unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])):
			if flush() {
				return true
			}
			part.WriteRune(r)
		default:
			part.WriteRune(r)
		}
	}
	return flush()
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}

// normalizeLabel folds an identity label to its first
// field with controls blanked and zero-width characters
// dropped, so padding spellings aggregate and a label
// cannot inject Detail lines (wave 43, sibling pattern).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names this machine in any spelling a browser
// resolves to loopback: localhost and *.localhost, the
// 127/8 range in dotted, inet_aton (127.1, 2130706433,
// 0x7f000001, 0177.0.0.1) forms, ::1 and the
// IPv4-mapped form. Percent-encoded spellings decode
// first. Wave 43, sibling-guard pattern.
func isLoopbackHost(host string) bool {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return false
		}
		values = append(values, v)
	}
	// inet_aton: the first part is the high byte in every
	// form except the single-number form, where it is the
	// whole 32-bit address.
	if len(values) == 1 {
		return values[0]>>24 == 127 && values[0] <= 0xffffffff
	}
	return values[0] == 127
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	return v, err == nil
}

// canonicalHostname folds host spellings of one authority:
// percent-decoded, lower-cased, trailing root dot dropped,
// loopback spellings folded to "localhost".
func canonicalHostname(host string) string {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	return host
}

// parseURLLoose parses a URL, retrying with a
// percent-decoded authority so a browser-resolved
// percent-encoded host still parses (wave 43).
func parseURLLoose(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(rawURL, "://")
	if i < 0 {
		return nil, err
	}
	rest := rawURL[i+3:]
	end := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	decoded, derr := url.PathUnescape(authority)
	if derr != nil || decoded == authority {
		return nil, err
	}
	return url.Parse(rawURL[:i+3] + decoded + tail)
}
