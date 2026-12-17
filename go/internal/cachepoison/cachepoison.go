// Package cachepoison is the web-cache-poisoning surface
// inventory over recorded traffic.
//
// Cache poisoning needs three ingredients: (1) an unkeyed
// input — a request header the cache does not include in
// its cache key (X-Forwarded-Host and friends) — that
// influences the response; (2) a response a shared cache
// is willing to store; and (3) ideally, proof the input
// was reflected into the stored response, so the next
// visitor receives the attacker's version. This module
// inventories ingredients (1) and (2) from recordings,
// and approximates (3) as far as the recording format
// honestly allows.
//
// What the recorder actually records decides what can be
// judged here (see recorder/headers.go): header names and
// presence for every header, values only for a small
// allowlist. Of the headers this module cares about,
// Cache-Control and Vary values ARE recorded; Age,
// X-Cache and Location values are NOT (presence only);
// and every unkeyed request header is presence-only. So:
//
//   - Unkeyed input is judged by header-name presence.
//   - Shared-cacheability is judged from the recorded
//     Cache-Control value, from Age presence (a shared
//     cache demonstrably stored and re-served the
//     response — the value is not needed), and from an
//     X-Cache value containing HIT when a value exists
//     (in practice the sanitizer drops it, so X-Cache
//     presence alone proves only that a cache layer
//     answered, MISS included, and is not counted).
//   - Reflection of the exact unkeyed value CANNOT be
//     proven offline: the value was redacted at capture.
//     The nearest honest proxy is a foreign-host absolute
//     URL in the served body — a host that is not the
//     request host appearing in cacheable content is
//     exactly the shape a reflected X-Forwarded-Host
//     leaves, but it is also the shape of an ordinary
//     third-party link. Location would be the other
//     place to look; its value is deliberately not
//     recorded (it carries tokens), so it is checked
//     only if a value is somehow present.
//
// Distinct from neighbours: cachedeception inventories
// static-suffix tricks that make a cache store a private
// page; headerpolicy flags authenticated responses marked
// public/s-maxage. This module is about unkeyed input
// meeting a shared-cacheable response, plus the
// private-path/shared-cache shape that makes poisoning
// (or plain cross-user serving) worth attempting.
//
// Verdicts, per (method, template, verdict):
//   - cachepoison_unkeyed_cacheable (loud): an unkeyed
//     header was present and the served 2xx response was
//     shared-cacheable, with no Vary covering that header.
//     Both poisoning ingredients in one exchange.
//   - cachepoison_foreign_host_reflected (loud): the
//     served body (or a recorded Location value) contains
//     an absolute URL whose host differs from the request
//     host, and the response was shared-cacheable. Only
//     the count of distinct foreign hosts is recorded,
//     never a host name.
//   - cachepoison_unkeyed_present (quiet): an unkeyed
//     header was present but the response was not shown
//     shared-cacheable — cache headers absent, not
//     captured, forbidding storage, or Vary covered the
//     header (the mitigation working as intended).
//   - cachepoison_cacheable_private_shape (quiet): a
//     shared-cacheable response on a private-looking path
//     (account/profile/admin/settings/billing/dashboard/
//     me segment), even with no unkeyed header: a shared
//     cache storing a page shape that is normally
//     per-user.
//
// Only GET/HEAD served 2xx count: other methods are not
// stored by shared caches in the ordinary way, and a
// refused response is not stored either. Nil header
// slices mean "not captured", never "absent": with no
// request headers captured no unkeyed verdict can fire,
// and with no response headers captured cacheability is
// unknown, so unkeyed input stays quiet. A verdict is a
// signal, never a finding — confirmation needs a live
// cache-key probe against an authorised target.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and no header
// value, host name or body text is ever recorded.
package cachepoison

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictUnkeyedCacheable = "cachepoison_unkeyed_cacheable"
	VerdictForeignHost      = "cachepoison_foreign_host_reflected"
	VerdictUnkeyedPresent   = "cachepoison_unkeyed_present"
	VerdictCacheablePrivate = "cachepoison_cacheable_private_shape"
)

// unkeyedHeaders are request headers caches commonly fail
// to include in the cache key while origins use them to
// build absolute URLs, redirects or routing decisions.
var unkeyedHeaders = []string{
	"forwarded",
	"x-forwarded-for",
	"x-forwarded-host",
	"x-forwarded-proto",
	"x-forwarded-scheme",
	"x-host",
	"x-original-url",
	"x-rewrite-url",
}

// privateSegments mark a path as private-looking when a
// segment (or a '-'/ '_' / '.'-separated token of one)
// equals the word.
var privateSegments = map[string]bool{
	"account": true, "admin": true, "billing": true,
	"dashboard": true, "me": true, "profile": true,
	"settings": true,
}

// maxBodyScan bounds the foreign-host body scan; a
// reflected host appears in links near the top of a page
// in practice, and an unbounded regex over a huge body
// would make the inventory the expensive part.
const maxBodyScan = 1 << 20

// Entry is one cache-poisoning signal for one (method,
// template, verdict) triple.
type Entry struct {
	Template string
	Method   string
	Verdict  string
	Loud     bool
	// Headers are the unkeyed request header NAMES seen
	// for this entry, sorted. Names only — values are
	// redacted in recordings and never recorded here.
	Headers []string
	// ForeignHosts counts distinct foreign hosts seen in
	// served bodies/Locations for this entry. The names
	// themselves are never recorded.
	ForeignHosts int
	Identities   []string
	Hits         int
	Statuses     []int
}

// Detail explains the entry in one sentence, value-free:
// header names, counts, identities and statuses only.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	headers := strings.Join(e.Headers, ", ")
	switch e.Verdict {
	case VerdictUnkeyedCacheable:
		return fmt.Sprintf("unkeyed header(s) %s present on a shared-cacheable response with no covering Vary; %s",
			headers, seen)
	case VerdictForeignHost:
		return fmt.Sprintf("%d distinct foreign host(s) in absolute URLs in a shared-cacheable response; %s",
			e.ForeignHosts, seen)
	case VerdictUnkeyedPresent:
		return fmt.Sprintf("unkeyed header(s) %s present, response not shown shared-cacheable or Vary-covered; %s",
			headers, seen)
	case VerdictCacheablePrivate:
		return fmt.Sprintf("shared-cacheable response on a private-looking path; %s", seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// acc accumulates one Entry plus the foreign-host set
// (kept only to count distinct hosts; names never leave
// this function).
type acc struct {
	entry   Entry
	foreign map[string]bool
}

// Analyze inventories cache-poisoning shapes in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct{ method, template, verdict string }
	byKey := map[key]*acc{}
	add := func(method, template, verdict string, loud bool,
		headers []string, foreign map[string]bool, e models.Exchange) {
		k := key{method, template, verdict}
		a, ok := byKey[k]
		if !ok {
			a = &acc{
				entry:   Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				foreign: map[string]bool{},
			}
			byKey[k] = a
		}
		a.entry.Hits++
		for _, h := range headers {
			if !contains(a.entry.Headers, h) {
				a.entry.Headers = append(a.entry.Headers, h)
			}
		}
		for host := range foreign {
			a.foreign[host] = true
		}
		if label := normalizeLabel(e.IdentityLabel); label != "" &&
			!contains(a.entry.Identities, label) {
			a.entry.Identities = append(a.entry.Identities, label)
		}
		if !containsInt(a.entry.Statuses, e.Status) {
			a.entry.Statuses = append(a.entry.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		method := normalizeMethod(e.Method)
		if method != "GET" && method != "HEAD" {
			continue
		}
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" {
			continue
		}
		template := templateOf(u)
		cacheable := sharedCacheable(e.ResponseHeaders)
		unkeyed := presentUnkeyed(e.RequestHeaders)

		if len(unkeyed) > 0 {
			uncovered, covered := splitByVary(unkeyed, e.ResponseHeaders)
			// Panel review 2026-12-12: X-Forwarded-For
			// alone is ubiquitous CDN plumbing; loud
			// needs a header that steers URLs/routing.
			steering := false
			for _, name := range uncovered {
				if name != "x-forwarded-for" {
					steering = true
				}
			}
			switch {
			case cacheable && steering:
				add(method, template, VerdictUnkeyedCacheable, true, uncovered, nil, e)
				if len(covered) > 0 {
					add(method, template, VerdictUnkeyedPresent, false, covered, nil, e)
				}
			default:
				// Not shared-cacheable, cacheability
				// unknown (headers not captured), or
				// every unkeyed header Vary-covered.
				add(method, template, VerdictUnkeyedPresent, false, unkeyed, nil, e)
			}
		}

		if cacheable {
			if foreign := foreignHosts(e, u); len(foreign) > 0 {
				add(method, template, VerdictForeignHost, true, unkeyed, foreign, e)
			}
			if privatePath(u) {
				add(method, template, VerdictCacheablePrivate, false, nil, nil, e)
			}
		}
	}

	out := make([]Entry, 0, len(byKey))
	for _, a := range byKey {
		a.entry.ForeignHosts = len(a.foreign)
		sort.Strings(a.entry.Headers)
		sort.Strings(a.entry.Identities)
		sort.Ints(a.entry.Statuses)
		out = append(out, a.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// presentUnkeyed returns the sorted unkeyed header names
// present in the captured request headers. Nil headers
// (not captured) yield none — unknown, not absent, so no
// unkeyed verdict fires on unjudgeable input.
func presentUnkeyed(headers []models.HeaderRecord) []string {
	var out []string
	for _, name := range unkeyedHeaders {
		if models.HasHeader(headers, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// splitByVary partitions unkeyed names into those the
// response Vary header does not cover and those it does.
// Vary's value is allowlisted, so this is judgeable from
// recordings; "Vary: *" covers everything. A Vary-covered
// header is part of the cache key (when the cache honours
// Vary), so it cannot poison across values.
func splitByVary(unkeyed []string, respHeaders []models.HeaderRecord) (uncovered, covered []string) {
	varyValues := models.HeaderValues(respHeaders, "vary")
	if len(varyValues) == 0 {
		return unkeyed, nil
	}
	names := map[string]bool{}
	for _, part := range strings.Split(strings.Join(varyValues, ","), ",") {
		names[strings.ToLower(strings.Trim(strings.TrimSpace(part), `"`))] = true
	}
	for _, h := range unkeyed {
		if names["*"] || names[h] {
			covered = append(covered, h)
		} else {
			uncovered = append(uncovered, h)
		}
	}
	return uncovered, covered
}

// sharedCacheable reports whether the recorded response
// headers show a response a shared cache may store and
// re-serve to others:
//
//   - Cache-Control (value recorded): public, or
//     s-maxage > 0, or max-age > 0 without private /
//     no-store / no-cache. no-store forbids storage
//     outright and suppresses the whole directive path;
//     s-maxage=0 explicitly expires shared copies at
//     once and overrides max-age for shared caches.
//   - Age present (value not recorded, presence is the
//     evidence): a cache already stored and re-served
//     this response.
//   - X-Cache value containing HIT, when a value exists
//     (the recorder drops it; presence alone may be a
//     MISS and does not count).
//
// Nil headers (not captured) are not cacheable evidence.
func sharedCacheable(headers []models.HeaderRecord) bool {
	if len(headers) == 0 {
		return false
	}
	if models.HasHeader(headers, "age") {
		return true
	}
	if v, ok := models.HeaderValue(headers, "x-cache"); ok && xCacheHit(v) {
		return true
	}
	ccValues := models.HeaderValues(headers, "cache-control")
	if len(ccValues) == 0 {
		return false
	}
	// Duplicate numeric directives: the smallest value
	// governs (a cache may honour the first occurrence,
	// so a lone 0 must not be overridden by a later 60).
	// Field-scoped private/no-cache (with a field list)
	// does not block shared storage of the rest.
	var sMaxAge, maxAge *int
	public, privateBare, noCacheBare := false, false, false
	for _, part := range splitDirectives(strings.Join(ccValues, ",")) {
		name, value, hasValue := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch name {
		case "no-store":
			return false
		case "s-maxage", "max-age":
			n, err := strconv.Atoi(value)
			if err != nil {
				n = 0
			}
			target := &maxAge
			if name == "s-maxage" {
				target = &sMaxAge
			}
			if *target == nil || n < **target {
				v := n
				*target = &v
			}
		case "public":
			public = true
		case "private":
			if !hasValue || value == "" {
				privateBare = true
			}
		case "no-cache":
			if !hasValue || value == "" {
				noCacheBare = true
			}
		}
	}
	if sMaxAge != nil {
		// s-maxage governs shared caches and overrides
		// max-age for them, in both directions.
		return *sMaxAge > 0
	}
	if privateBare {
		return false
	}
	if public {
		return true
	}
	if noCacheBare {
		return false
	}
	return maxAge != nil && *maxAge > 0
}

// xCacheHit reports whether an X-Cache value carries HIT
// as a token ("HIT", "Hit from cloudfront", "TCP_HIT"),
// not as a substring ("HITACHI", "WHIT").
func xCacheHit(value string) bool {
	for _, token := range strings.FieldsFunc(strings.ToUpper(value),
		func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
		}) {
		if token == "HIT" || strings.HasSuffix(token, "_HIT") ||
			strings.HasPrefix(token, "HIT_") {
			return true
		}
	}
	return false
}

// splitDirectives splits a Cache-Control value on commas
// outside quoted strings (private="Set-Cookie, X-Foo").
func splitDirectives(value string) []string {
	var parts []string
	inQuotes := false
	start := 0
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			if inQuotes {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				parts = append(parts, value[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, value[start:])
}

// absoluteURLRe finds absolute http(s) URLs and captures
// the host (userinfo and port stripped by the groups).
// Host names are used only for comparison and counting,
// never recorded.
var absoluteURLRe = regexp.MustCompile(
	`(?i)(?:https?:)?//(?:[^/@\s"'<>]+@)?(\[[0-9a-f:]+\]|[a-z0-9%_](?:[a-z0-9%_.-]*[a-z0-9%_])?)(?::[0-9]+)?`)

// foreignHosts returns the set of hosts in absolute URLs
// in the response body (and a Location value, if one was
// somehow recorded) that differ from the request host.
// Same-host URLs — the normal absolute-link shape — are
// not foreign. The request host itself is compared
// case-insensitively, port ignored.
func foreignHosts(e models.Exchange, req *url.URL) map[string]bool {
	own := canonicalHostname(req.Hostname())
	out := map[string]bool{}
	scan := func(text string) {
		if !strings.Contains(text, "//") {
			return
		}
		if len(text) > maxBodyScan {
			text = text[:maxBodyScan]
		}
		for _, m := range absoluteURLRe.FindAllStringSubmatch(text, -1) {
			host := canonicalHostname(m[1])
			if host != "" && host != own {
				out[host] = true
			}
		}
	}
	scan(e.ResponseBody)
	if loc, ok := models.HeaderValue(e.ResponseHeaders, "location"); ok {
		scan(loc)
	}
	return out
}

// privatePath reports whether any path segment names a
// private-looking area. Tokens of a segment count too
// ("account-settings", "profile.html"), whole-token
// equality only ("theme" is not "me", "administrator"
// is not "admin").
func privatePath(u *url.URL) bool {
	for _, seg := range strings.Split(u.Path, "/") {
		for _, tok := range strings.FieldsFunc(strings.ToLower(seg),
			func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if privateSegments[tok] {
				return true
			}
		}
	}
	return false
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, matching the
// house template shape. The host is not part of the
// template; foreign-host comparison is per exchange.
func templateOf(u *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		seg = stripControls(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// normalizeLabel folds identity padding: control and
// zero-width characters cannot split aggregation or
// inject detail lines; only the first field is kept.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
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
// whitespace/control characters inside it ("G ET" = GET).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == 0xa0 {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// canonicalHostname folds host spellings a browser treats
// as one host: case, trailing dot, percent-encoding,
// fullwidth/ideographic-dot forms, inet_aton IPv4 forms
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) and IPv6
// spellings. Loopback spellings fold to "localhost" so
// 127.0.0.1, [::1] and localhost compare equal.
func canonicalHostname(host string) string {
	host = strings.TrimSpace(host)
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		case r == '。' || r == '．':
			return '.'
		}
		return r
	}, host)
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/@:?#[]") {
		host = decoded
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			host = host[1:i]
		}
	} else if strings.Count(host, ":") == 1 {
		if name, port, ok := strings.Cut(host, ":"); ok {
			if _, err := strconv.Atoi(port); err == nil {
				host = name
			}
		}
	}
	if host == "localhost" {
		return host
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	if ip, ok := parseAton(host); ok {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	return host
}

// parseAton parses inet_aton IPv4 spellings: 1-4 parts,
// each decimal, octal (leading 0) or hex (0x).
func parseAton(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		v, err := strconv.ParseUint(part, 0, 64)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	// A bare number with no dot is only an address when
	// it is not a plain small integer label... browsers
	// do treat 2130706433 as 127.0.0.1, and a single
	// numeric label is never a DNS name in practice.
	last := vals[len(vals)-1]
	limit := uint64(1) << (8 * (4 - len(vals) + 1))
	if last >= limit {
		return nil, false
	}
	for _, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil, false
		}
	}
	addr := last
	for i, v := range vals[:len(vals)-1] {
		addr += v << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)), true
}
