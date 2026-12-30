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
//     Cache-Control value, from a still-future Expires
//     date when Cache-Control carries no decisive
//     directive (Pragma: no-cache suppresses it), from
//     Age presence (a shared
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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	// 2026-12-19: steering headers origins commonly use
	// for absolute-URL/redirect building while caches key
	// on path+host only.
	"x-forwarded-server",
	"x-forwarded-prefix",
	"x-forwarded-port",
	"x-original-host",
	"x-http-host-override",
	// URI/path steering spellings (nginx/IIS/proxy
	// rewrites): the cache keys the visible path while
	// the origin routes or builds links from these.
	"x-original-uri",
	"x-forwarded-uri",
	"x-forwarded-path",
	// 2026-12-26 review: scheme/URL steering spellings.
	"x-forwarded-protocol",
	"x-forwarded-ssl",
	"x-url",
	// Client-IP and identity headers (2026-12-29 lane K):
	// origins build per-user/per-region content from them
	// while caches key on path+host only.
	"x-custom-ip-authorization",
	"x-real-ip",
	"x-client-ip",
	"true-client-ip",
	"cf-connecting-ip",
	"x-cluster-client-ip",
	"fastly-client-ip",
	"x-remote-user",
	"x-auth-user",
	"x-forwarded-user",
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
	// Cap, de-duplicate and clamp, so a hand-built entry
	// cannot mint an unbounded or negative Detail line
	// (2026-12-25; corspreflight/cookieprefix parity).
	identities := make([]string, 0, len(e.Identities))
	seenIDs := map[string]bool{}
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" && !seenIDs[label] {
			seenIDs[label] = true
			identities = append(identities, label)
			if len(identities) == 64 {
				break
			}
		}
	}
	statuses := cleanStatuses(e.Statuses)
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	if e.ForeignHosts < 0 {
		e.ForeignHosts = 0
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(statuses))
	headers := strings.Join(scrubHeaderNames(e.Headers), ", ")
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

// cleanStatuses dedupes and drops impossible statuses
// so a hand-built Detail cannot inflate its line.
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 64 {
			break
		}
	}
	return out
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
	origin  string
	foreign map[string]bool
}

// Analyze inventories cache-poisoning shapes in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	// The origin scopes aggregation (2026-12-25): the
	// template is path-only, so without it the same path
	// on different hosts/schemes merged into one entry,
	// pooling identities, unkeyed headers and the
	// foreign-host count across origins (csrfguard
	// host-key parity). The key is never printed.
	type key struct{ method, template, verdict, origin string }
	byKey := map[key]*acc{}
	add := func(method, template, verdict string, loud bool,
		headers []string, foreign map[string]bool, e models.Exchange) {
		origin := ""
		if u, err := parseRecordedURL(e.URL); err == nil && u.Host != "" {
			scheme := strings.ToLower(u.Scheme)
			port := strings.TrimLeft(u.Port(), "0")
			if u.Port() != "" && port == "" {
				port = "0"
			}
			if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
				port = ""
			}
			origin = scheme + "|" + canonicalHostname(u.Hostname())
			if port != "" {
				origin += "|" + port
			}
		}
		k := key{method, template, verdict, origin}
		a, ok := byKey[k]
		if !ok {
			a = &acc{
				entry:   Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:  origin,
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
		u, err := parseRecordedURL(e.URL)
		if err != nil || u.Host == "" {
			continue
		}
		// Shared HTTP caches store http(s) only: an
		// ftp/ws/scheme-relative spelling is not a
		// cache-poisoning surface in a recording.
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
		default:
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

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(byKey))
	for _, a := range byKey {
		a.entry.ForeignHosts = len(a.foreign)
		sort.Strings(a.entry.Headers)
		sort.Strings(a.entry.Identities)
		sort.Ints(a.entry.Statuses)
		rankedOut = append(rankedOut, ranked{a.entry, a.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// parseRecordedURL parses a recorded URL, retrying with
// backslashes folded to slashes: browsers treat
// https://host\account as https://host/account, while
// url.Parse rejects the backslash in the authority.
func parseRecordedURL(raw string) (*url.URL, error) {
	// Browser URL cleanup: tab/LF/CR are removed
	// everywhere and C0/space is trimmed, so
	// "https://host/\taccount" keys as /account rather
	// than failing to parse and vanishing.
	// Leading AND trailing C0/space trim, as a browser
	// applies: a padded ".../account  " keys as /account,
	// it does not vanish or split the template.
	if i := strings.Index(raw, "://"); i > 0 {
		raw = foldLookalikes(raw[:i]) + raw[i:]
	}
	raw = strings.Trim(
		wsStripReplacer.Replace(raw),
		" \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
			"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	u, err := url.Parse(raw)
	if (err != nil || u.Host == "" || strings.Contains(u.Host, `\`)) &&
		strings.Contains(raw, `\`) {
		if retry, retryErr := url.Parse(strings.ReplaceAll(raw, `\`, "/")); retryErr == nil {
			return retry, nil
		}
	}
	if err != nil || u.Host == "" {
		// Browsers percent-decode the host before
		// resolving it; Go's parser rejects escapes
		// there, so a host that only parses after
		// decoding is decoded and re-parsed (the
		// decoded host must be plain host characters).
		if retry, ok := decodePercentHost(raw); ok {
			return retry, nil
		}
	}
	return u, err
}

// decodePercentHost re-parses raw with a percent-decoded
// authority host, or reports false when the host carries
// no escapes or decodes to non-host characters.
func decodePercentHost(raw string) (*url.URL, bool) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return nil, false
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, err := url.PathUnescape(hostport)
	if err != nil || decoded == hostport {
		return nil, false
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == '_' || r == ':' || r == '[' || r == ']') {
			return nil, false
		}
	}
	retry, err := url.Parse(raw[:i+3] + userinfo + decoded + suffix)
	if err != nil || retry.Host == "" {
		return nil, false
	}
	return retry, true
}

// presentUnkeyed returns the sorted unkeyed header names
// present in the captured request headers. Nil headers
// (not captured) yield none — unknown, not absent, so no
// unkeyed verdict fires on unjudgeable input.
func presentUnkeyed(headers []models.HeaderRecord) []string {
	known := map[string]bool{}
	for _, name := range unkeyedHeaders {
		known[name] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range headers {
		if !h.Present {
			continue
		}
		name := normalizeHeaderName(h.Name)
		if known[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// normalizeHeaderName folds a recorded header name to
// the spelling servers route on: underscore spellings
// (x_forwarded_host) normalise to hyphens in common
// stacks (CGI/PHP), and lookalike/format/control
// spellings (fullwidth x, a zero-width joiner, a tab or
// trailing colon glued in by a foreign recorder) must
// not hide an unkeyed header or a covering Vary entry.
func normalizeHeaderName(name string) string {
	name = foldLookalikes(name)
	name = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSuffix(name, ":")
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	return strings.ReplaceAll(name, ".", "-")
}

// scrubHeaderNames keeps only known unkeyed header names
// for Detail, so a hand-built entry cannot inject text
// through the Headers field.
func scrubHeaderNames(headers []string) []string {
	known := map[string]bool{}
	for _, name := range unkeyedHeaders {
		known[name] = true
	}
	var out []string
	for _, h := range headers {
		name := normalizeHeaderName(h)
		if known[name] && !contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 && len(headers) > 0 {
		return []string{"{redacted}"}
	}
	return out
}

// splitByVary partitions unkeyed names into those the
// response Vary header does not cover and those it does.
// Vary's value is allowlisted, so this is judgeable from
// recordings; "Vary: *" covers everything. A Vary-covered
// header is part of the cache key (when the cache honours
// Vary), so it cannot poison across values.
func splitByVary(unkeyed []string, respHeaders []models.HeaderRecord) (uncovered, covered []string) {
	varyValues := headerValues(respHeaders, "vary")
	if len(varyValues) == 0 {
		return unkeyed, nil
	}
	names := map[string]bool{}
	for _, part := range strings.Split(strings.Join(varyValues, ","), ",") {
		names[normalizeHeaderName(strings.Trim(strings.TrimSpace(part), `"'`))] = true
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
//   - Expires (value recorded) still in the future, when
//     Cache-Control carries no decisive directive and no
//     Pragma: no-cache is recorded.
//
// Nil headers (not captured) are not cacheable evidence.
func sharedCacheable(headers []models.HeaderRecord) bool {
	if len(headers) == 0 {
		return false
	}
	if hasHeader(headers, "age") {
		return true
	}
	// Duplicate X-Cache records (one per cache layer) all
	// count, like duplicate Cache-Control/Vary/Expires: a
	// MISS from one layer must not hide a HIT from another
	// (lane AD 2026-12-30).
	for _, v := range headerValues(headers, "x-cache") {
		if xCacheHit(v) {
			return true
		}
	}
	ccValues := headerValues(headers, "cache-control")
	// Duplicate numeric directives: the smallest value
	// governs (a cache may honour the first occurrence,
	// so a lone 0 must not be overridden by a later 60).
	// Field-scoped private/no-cache (with a field list)
	// does not block shared storage of the rest.
	var sMaxAge, maxAge *int
	public, privateBare, noCacheBare := false, false, false
	for _, part := range splitDirectives(strings.Join(ccValues, ",")) {
		name, value, hasValue := strings.Cut(strings.TrimSpace(part), "=")
		// Fold lookalike/format spellings as header names
		// fold: "ｐublic", "pub<zwsp>lic" and, critically,
		// "no-store<zwsp>" / "private<zwsp>" must judge as
		// the directive they spell, in both directions.
		name = strings.NewReplacer("_", "-", ".", "-").Replace(
			strings.ToLower(strings.TrimSpace(foldLookalikes(name))))
		value = strings.Trim(strings.TrimSpace(foldLookalikes(value)), `"`)
		switch name {
		case "no-store":
			return false
		case "s-maxage", "max-age":
			n := parseDeltaSeconds(value)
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
	if maxAge != nil {
		return *maxAge > 0
	}
	// No decisive Cache-Control directive: an Expires
	// date still in the future is shared-cacheable
	// evidence (its value is allowlisted in recordings).
	// A future Expires at analysis time was necessarily
	// future at recording time too, so this cannot
	// fabricate cacheability for an old recording; an
	// Expires that has since passed is simply missed.
	// Pragma: no-cache (the HTTP/1.0 spelling, also
	// allowlisted) suppresses it.
	if pragmaNoCache(headers) {
		return false
	}
	return expiresFuture(headers)
}

// parseDeltaSeconds parses a Cache-Control delta-seconds
// value. Invalid spellings judge as 0 (the directive was
// present but grants no freshness); a digit string too
// large for int is a huge freshness lifetime, not zero —
// caches cap it, they do not expire it at once.
func parseDeltaSeconds(value string) int {
	if value == "" {
		return 0
	}
	neg := false
	digits := value
	switch digits[0] {
	case '+':
		digits = digits[1:]
	case '-':
		neg = true
		digits = digits[1:]
	}
	if digits == "" {
		return 0
	}
	n := 0
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0
		}
		n = n*10 + int(digits[i]-'0')
		if n > 1<<30 {
			n = 1 << 30
		}
	}
	if neg {
		return -n
	}
	return n
}

// pragmaNoCache reports a Pragma: no-cache token.
func pragmaNoCache(headers []models.HeaderRecord) bool {
	for _, value := range headerValues(headers, "pragma") {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.NewReplacer("_", "-", ".", "-").Replace(
				strings.TrimSpace(foldLookalikes(part))), "no-cache") {
				return true
			}
		}
	}
	return false
}

// expiresFuture reports whether the recorded Expires
// date (earliest, if repeated) is still in the future.
// Unparseable values ("0", garbage) are the conventional
// already-expired spelling and judge false.
func expiresFuture(headers []models.HeaderRecord) bool {
	var earliest time.Time
	found := false
	for _, value := range headerValues(headers, "expires") {
		when, err := http.ParseTime(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		if !found || when.Before(earliest) {
			earliest = when
			found = true
		}
	}
	return found && earliest.After(time.Now())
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
	`(?i)(https?:)?//(?:[^/\s"'<>]+@)?(\[[0-9a-f:.]+(?:%25[0-9a-z]+)?\]|[\p{L}\p{N}%_](?:[\p{L}\p{N}%_.\x{3002}\x{ff0e}\x{ff61}-]*[\p{L}\p{N}%_])?)(?::[0-9]+)?`)

// entitySlashRe matches HTML-entity spellings of '/'
// (&#x2f; / &#47;) that an HTML body may carry inside a
// reflected URL.
var entitySlashRe = regexp.MustCompile(`(?i)&#(?:x2f|47);|&sol;`)
var entityColonRe = regexp.MustCompile(`(?i)&#(?:x3a|58);|&colon;`)

// decodeReflectedURLText unfolds the encodings a reflected
// absolute URL commonly wears in a served body: JSON
// escaped slashes (\/ and \u002f), HTML-entity slashes,
// and backslash authority spellings browsers navigate to
// the same host (https:\\host, \/\/host, https:/\host).
// Only authority-shaped backslash sequences fold, so
// ordinary backslash text cannot fabricate a host.
func decodeReflectedURLText(text string) string {
	// Percent-encoded reflections (https%3A%2F%2Fhost,
	// and the double-encoded spelling) are the same
	// absolute URL once a decoding client reads them
	// (2026-12-29 lane AF second pass). A body whose
	// percent signs are prose fails to decode and is
	// scanned as written.
	for i := 0; i < 2 && strings.Contains(text, "%"); i++ {
		decoded, err := url.PathUnescape(text)
		if err != nil || decoded == text {
			break
		}
		text = decoded
	}
	text = strings.ReplaceAll(text, `\u005c`, `\`)
	text = strings.ReplaceAll(text, `\u005C`, `\`)
	text = strings.ReplaceAll(text, `\u002f`, `/`)
	text = strings.ReplaceAll(text, `\u002F`, `/`)
	text = unicodeEscapeRe.ReplaceAllStringFunc(text, decodeASCIIEscape)
	text = numericEntityRe.ReplaceAllStringFunc(text, decodeASCIIEscape)
	text = entitySlashRe.ReplaceAllString(text, `/`)
	text = entityColonRe.ReplaceAllString(text, `:`)
	// Browsers remove tab/LF/CR everywhere in a URL, so
	// https://<tab>evil.example navigates to the evil
	// host; the scan keys it the same way.
	// Named tab/newline entities decode in an attribute,
	// then URL parsing removes the character itself.
	text = strings.ReplaceAll(text, "&Tab;", "\t")
	text = strings.ReplaceAll(text, "&NewLine;", "\n")
	// Named references for host punctuation decode in an
	// attribute too: &period; spells the own host's dots
	// (not a foreign single label) and &commat; turns the
	// own host into userinfo before a foreign host.
	text = strings.ReplaceAll(text, "&period;", ".")
	text = strings.ReplaceAll(text, "&commat;", "@")
	text = strings.ReplaceAll(text, "&percnt;", "%")
	text = wsStripReplacer.Replace(text)
	text = strings.ReplaceAll(text, `\/`, `/`)
	text = strings.ReplaceAll(text, `:\\`, `://`)
	text = strings.ReplaceAll(text, `:/\`, `://`)
	text = strings.ReplaceAll(text, `"\\`, `"//`)
	text = strings.ReplaceAll(text, `'\\`, `'//`)
	return text
}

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
		if len(text) > maxBodyScan {
			text = text[:maxBodyScan]
		}
		text = decodeReflectedURLText(text)
		if !strings.Contains(text, "//") {
			return
		}
		for _, loc := range absoluteURLRe.FindAllStringSubmatchIndex(text, -1) {
			// A scheme-less "//word" is a protocol-relative
			// URL only in URL position: preceded by a word
			// character it is path/code text ("a//b"), and
			// a single-label host with no dot is the shape
			// of a JS comment ("//evilcomment"), not a
			// reflected host. Dotted, bracketed and
			// localhost spellings still count.
			if loc[2] < 0 { // no scheme captured
				if loc[0] > 0 {
					prev := text[loc[0]-1]
					if prev == '.' || prev == '/' ||
						(prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
						(prev >= '0' && prev <= '9') {
						continue
					}
				}
				rawHost := text[loc[4]:loc[5]]
				if !strings.ContainsAny(rawHost, ".\u3002\uff0e\uff61") &&
					!strings.HasPrefix(rawHost, "[") &&
					canonicalHostname(rawHost) != "localhost" {
					continue
				}
			}
			host := canonicalHostname(text[loc[4]:loc[5]])
			if host != "" && host != own {
				out[host] = true
			}
		}
	}
	scan(e.ResponseBody)
	// Every recorded Location value is scanned: a same-host
	// first record must not hide a foreign-host duplicate
	// (lane AD 2026-12-30).
	for _, loc := range headerValues(e.ResponseHeaders, "location") {
		scan(loc)
	}
	return out
}

// pathSegments returns the lexically resolved path
// segments a browser/cache would key on: backslash is a
// separator, "." drops, ".." pops, and lookalike/format
// spellings fold to the plain segment.
func pathSegments(u *url.URL) []string {
	var segments []string
	// Split the ESCAPED path: a literal backslash is a
	// separator a browser keys on, but an encoded one
	// (%2f/%5c) stays inside its segment — decoding
	// u.Path first forged /foo%2faccount into the real
	// two-segment /foo/account template. Each segment
	// decodes after the split (so %2e%2e still pops as
	// ".."), and the template re-escapes a decoded
	// separator.
	escaped := strings.ReplaceAll(u.EscapedPath(), `\`, "/")
	for _, seg := range strings.Split(escaped, "/") {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = stripControls(foldLookalikes(seg))
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, seg)
	}
	return segments
}

// privatePath reports whether any path segment names a
// private-looking area. Tokens of a segment count too
// ("account-settings", "profile.html", camelCase
// "myAccount", matrix "account;jsessionid=…", colon
// "account:edit"), whole-token equality only ("theme"
// is not "me", "administrator" is not "admin").
func privatePath(u *url.URL) bool {
	for _, seg := range pathSegments(u) {
		for _, tok := range segmentTokens(seg) {
			if privateSegments[tok] {
				return true
			}
		}
	}
	return false
}

// segmentTokens splits a segment on '-', '_', '.', ';'
// and ':' and on camelCase humps, lower-cased.
func segmentTokens(seg string) []string {
	var tokens []string
	var cur []rune
	runes := []rune(seg)
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if r == '-' || r == '_' || r == '.' || r == ';' || r == ':' || r == '=' || r == '/' || r == '\\' {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				unicode.IsUpper(prev) && nextLower {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, matching the
// house template shape. The host is not part of the
// template; foreign-host comparison is per exchange.
func templateOf(u *url.URL) string {
	segments := []string{}
	for _, seg := range pathSegments(u) {
		// Matrix parameters carry session values; the
		// route is the part before ';'.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		switch {
		case privateSegments[strings.ToLower(seg)]:
			// Case spellings of an exact private segment
			// are one route shape (/Account = /account),
			// as in cachedeception; other segments keep
			// their case, paths are case-sensitive.
			segments = append(segments, strings.ToLower(seg))
		case len([]rune(seg)) > 128 || containsSecretShape(seg) ||
			strings.Contains(seg, "@"):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, escapeTemplateSegment(models.FoldPathSegment(seg)))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// escapeTemplateSegment percent-escapes a rendered
// segment carrying characters that would change the
// template's shape (a decoded ?/#/%/space/backslash:
// /foo%3Fbar must not render as /foo?bar, forging a
// query). Placeholders pass through unchanged.
func escapeTemplateSegment(seg string) string {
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

// homoglyphs folds lookalike letters (Cyrillic and Greek
// letters that render as Latin ones) to the Latin letter
// they imitate, so a spelling cannot split aggregation or
// hide a private segment. Only letters that imitate ASCII
// fold; a genuinely non-Latin name stays unmatched.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'è': 'e', 'é': 'e',
	'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'ù': 'u', 'ú': 'u',
	'û': 'u', 'ü': 'u', 'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to plain ASCII and drops format/bidi
// characters, so lookalike spellings aggregate with the
// plain spelling and never ride into output.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　':
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		case r >= 0xfe00 && r <= 0xfe0f:
			return -1
		case unicode.Is(unicode.Mn, r):
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return r
	}, s)
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-25, cookieprefix wave-41 parity): a
// math-bold identity twin fabricated a multi-identity
// verdict, a math-bold credential label printed readable,
// and a math-bold method/header evaded judgement.
func foldMathCircled(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	}
	return r, false
}

// containsSecretShape reports whether a label/segment
// carries credential material: a known provider prefix
// anywhere, an AWS/Google key-ID shape, or a token-shaped
// field. Such values are never recorded verbatim.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
		"xoxs-", "dop_v1_", "npm_", "pypi-", "shpat_", "shpss_",
		"gocspx-", "-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' || r == ',' ||
			r == ';' || r == '{' || r == '}' || r == '=' || unicode.IsSpace(r)
	}) {
		if (strings.HasPrefix(field, "AKIA") || strings.HasPrefix(field, "ASIA") ||
			strings.HasPrefix(field, "AIza")) && len(field) >= 16 {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	// Credential name=value / name: pairs glued into a
	// segment ("password=…") carry the value with them.
	for _, name := range []string{
		"password", "passwd", "secret", "token", "api-key", "apikey",
		"session", "auth",
	} {
		if strings.Contains(lower, name+"=") || strings.Contains(lower, name+":") {
			return true
		}
	}
	return false
}

// normalizeLabel folds an identity label to its display
// form: lookalikes fold, case folds, only the first field
// is kept, and secret-shaped, email-shaped or oversized
// labels render as {redacted}~hash (distinct labels stay
// distinct records, values never print).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if isRedactedLabel(label) {
		// Detail re-scrubs stored labels; a redacted /
		// truncated-hash label must survive unchanged,
		// not re-hash into a different identity.
		return label
	}
	if containsSecretShape(label) || strings.ContainsAny(label, "@,;") {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		sum := sha256.Sum256([]byte(label))
		return string(runes[:128]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// isRedactedLabel reports a label already in redacted /
// truncated-hash form (cachedeception parity).
func isRedactedLabel(label string) bool {
	if strings.HasPrefix(label, "{redacted}~") && len(label) == len("{redacted}~")+8 {
		_, err := hex.DecodeString(label[len("{redacted}~"):])
		return err == nil
	}
	runes := []rune(label)
	if len(runes) == 137 && runes[128] == '~' {
		_, err := hex.DecodeString(string(runes[129:]))
		return err == nil
	}
	return false
}

// normalizeMethod upper-cases a method and drops
// whitespace/control/format characters inside it
// ("G ET" = GET); fullwidth spellings fold first.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == 0xa0 {
			return -1
		}
		return r
	}, foldLookalikes(method))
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
	host = foldLookalikes(strings.TrimSpace(host))
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		case r == '。' || r == '．' || r == '｡':
			return '.'
		}
		return r
	}, host)
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/@:?#[]") {
		host = decoded
	}
	host = strings.ToLower(strings.TrimRight(host, "."))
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
	// An IPv6 zone (%25eth0 in a URL, %eth0 decoded)
	// names an interface, not a different host.
	if i := strings.Index(host, "%"); i >= 0 && strings.Contains(host, ":") {
		host = host[:i]
	}
	if ip := net.ParseIP(host); ip != nil {
		// IPv4-mapped IPv6 ([::ffff:127.0.0.1]) is the
		// IPv4 host it maps.
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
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
	// A punycode label compares as the unicode label it
	// encodes, so xn--bcher-kva.example and
	// bücher.example are one host.
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = foldLookalikes(decoded)
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			tt := tmin
			if k > bias {
				tt = k - bias
				if tt > tmax {
					tt = tmax
				}
			}
			if digit < tt {
				break
			}
			w *= base - tt
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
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

// headerValues/headerValue/hasHeader are the local
// allowlisted-value lookups (2026-12-26 review):
// models matches header names ASCII-exact, so a
// fullwidth "ｃache-control" or zero-width "va\u200bry"
// evaded cacheability/Vary judgement. Names compare
// through normalizeHeaderName; values carrying controls
// are refused, as models refuses them.
func headerValues(headers []models.HeaderRecord, name string) []string {
	var out []string
	for _, h := range headers {
		if h.Present && h.Value != "" &&
			normalizeHeaderName(h.Name) == name && headerValueSafe(h.Value) {
			out = append(out, h.Value)
		}
	}
	return out
}

func hasHeader(headers []models.HeaderRecord, name string) bool {
	for _, h := range headers {
		if h.Present && normalizeHeaderName(h.Name) == name {
			return true
		}
	}
	return false
}

func headerValueSafe(value string) bool {
	for _, r := range value {
		if (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 {
			return false
		}
	}
	return true
}

var (
	unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	// The semicolon is optional: HTML attribute parsing
	// still decodes a numeric reference without it.
	numericEntityRe = regexp.MustCompile(`&#(?:x([0-9a-fA-F]+)|([0-9]+));?`)
)

// decodeASCIIEscape decodes one \uXXXX / numeric-entity
// escape when it spells a printable ASCII character;
// anything else stays as written.
func decodeASCIIEscape(match string) string {
	var digits string
	base := 16
	if strings.HasPrefix(match, `\u`) {
		digits = match[2:]
	} else if sub := numericEntityRe.FindStringSubmatch(match); sub != nil {
		if sub[1] != "" {
			digits = sub[1]
		} else {
			digits, base = sub[2], 10
		}
	}
	n, err := strconv.ParseInt(digits, base, 32)
	// Tab/LF/CR decode too: URL parsing then removes
	// them, so &#9; / \u0009 inside a reflected URL
	// does not break the host (the ws strip below
	// removes the decoded character).
	if err != nil || n > 0x7e || n < 0x21 && n != '\t' && n != '\n' && n != '\r' {
		return match
	}
	return string(rune(n))
}
