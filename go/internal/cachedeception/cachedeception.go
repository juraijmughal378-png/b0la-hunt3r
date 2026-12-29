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
// wallet, billing, admin — exact segment match, never substring,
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
	"crypto/sha256"
	"encoding/hex"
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

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	"wallet": true, "billing": true, "admin": true,
	// Money, account-security and per-user inbox shapes
	// of the same class (2026-12-29 lane K).
	"invoice": true, "invoices": true,
	"payment": true, "payments": true, "checkout": true,
	"subscription": true, "subscriptions": true,
	"security": true, "inbox": true,
	"message": true, "messages": true,
	"notification": true, "notifications": true,
	"customer": true, "customers": true,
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
	// Concatenated spellings split into no known part
	// (2026-12-28 review): emailaddress is the email
	// field, accesstoken the token field.
	"emailaddress": true, "useremail": true,
	"accesstoken": true, "authtoken": true,
	"refreshtoken": true, "sessiontoken": true,
	"bearertoken": true, "usertoken": true,
	"accountbalance": true, "walletbalance": true,
	"currentbalance": true, "availablebalance": true,
	"totalbalance": true,
	// Identity/financial field names of the same
	// private-body class (2026-12-29 lane K).
	"ssn": true, "iban": true, "passport": true,
	"salary": true, "phone": true, "birth": true,
	"card": true, "account": true,
	"cardnumber": true, "phonenumber": true,
	"accountnumber": true, "dateofbirth": true,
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
	// Scrub even hand-built entries: Detail must never
	// carry a control/format injection or a secret-shaped
	// identity, whatever the caller put in the fields.
	identities := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" &&
			!containsString(identities, label) {
			identities = append(identities, label)
			if len(identities) == 64 {
				break
			}
		}
	}
	e.Identities = identities
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = cleanStatuses(e.Statuses)
	e.Suffix = scrubSuffix(e.Suffix)
	endpoint := scrubEndpoint(e.Endpoint)
	method := normalizeMethod(e.Method)
	if len(method) > 16 || secretSegment(method) {
		method = "{redacted}"
	}
	subject := strings.TrimSpace(method + " " + endpoint + e.Suffix)
	switch e.Verdict {
	case VerdictPrivateWithStaticSuffixServed:
		return fmt.Sprintf("%s: private-looking path with static suffix %s served 200 with private-looking JSON field name(s) (email/balance/token; names only, values not recorded) (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module, so declared cache policy is judged by header-policy, not here, and caching is not proven; confirm live whether the suffixed URL is stored and served unauthenticated; fix if confirmed: send Cache-Control: private, no-store on authenticated responses, vary on Cookie/Authorization, and reject or normalise static suffixes on dynamic routes so the cache key cannot diverge from the origin route",
			subject, e.Suffix, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictStaticSuffixServed:
		return fmt.Sprintf("%s: private-looking path with static suffix %s served a 2xx response but no 200 carried private-looking JSON (%d hit(s), identities %s, statuses %s) — shape only, consistent with a normal asset under a private-looking prefix; headers are not judged by this module, so check cacheability live before treating it as exposure",
			subject, e.Suffix, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictStaticSuffixRefused:
		return fmt.Sprintf("%s: private-looking path with static suffix %s showed no 2xx serve in the recordings (statuses %s) — the deception spelling was not served",
			subject, e.Suffix, joinStatuses(e.Statuses))
	default:
		// An unknown verdict is unjudged, never the
		// refused claim (2026-12-28 review).
		return fmt.Sprintf("%s: unjudged verdict, no claim made (%d hit(s), identities %s, statuses %s)",
			subject, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	}
}

// scrubEndpoint makes a (possibly hand-built) endpoint
// safe for Detail: controls/format characters drop, the
// query/fragment and any userinfo are stripped (Analyze
// endpoints never carry them, but Detail must not print
// a credential a caller glued in), and a credential-
// shaped path segment renders {redacted}.
func scrubEndpoint(endpoint string) string {
	endpoint = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, endpoint)
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		authority, tail := rest, ""
		if j := strings.Index(rest, "/"); j >= 0 {
			authority, tail = rest[:j], rest[j:]
		}
		if j := strings.LastIndex(authority, "@"); j >= 0 {
			authority = authority[j+1:]
		}
		labels := strings.Split(authority, ".")
		for k, label := range labels {
			name := label
			if c := strings.Index(name, ":"); c >= 0 {
				name = name[:c]
			}
			if secretSegment(name) {
				labels[k] = "{redacted}"
			}
		}
		endpoint = endpoint[:i+3] + strings.Join(labels, ".") + tail
	}
	head, tail := "", endpoint
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			head, tail = endpoint[:i+3+j], rest[j:]
		} else {
			head, tail = endpoint, ""
		}
	}
	parts := strings.Split(tail, "/")
	for i, part := range parts {
		if part != "" && secretSegment(part) {
			parts[i] = "{redacted}"
		}
	}
	endpoint = head + strings.Join(parts, "/")
	return strings.ReplaceAll(endpoint, " ", "%20")
}

// homoglyphs folds lookalike letters (Cyrillic/Greek
// letters rendering as Latin ones) to the letter they
// imitate, mirroring cachepoison: a lookalike spelling
// of a private segment or suffix must not split
// aggregation or hide the deception shape.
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

// foldLookalikes folds fullwidth ASCII (including the
// fullwidth full stop) and homoglyph letters to plain
// ASCII and drops format characters.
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
		// Three decoding rounds: a double-encoded suffix
		// or private segment (/account%252ecss,
		// /%2561ccount.css) reaches the private handler
		// behind a decoding layer while a cache keys
		// the encoded spelling as static
		// (2026-12-29 lane AF second pass), and the
		// triple-encoded spelling does the same behind
		// one more layer (lane AX third pass).
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(seg)
			if err != nil || decoded == seg {
				break
			}
			seg = decoded
		}
		segments = append(segments, foldLookalikes(seg))
	}
	// Resolve dot segments the way a browser/cache keys
	// the URL: "." drops, ".." pops. Without this,
	// /account/../static/app.css (resolved: a public
	// asset) inventories loud on the popped private
	// segment, and /public/../account.css splits from
	// /account.css.
	resolved := segments[:0]
	for _, seg := range segments {
		switch seg {
		case ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		resolved = append(resolved, seg)
	}
	segments = resolved
	if len(segments) == 0 {
		return "", "", false
	}
	stem, suffix, ok := splitStaticSuffix(segments[len(segments)-1])
	if !ok {
		return "", "", false
	}
	// An encoded separator (%2f/%5c) stays inside its
	// segment for grouping (the template re-escapes it,
	// so it never merges with the real two-segment
	// spelling), but an origin that decodes it routes
	// /foo%2faccount.css and /account%2f.css as the
	// private path: judge each separator-split part.
	private := stem != "" && privateSegmentParts(stem)
	for _, seg := range segments[:len(segments)-1] {
		if privateSegmentParts(seg) {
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
	raw = wsStripReplacer.Replace(raw)
	// Browsers trim leading/trailing C0 controls and
	// spaces before parsing; without this a padded
	// recording of the plain spelling vanishes.
	raw = strings.Trim(raw, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
		"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
	colon := strings.Index(raw, ":")
	if colon < 0 {
		return raw
	}
	if folded := foldLookalikes(raw[:colon]); folded != raw[:colon] {
		raw = folded + raw[colon:]
		colon = strings.Index(raw, ":")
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
// not the deception spelling and does not split. Matrix
// parameters trailing the suffix do not hide it either:
// "account.css;jsessionid=…" and "account;.css;v=1" are
// the same spellings with a matrix parameter appended
// (the matrix value is dropped, never recorded).
func splitStaticSuffix(segment string) (stem, suffix string, ok bool) {
	// Trailing dots/controls are dressing some origins
	// strip (account.css. / account.css%00 route as the
	// private path); they must not hide the suffix.
	segment = strings.TrimRight(segment, ". \t\r\n\x00\x0b\x0c")
	if semi := strings.Index(segment, ";"); semi >= 0 {
		head := segment[:semi]
		for _, param := range strings.Split(segment[semi+1:], ";") {
			if param = strings.ToLower(param); staticSuffixes[param] {
				return head, ";" + param, true
			}
		}
		segment = head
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
func privateSegmentParts(segment string) bool {
	for _, part := range strings.FieldsFunc(segment, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if privateSegmentName(part) {
			return true
		}
	}
	return false
}

// segmentBaseName strips the dressings an origin may
// truncate at: a ;-parameter, an encoded delimiter glued
// to the name (/account%3f.css, %23, %00 — decoded here
// to ?, # or NUL), and trailing dot/space (account./ on
// IIS/Windows origins).
func segmentBaseName(segment string) string {
	name := segment
	if semi := strings.Index(name, ";"); semi >= 0 {
		name = name[:semi]
	}
	if i := strings.IndexAny(name, "?#\x00\r\n"); i >= 0 {
		name = name[:i]
	}
	return strings.TrimRight(name, ". \t")
}

func privateSegmentName(segment string) bool {
	name := segmentBaseName(segment)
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
		case privateSegments[strings.ToLower(segmentBaseName(seg))]:
			rendered = append(rendered,
				strings.ToLower(segmentBaseName(seg)))
		case len([]rune(seg)) > 128 || secretSegment(seg):
			rendered = append(rendered, "{redacted}")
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
	if !strings.Contains(hostname, ":") {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if secretSegment(label) {
				labels[i] = "{redacted}"
			}
		}
		hostname = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	if port == "" {
		return hostname
	}
	if code, err := strconv.Atoi(port); err == nil {
		if scheme == "https" && code == 443 ||
			scheme == "http" && code == 80 {
			return hostname
		}
		// Canonical numeric spelling: :000 is port 0,
		// not an empty port ("host:"), and :08080 is 8080.
		return hostname + ":" + strconv.Itoa(code)
	}
	return hostname + ":" + port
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
	// Fold lookalike/fullwidth spellings first, as path
	// segments fold: a "ｅｍａｉｌ" key is the email field.
	name = foldLookalikes(name)
	runes := []rune(name)
	var part strings.Builder
	prev := ""
	flush := func() bool {
		lowered := strings.ToLower(part.String())
		// "e-mail" / "eMail" / "user_e_mail" split to an
		// e part followed by a mail part; that pair is
		// the email field those APIs emit.
		matched := privateFieldParts[lowered] ||
			concatenatedPrivateSuffix(lowered) ||
			(prev == "e" && (lowered == "mail" || lowered == "mails"))
		if lowered != "" {
			prev = lowered
		}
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

// concatenatedPrivateSuffix reports a field part whose
// private word is glued on as a suffix with no separator
// or camel boundary to split on: primaryemail, csrftoken,
// ledgerbalance (2026-12-28b). Prefix lookalikes stay
// quiet (tokenizer, emailish), as does voicemail, a
// different noun.
func concatenatedPrivateSuffix(part string) bool {
	if part == "voicemail" || part == "voicemails" {
		return false
	}
	for _, suffix := range []string{
		"email", "emails", "token", "tokens", "balance", "balances",
	} {
		if len(part) > len(suffix) && strings.HasSuffix(part, suffix) {
			return true
		}
	}
	return false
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
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 || r == 0xa0 {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - '\uff01' + '!'
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if isRedactedLabel(label) {
		return label
	}
	// An identity label is an analyst label, but a
	// recording can carry an email or credential in it;
	// those never print (distinct labels stay distinct
	// via a short hash, as in cachepoison).
	if strings.ContainsAny(label, "@,;") || secretSegment(label) {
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
// truncated-hash form, so Detail re-scrubbing an
// Analyze-produced entry is idempotent.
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

// secretSegment reports credential material glued into
// one segment/label: a known provider prefix, a token
// shape, or a credential name=value / name: pair whose
// value would otherwise print verbatim in the endpoint.
func secretSegment(seg string) bool {
	if credentialPrefixedValue(seg) {
		return true
	}
	lower := strings.ToLower(seg)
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
	for _, name := range []string{
		"password", "passwd", "secret", "token", "api-key", "apikey",
		"session", "auth",
	} {
		if strings.Contains(lower, name+"=") || strings.Contains(lower, name+":") {
			return true
		}
	}
	// AWS/Google key-ID shapes (cachepoison parity): a
	// bare AKIA… segment is credential material even
	// though it is not token-shaped by entropy.
	for _, field := range strings.FieldsFunc(seg, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' || r == ',' ||
			r == ';' || r == '{' || r == '}' || r == '=' || unicode.IsSpace(r)
	}) {
		if (strings.HasPrefix(field, "AKIA") || strings.HasPrefix(field, "ASIA") ||
			strings.HasPrefix(field, "AIza")) && len(field) >= 16 {
			return true
		}
	}
	return models.IsTokenPathSegment(seg)
}

// credentialPrefixedValue reports whether s is a
// credential name glued to a value by - or _
// (token-abcdefghij, password-hunter2secret), whose
// value half must not print as identity, route or host
// structure. Short word values (password-reset,
// token-refresh) are ordinary route words and stay
// (2026-12-28b, frameguard parity).
func credentialPrefixedValue(s string) bool {
	i := strings.IndexAny(s, "-_")
	if i <= 0 {
		return false
	}
	switch strings.ToLower(s[:i]) {
	case "token", "secret", "password", "passwd",
		"credential", "credentials", "bearer", "apikey",
		"privatekey", "sessionid":
	default:
		return false
	}
	value := s[i+1:]
	if strings.ContainsAny(value, "-_") {
		// Hyphenated word chains are route structure
		// (password-reset-confirmation).
		return false
	}
	alnum, digit := 0, false
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}

// scrubSuffix keeps only a real deception suffix in
// Detail, so a hand-built entry cannot inject text
// through the Suffix field.
func scrubSuffix(suffix string) string {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	for _, prefix := range []string{"", ";", "/"} {
		if strings.HasPrefix(suffix, prefix) &&
			staticSuffixes[strings.TrimPrefix(suffix, prefix)] {
			return suffix
		}
	}
	if suffix == "" {
		return ""
	}
	return "{redacted}"
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = foldLookalikes(method)
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == 0xa0 ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - '\uff01' + '!'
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
	// Only fold a percent-decoding that stays a hostname:
	// app%2faccount must not decode into a forged path
	// segment in the endpoint (app/account...).
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/@:?#[]\\ \t\r\n") {
		host = decoded
	}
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
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	// One authority, one spelling: an IPv6 zone names an
	// interface, IPv4-mapped/expanded IPv6 and inet_aton
	// IPv4 forms name the address they encode, so
	// [::ffff:203.0.113.9], 3405803785 and 203.0.113.9
	// group together instead of splitting.
	if i := strings.Index(host, "%"); i >= 0 && strings.Contains(host, ":") {
		host = host[:i]
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		return ip.String()
	}
	if ip, ok := parseAton(host); ok {
		return ip.String()
	}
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
	return foldLookalikes(host)
}

// parseAton parses inet_aton IPv4 spellings (1-4 parts,
// decimal/octal/hex) to the address they name.
func parseAton(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return nil, false
		}
		vals[i] = v
	}
	last := vals[len(vals)-1]
	if last >= uint64(1)<<(8*(4-len(vals)+1)) {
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
	if derr != nil || decoded == authority ||
		// A decoding that introduces a separator
		// (app%2faccount) is a forbidden host spelling,
		// not a path: never let it forge segments.
		strings.ContainsAny(decoded, "/\\?# \t\r\n") {
		return nil, err
	}
	return url.Parse(rawURL[:i+3] + decoded + tail)
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492) so punycode and unicode spellings of one
// host group together; malformed input reports false.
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
