// Package corspreflight is the CORS-preflight-shaped
// traffic inventory over recorded exchanges.
//
// Limit, stated plainly: models.Exchange records NO
// headers — neither request nor response. The Origin and
// Access-Control-Request-Method/-Headers request headers
// are unobservable, and so are the CORS response headers
// (Access-Control-Allow-Origin, -Allow-Credentials,
// -Allow-Methods, -Allow-Headers, Vary). This package
// therefore cannot prove an OPTIONS exchange was a
// browser preflight rather than a plain OPTIONS request,
// cannot tell which origins (if any) were allowed, cannot
// see wildcard or reflected-origin header policies, and
// cannot judge credentialed CORS at all. Anyone needing
// those answers must probe live and read the headers;
// this inventory only says where to look.
//
// What it inventories is only what the recording shows:
//
//   - OPTIONS exchanges (preflight-shaped traffic), grouped
//     by endpoint template, and
//   - origin/Origin parameters visible in the query string
//     or request body (JSON or form-encoded) whose value
//     appears verbatim in the response body.
//
// Verdicts, in reporting order:
//   - preflight_served_multi_identity: OPTIONS answered
//     2xx to two or more distinct identities.
//   - preflight_served: OPTIONS answered 2xx, but to only
//     one identity (other identities may also have been
//     refused; see Statuses).
//   - origin_param_reflected: an origin parameter value
//     from query/body appears verbatim in the response
//     body. Body echo only — it does not prove the value
//     was reflected in any CORS response header.
//   - preflight_refused: OPTIONS exchanges exist and every
//     one was answered 4xx (4xx only).
//
// An OPTIONS group with no 2xx and not only 4xx (only
// 3xx/5xx, or a 4xx/5xx mix) matches none of the four
// verdicts and produces no entry. An origin parameter
// whose value is not reflected likewise produces no
// entry. A reflected origin on an OPTIONS exchange
// produces its own entry beside the preflight entry for
// the same endpoint, so neither signal hides the other.
//
// A flag is a signal, not a finding: a preflight served
// to many identities is exactly what a public CORS API
// looks like, a refused OPTIONS may just be a route with
// no CORS handling, and a reflected origin value may be
// a deliberate echo. Confirmation needs a live probe
// carrying an Origin header and inspection of the CORS
// response headers the recording does not hold.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. Origin values are
// used transiently for the verbatim containment check and
// are never stored on an Entry or printed in Detail; the
// endpoint template strips the query string, fragment and
// userinfo so a query-carried origin cannot land in a
// report either.
package corspreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting order.
const (
	VerdictPreflightServedMultiIdentity = "preflight_served_multi_identity"
	VerdictPreflightServed              = "preflight_served"
	VerdictOriginParamReflected         = "origin_param_reflected"
	VerdictPreflightRefused             = "preflight_refused"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Entry is one inventory row: a method on an endpoint
// template, the identities recorded against it, how many
// exchanges the group holds, and the distinct statuses
// seen. For a preflight entry the group is every OPTIONS
// exchange to the endpoint; for an origin_param_reflected
// entry it is only the exchanges whose origin parameter
// value was reflected. No origin value is ever recorded.
type Entry struct {
	Method     string   // normalised (upper-case) HTTP method
	Endpoint   string   // scheme://host/path template; no query, fragment or userinfo
	Verdict    string   // one of the Verdict* constants
	Identities []string // every identity in the group, sorted
	Hits       int      // recorded exchanges in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: built only from the method, endpoint
// template, identity labels, hit count and statuses —
// an origin parameter value is never interpolated.
func (e Entry) Detail() string {
	// Hand-built entries get the same scrubbing Analyze
	// applies: a secret-shaped method/identity or a
	// query/userinfo-carrying endpoint never prints.
	method := displayMethod(e.Method)
	endpoint := displayEndpoint(e.Endpoint)
	identities := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		identities = append(identities, displayLabel(id))
	}
	joined := strings.Join(identities, ", ")
	switch e.Verdict {
	case VerdictPreflightServedMultiIdentity:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to multiple identities (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so Access-Control-Allow-Origin/-Credentials are judged by header-policy, not here, and this may be a deliberate public CORS policy; confirm live with an Origin header before calling it exposure",
			method, endpoint, joined, e.Hits, joinStatuses(e.Statuses))
	case VerdictPreflightServed:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to a single identity (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so which origins are allowed cannot be told from the recording",
			method, endpoint, joined, e.Hits, joinStatuses(e.Statuses))
	case VerdictOriginParamReflected:
		return fmt.Sprintf("%s %s: an origin parameter value from the query/body (value not recorded) appears verbatim in the response body (%d hit(s), identities %s, statuses %s) — body echo only: headers are not judged by this module, so this does not prove reflection in Access-Control-Allow-Origin; check the live response headers",
			method, endpoint, e.Hits, joined, joinStatuses(e.Statuses))
	case VerdictPreflightRefused:
		return fmt.Sprintf("%s %s: every recorded OPTIONS exchange was refused 4xx (%d hit(s), identities %s, statuses %s) — consistent with no CORS preflight handling on this route, though the unrecorded headers are what would prove it",
			method, endpoint, e.Hits, joined, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s %s: preflight shape (%d hit(s), identities %s, statuses %s) could not be judged from the recording",
			method, endpoint, e.Hits, joined, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories OPTIONS exchanges and reflected
// origin parameters in the recordings, in verdict
// reporting order, then endpoint, then method. Exchanges
// whose URL does not parse are skipped: no endpoint
// template or query can be trusted for them.
func Analyze(exchanges []models.Exchange) []Entry {
	type groupAgg struct {
		entry      Entry
		reflected  bool // origin-reflection group, not preflight
		identities map[string]bool
		servedTo   map[string]bool // identities answered 2xx (preflight groups)
		servedHits int             // 2xx answers, labelled or not
		statuses   map[int]bool
	}
	groups := map[string]*groupAgg{}
	add := func(method, endpoint string, reflected bool, ex models.Exchange) {
		key := method + "\x00" + endpoint
		if reflected {
			key += "\x00reflected"
		}
		agg, ok := groups[key]
		if !ok {
			agg = &groupAgg{
				entry:      Entry{Method: method, Endpoint: endpoint},
				reflected:  reflected,
				identities: map[string]bool{},
				servedTo:   map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		label := normalizeLabel(ex.IdentityLabel)
		if label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
		if ex.Status >= 200 && ex.Status < 300 {
			agg.servedHits++
			if label != "" {
				agg.servedTo[label] = true
			}
		}
	}

	for _, ex := range exchanges {
		parsed, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil {
			continue
		}
		if port := parsed.Port(); port != "" {
			if n, err := strconv.Atoi(port); err != nil || n > 65535 {
				continue // malformed recording
			}
		}
		method := normalizeMethod(ex.Method)
		if method == "" {
			continue
		}
		endpoint := endpointTemplate(parsed)
		if method == "OPTIONS" {
			add(method, endpoint, false, ex)
		}
		if originReflected(parsed, ex) {
			add(method, endpoint, true, ex)
		}
	}

	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.reflected:
			entry.Verdict = VerdictOriginParamReflected
		case len(agg.servedTo) >= 2:
			entry.Verdict = VerdictPreflightServedMultiIdentity
		case agg.servedHits > 0:
			// Served to one labelled identity, or only
			// to unlabelled exchanges: still served,
			// never silently dropped.
			entry.Verdict = VerdictPreflightServed
		case only4xx(entry.Statuses):
			entry.Verdict = VerdictPreflightRefused
		default:
			// No 2xx and not 4xx-only: none of the four
			// verdicts describes this group.
			continue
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
		return out[i].Method < out[j].Method
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictPreflightServedMultiIdentity:
		return 0
	case VerdictPreflightServed:
		return 1
	case VerdictOriginParamReflected:
		return 2
	default: // VerdictPreflightRefused
		return 3
	}
}

func only4xx(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status < 400 || status >= 500 {
			return false
		}
	}
	return true
}

// originReflected reports whether any origin/Origin
// parameter value visible in the query string or request
// body appears verbatim in the response body. Values are
// compared after query/form/JSON decoding, so a value
// reflected only in percent- or JSON-escaped form does
// not count. Empty and whitespace-only values never
// count: they appear in every body. The value itself is
// used only for this check and is never returned.
func originReflected(parsed *url.URL, ex models.Exchange) bool {
	if ex.ResponseBody == "" {
		return false
	}
	body := strings.NewReplacer(`\/`, "/", "&amp;", "&").Replace(ex.ResponseBody)
	body = decodeUnicodeEscapes(body)
	body = decodeNumericEntities(body)
	lowerBody := strings.ToLower(body)
	for _, value := range originValues(parsed, ex.RequestBody) {
		value = strings.TrimSpace(value)
		if !meaningfulOrigin(value) {
			continue
		}
		// The same origin echoed with a trailing slash
		// dropped, host case folded, or percent-encoded
		// for transport is still the value reflected.
		for _, variant := range reflectionVariants(value) {
			if reflectedWithBoundary(lowerBody, strings.ToLower(variant)) {
				return true
			}
		}
	}
	return false
}

// originValues collects the values of every origin/Origin
// parameter (key matched case-insensitively) in the query
// string and request body. The body is read as JSON when
// it parses as JSON (nested objects and arrays included,
// string values only) and as form-encoded otherwise.
func originValues(parsed *url.URL, requestBody string) []string {
	values := []string{}
	// ParseQuery returns the pairs it could parse even
	// when one pair is malformed; keep them.
	if query, _ := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); query != nil {
		for name, vals := range query {
			if isOriginParam(name) {
				values = append(values, vals...)
			}
		}
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(requestBody), "\ufeff"))
	if trimmed == "" {
		return values
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		// Token-stream walk, not Unmarshal: duplicate
		// keys keep every value instead of last-wins.
		if collectJSONStreamOriginValues(trimmed, &values) {
			return values
		}
	}
	if form, _ := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&")); form != nil {
		for name, vals := range form {
			if isOriginParam(name) {
				values = append(values, vals...)
			}
		}
	}
	return values
}

func collectJSONOriginValues(value any, key string, depth int, values *[]string) {
	if depth <= 0 {
		return
	}
	switch v := value.(type) {
	case map[string]any:
		for name, item := range v {
			if isOriginParam(key) && isOriginValueKey(name) {
				collectJSONOriginValues(item, "origin", depth-1, values)
			} else {
				collectJSONOriginValues(item, name, depth-1, values)
			}
		}
	case []any:
		for _, item := range v {
			collectJSONOriginValues(item, key, depth-1, values)
		}
	case string:
		if isOriginParam(key) {
			*values = append(*values, v)
		}
	}
}

// endpointTemplate renders scheme://host/path (or just the
// path for a relative URL) with numeric, UUID and 24-hex
// segments folded to {id}, so spellings of one endpoint
// group together. The query string, fragment and any
// userinfo are stripped, so an origin value carried in
// the query cannot land in an entry; scheme and host are
// lowercased and a trailing slash is dropped.
func endpointTemplate(parsed *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(strings.ReplaceAll(parsed.Path, "\\", "/"), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		seg = strings.ToLower(foldLookalikes(seg))
		switch {
		case len([]rune(seg)) > 128:
			segments = append(segments, "{redacted}")
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) ||
			strings.ContainsAny(seg, ":."):
			segments = append(segments, "{id}")
		case strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") &&
			containsSecretShape(seg[1:len(seg)-1]):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	path := "/" + strings.Join(segments, "/")
	if parsed.Host == "" {
		return path
	}
	return strings.ToLower(parsed.Scheme) + "://" +
		normaliseHost(parsed.Scheme, parsed.Host) + path
}

// normaliseHost lowercases the host and drops the
// scheme's default port (only that scheme's), including
// bracketed IPv6 spellings.
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(foldLookalikes(strings.TrimSpace(host)))
	hostname, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, port = h, p
	} else {
		hostname = strings.Trim(host, "[]")
	}
	hostname = strings.TrimSuffix(hostname, ".")
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.IsLoopback() {
			hostname = "localhost"
		} else {
			hostname = ip.String()
		}
	} else {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if len(label) > 63 || containsSecretShape(label) ||
				models.IsTokenPathSegment(label) {
				labels[i] = "{redacted}"
			}
		}
		hostname = strings.Join(labels, ".")
	}
	// Leading-zero ports canonicalise before the
	// default-port drop (:0443 is :443).
	port = strings.TrimLeft(port, "0")
	defaultPort := ""
	switch strings.ToLower(scheme) {
	case "http", "ws":
		defaultPort = "80"
	case "https", "wss":
		defaultPort = "443"
	}
	if port == "" || port == defaultPort {
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]"
		}
		return hostname
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]:" + port
	}
	return hostname + ":" + port
}

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

func isOriginParam(name string) bool {
	// Bracket carriers (data[origin], origin[]) judge
	// by the bracketed name as well as the whole name.
	candidates := []string{name}
	for {
		i := strings.Index(name, "[")
		j := strings.Index(name, "]")
		if i < 0 || j <= i {
			break
		}
		candidates = append(candidates, name[i+1:j])
		name = name[j+1:]
	}
	for _, cand := range candidates {
		norm := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return -1
		}, strings.ToLower(foldLookalikes(strings.TrimSpace(cand))))
		switch norm {
		case "origin", "origins", "originurl", "corsorigin",
			"corsorigins", "allowedorigin", "allowedorigins",
			"accesscontrolalloworigin", "httporigin", "xorigin":
			return true
		}
	}
	return false
}

// isOriginValueKey: keys carrying the URL inside an
// origin object ({"origin":{"url": ...}}).
func isOriginValueKey(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "url", "href", "value", "origin":
		return true
	}
	return false
}

// meaningfulOrigin: a value that could be an origin —
// scheme://host or a dotted host. Trivial values (a, /,
// true, en, 200) appear in every body.
func meaningfulOrigin(value string) bool {
	if len(value) < 4 {
		return false
	}
	if i := strings.Index(value, "://"); i >= 0 {
		host := value[i+3:]
		if j := strings.IndexAny(host, "/?#"); j >= 0 {
			host = host[:j]
		}
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		return strings.EqualFold(host, "localhost") ||
			strings.Contains(host, ".") || strings.HasPrefix(host, "[")
	}
	if strings.EqualFold(value, "localhost") ||
		strings.HasPrefix(strings.ToLower(value), "localhost:") {
		return true
	}
	return strings.Contains(value, ".") && !strings.ContainsAny(value, " \t")
}

func reflectedWithBoundary(body, value string) bool {
	for start := 0; ; {
		i := strings.Index(body[start:], value)
		if i < 0 {
			return false
		}
		i += start
		beforeOK := i == 0 || !isHostChar(body[i-1])
		after := i + len(value)
		afterOK := after >= len(body) || !isHostChar(body[after])
		if beforeOK && afterOK {
			return true
		}
		start = i + 1
	}
}

func isHostChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') || b == '-' || b == '.'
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

var unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// decodeUnicodeEscapes decodes \uXXXX escapes for ASCII
// characters so a JSON-escaped reflection still counts.
func decodeUnicodeEscapes(body string) string {
	if !strings.Contains(body, `\u`) {
		return body
	}
	return unicodeEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil || n >= 0x80 {
			return m
		}
		return string(rune(n))
	})
}

// normalizeLabel folds identity spellings: case,
// fullwidth/homoglyph lookalikes and format characters
// aggregate with the clean spelling; secret-shaped and
// email labels render as a distinct hashed placeholder
// so they never print and never merge with each other.
func normalizeLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	return displayLabel(fields[0])
}

// displayLabel is normalizeLabel's rendering half, also
// applied to hand-built entries in Detail.
func displayLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	if fields := strings.Fields(label); len(fields) > 0 {
		label = fields[0]
	} else {
		return ""
	}
	label = strings.ToLower(label)
	if containsSecretShape(label) || isEmailShaped(label) {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		sum := sha256.Sum256([]byte(label))
		return string(runes[:96]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func isEmailShaped(s string) bool {
	at := strings.LastIndex(s, "@")
	return at > 0 && strings.Contains(s[at:], ".")
}

// decodePercentHost percent-decodes plain host
// characters in the authority of a raw URL, as browsers
// do; Go's url.Parse rejects percent-encoded hosts
// outright, which would drop the exchange entirely.
func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
}

// --- 2026-12-19 hardening helpers ---

// foldLookalikes folds fullwidth ASCII and Cyrillic/
// Greek lookalike letters to the Latin letter they
// imitate and drops format/bidi characters, so a
// spelling variant aggregates with the plain form and
// cannot spoof a report line.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case isFormatRune(r):
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x034f || r == 0x061c ||
		r == 0x115f || r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		r == 0x180e || r == 0xfeff || r == 0xffa0:
		return true
	case r >= 0x200b && r <= 0x200f,
		r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064,
		r >= 0x2066 && r <= 0x206f,
		r >= 0xfe00 && r <= 0xfe0f,
		r >= 0xe0020 && r <= 0xe007f,
		r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'κ': 'k', 'ι': 'i', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
	'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}

var credentialPrefixes = []string{
	"sk-live-", "sk-proj-", "sk-", "ghp_", "gho_", "ghu_", "ghs_",
	"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
	"akia", "asia", "aiza", "bearer ", "basic ",
}

// containsSecretShape: credential prefixes count as
// substrings anywhere; each separator-delimited field
// is also judged token-shaped.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(foldLookalikes(s))
	for _, prefix := range credentialPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(lower, func(r rune) bool {
		return strings.ContainsRune(" \t/\\:|,;@{}()[]<>\"'", r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// normalizeMethod folds lookalike spellings of a method
// (fullwidth/homoglyph OPTIONS is OPTIONS), keeps token
// characters only (digits survive, so OPTIONS2 never
// poses as a preflight) and redacts secret-shaped or
// unbounded methods.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	cleaned := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, foldLookalikes(method))
	cleaned = strings.ToUpper(cleaned)
	if len(cleaned) > 32 {
		return "{redacted}"
	}
	return cleaned
}

func displayMethod(method string) string {
	if m := normalizeMethod(method); m != "" {
		return m
	}
	return "{redacted}"
}

// displayEndpoint scrubs a hand-built endpoint for
// Detail: query, fragment and userinfo drop, token
// segments and hosts fold. Analyze-built endpoints pass
// through unchanged.
func displayEndpoint(endpoint string) string {
	parsed, err := url.Parse(decodePercentHost(
		strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, endpoint)))
	if err != nil || (parsed.Host == "" && parsed.Path == "") {
		if containsSecretShape(endpoint) {
			return "{redacted}"
		}
		return foldLookalikes(endpoint)
	}
	return endpointTemplate(parsed)
}

// reflectionVariants: the value as sent, without a
// trailing slash, and percent-encoded for transport
// (upper- and lower-case hex).
func reflectionVariants(value string) []string {
	variants := []string{value}
	if trimmed := strings.TrimRight(value, "/"); trimmed != value && trimmed != "" {
		variants = append(variants, trimmed)
	}
	for _, base := range append([]string{}, variants...) {
		variants = append(variants,
			percentEncodeOrigin(base, true),
			percentEncodeOrigin(base, false))
	}
	return variants
}

func percentEncodeOrigin(value string, upper bool) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if strings.ContainsRune(":/?&#=+", rune(c)) {
			if upper {
				fmt.Fprintf(&b, "%%%02X", c)
			} else {
				fmt.Fprintf(&b, "%%%02x", c)
			}
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

var numericEntityRe = regexp.MustCompile(`&#(x[0-9a-fA-F]+|\d+);`)

// decodeNumericEntities decodes &#47; / &#x2f; style
// entities for ASCII so an entity-escaped reflection
// still counts.
func decodeNumericEntities(body string) string {
	if !strings.Contains(body, "&#") {
		return body
	}
	return numericEntityRe.ReplaceAllStringFunc(body, func(m string) string {
		inner := m[2 : len(m)-1]
		var n uint64
		var err error
		if strings.HasPrefix(inner, "x") {
			n, err = strconv.ParseUint(inner[1:], 16, 32)
		} else {
			n, err = strconv.ParseUint(inner, 10, 32)
		}
		if err != nil || n >= 0x80 {
			return m
		}
		return string(rune(n))
	})
}

// collectJSONStreamOriginValues walks a JSON document
// with the token decoder so duplicate keys keep every
// value. Returns false when the body is not one whole
// JSON document (caller falls back to form parsing).
func collectJSONStreamOriginValues(body string, values *[]string) bool {
	dec := json.NewDecoder(strings.NewReader(body))
	if !walkJSONValue(dec, "", 64, values) {
		return false
	}
	// Exactly one document: only whitespace may follow.
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return true
}

func walkJSONValue(dec *json.Decoder, key string, depth int, values *[]string) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			for dec.More() {
				nameTok, err := dec.Token()
				if err != nil {
					return false
				}
				name, _ := nameTok.(string)
				childKey := name
				if isOriginParam(key) && isOriginValueKey(name) {
					childKey = "origin"
				}
				if !walkJSONValue(dec, childKey, depth-1, values) {
					return false
				}
			}
			_, err := dec.Token() // closing }
			return err == nil
		case '[':
			for dec.More() {
				if !walkJSONValue(dec, key, depth-1, values) {
					return false
				}
			}
			_, err := dec.Token() // closing ]
			return err == nil
		}
		return false
	case string:
		if depth > 0 && isOriginParam(key) {
			*values = append(*values, t)
		}
		return true
	default: // number, bool, nil
		return true
	}
}
