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
//     or request body (JSON, form-encoded, XML,
//     multipart or YAML/TOML line-key) whose value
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
	// Cap and de-duplicate the lists and clamp the hit
	// count, so a hand-built entry cannot mint an
	// unbounded Detail line (2026-12-23 review;
	// cookieprefix already capped).
	identities := make([]string, 0, len(e.Identities))
	seen := map[string]bool{}
	for _, id := range e.Identities {
		if label := displayLabel(id); label != "" && !seen[label] {
			seen[label] = true
			identities = append(identities, label)
			if len(identities) == 64 {
				break
			}
		}
	}
	joined := strings.Join(identities, ", ")
	statuses := e.Statuses
	if len(statuses) > 64 {
		statuses = statuses[:64]
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	switch e.Verdict {
	case VerdictPreflightServedMultiIdentity:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to multiple identities (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so Access-Control-Allow-Origin/-Credentials are judged by header-policy, not here, and this may be a deliberate public CORS policy; confirm live with an Origin header before calling it exposure",
			method, endpoint, joined, hits, joinStatuses(statuses))
	case VerdictPreflightServed:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to a single identity (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so which origins are allowed cannot be told from the recording",
			method, endpoint, joined, hits, joinStatuses(statuses))
	case VerdictOriginParamReflected:
		return fmt.Sprintf("%s %s: an origin parameter value from the query/body (value not recorded) appears verbatim in the response body (%d hit(s), identities %s, statuses %s) — body echo only: headers are not judged by this module, so this does not prove reflection in Access-Control-Allow-Origin; check the live response headers",
			method, endpoint, hits, joined, joinStatuses(statuses))
	case VerdictPreflightRefused:
		return fmt.Sprintf("%s %s: every recorded OPTIONS exchange was refused 4xx (%d hit(s), identities %s, statuses %s) — consistent with no CORS preflight handling on this route, though the unrecorded headers are what would prove it",
			method, endpoint, hits, joined, joinStatuses(statuses))
	default:
		return fmt.Sprintf("%s %s: preflight shape (%d hit(s), identities %s, statuses %s) could not be judged from the recording",
			method, endpoint, hits, joined, joinStatuses(statuses))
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
		parsed, err := parseRecordedURL(ex.URL)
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
	body := perfReplacer1.Replace(ex.ResponseBody)
	body = decodeUnicodeEscapes(body)
	body = decodeHexEscapes(body)
	body = decodeNumericEntities(body)
	body = decodePercentEscapes(body)
	lowerBody := strings.ToLower(body)
	for _, rawValue := range originValues(parsed, ex.RequestBody) {
		// An origin value that arrives percent-encoded
		// (once in a body, twice in the query) and is
		// reflected decoded is the same reflection
		// (2026-12-29 lane AF second pass).
		candidates := []string{strings.TrimSpace(rawValue)}
		for i := 0; i < 2; i++ {
			decoded := decodePercentEscapes(candidates[len(candidates)-1])
			if decoded == candidates[len(candidates)-1] {
				break
			}
			candidates = append(candidates, decoded)
		}
		for _, value := range candidates {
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
		if strings.HasPrefix(trimmed, "{") {
			// A malformed JSON object is not a form
			// body; do not mine its text for pairs
			// (wave35).
			return values
		}
	}
	if strings.HasPrefix(trimmed, "<") {
		// An XML body carries the parameter as an
		// <origin> element or origin="…" attribute;
		// form-mining its text would invent pairs.
		values = append(values, xmlOriginValues(trimmed)...)
		return values
	}
	if strings.Contains(strings.ToLower(trimmed), "content-disposition:") {
		// A multipart form body: the origin field's
		// part value, not form pairs mined from the
		// boundary text.
		values = append(values, multipartOriginValues(trimmed)...)
		return values
	}
	if vals := lineKeyOriginValues(trimmed); len(vals) > 0 {
		// A YAML/TOML line-key body (origin: … or
		// origin = "…") is read by servers as the
		// same parameter; form-mining it invents
		// pairs and misses the value (2026-12-28b).
		return append(values, vals...)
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

// YAML needs whitespace after the colon (origin:https
// is one plain scalar, not a mapping) and TOML quotes
// its string values; an unquoted key=value line stays
// form-encoded, so form pairs are never stolen here.
var (
	yamlOriginRe = regexp.MustCompile(`(?m)^[ \t]*-?[ \t]*["']?([A-Za-z0-9_.\-]+)["']?[ \t]*:[ \t]+(.+?)[ \t]*\r?$`)
	tomlOriginRe = regexp.MustCompile(`(?m)^[ \t]*["']?([A-Za-z0-9_.\-]+)["']?[ \t]*=[ \t]*["']([^"']+)["']`)
)

func lineKeyOriginValues(body string) []string {
	var values []string
	for _, m := range yamlOriginRe.FindAllStringSubmatch(body, -1) {
		if !isOriginParam(m[1]) {
			continue
		}
		v := m[2]
		if i := strings.Index(v, " #"); i >= 0 {
			v = v[:i]
		}
		v = strings.Trim(strings.TrimSpace(v), `"'[],`)
		if v != "" {
			values = append(values, v)
		}
	}
	for _, m := range tomlOriginRe.FindAllStringSubmatch(body, -1) {
		if isOriginParam(m[1]) {
			values = append(values, m[2])
		}
	}
	return values
}

var (
	xmlElementRe = regexp.MustCompile(`(?is)<([^\s>/]+)(?:\s[^>]*)?>([^<]+)</[^\s>/]+\s*>`)
	xmlAttrRe    = regexp.MustCompile(`([^\s=/>]+)\s*=\s*(?:"([^"]+)"|'([^']+)')`)
	xmlCDATARe   = regexp.MustCompile(`(?is)<([^\s>/]+)(?:\s[^>]*)?>\s*<!\[CDATA\[(.*?)\]\]>\s*</[^\s>/]+\s*>`)
	// Comments and non-origin CDATA text are not markup a
	// server XML parser reads as elements/attributes, so
	// an origin spelling inside either must not mint a
	// reflected signal (lane AD 2026-12-30). Unterminated
	// forms strip to end of body, as a parser rejects or
	// truncates there too.
	xmlCommentRe    = regexp.MustCompile(`(?s)<!--.*?(?:-->|\z)`)
	xmlCDATAStripRe = regexp.MustCompile(`(?s)<!\[CDATA\[.*?(?:\]\]>|\z)`)
	multipartNameRe = regexp.MustCompile(`(?i)\bname\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s;]+))`)
)

// xmlOriginValues extracts origin element text and
// origin attribute values from an XML request body,
// entity-decoded (2026-12-23 review: JSON/form were the
// only body shapes read, so an XML-carried origin
// parameter reflected in the response was invisible).
func xmlOriginValues(body string) []string {
	var values []string
	unescape := func(s string) string {
		s = decodeNumericEntities(s)
		return perfReplacer2.Replace(s)
	}
	// Element/attribute names judge through isOriginParam
	// so a disguised spelling (small caps, separators)
	// counts like the query/JSON spellings (2026-12-26).
	originName := func(name string) bool {
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[i+1:]
		}
		return isOriginParam(name)
	}
	// Commented-out markup is not a parameter: strip
	// comments before any extraction (lane AD
	// 2026-12-30).
	body = xmlCommentRe.ReplaceAllString(body, "")
	// A CDATA section is element text a server reads
	// verbatim (no entity decoding inside it); the plain
	// element regex cannot see past the "<![" opener
	// (2026-12-28).
	for _, m := range xmlCDATARe.FindAllStringSubmatch(body, -1) {
		if originName(m[1]) {
			values = append(values, strings.TrimSpace(m[2]))
		}
	}
	// Remaining CDATA is literal text of some other
	// element; origin markup spelled inside it is not an
	// element/attribute either.
	body = xmlCDATAStripRe.ReplaceAllString(body, "")
	for _, m := range xmlElementRe.FindAllStringSubmatch(body, -1) {
		if originName(m[1]) {
			values = append(values, unescape(strings.TrimSpace(m[2])))
		}
	}
	for _, m := range xmlAttrRe.FindAllStringSubmatch(body, -1) {
		if !originName(m[1]) {
			continue
		}
		v := m[2]
		if v == "" {
			v = m[3]
		}
		values = append(values, unescape(v))
	}
	return values
}

// multipartOriginValues extracts the value of every
// origin-named part of a multipart/form-data body: the
// text after the part's blank line, up to the next
// boundary. File parts (filename=…) are not parameters.
func multipartOriginValues(body string) []string {
	var values []string
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	for i, line := range lines {
		lower := strings.ToLower(line)
		if !strings.HasPrefix(strings.TrimSpace(lower), "content-disposition:") ||
			strings.Contains(lower, "filename=") {
			continue
		}
		m := multipartNameRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1] + m[2] + m[3]
		if !isOriginParam(name) {
			continue
		}
		// Skip the part's remaining headers to the
		// blank line, then take lines to the boundary.
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) != "" {
			j++
		}
		var part []string
		for j++; j < len(lines); j++ {
			if strings.HasPrefix(lines[j], "--") {
				break
			}
			part = append(part, lines[j])
		}
		if v := strings.TrimSpace(strings.Join(part, "\n")); v != "" {
			values = append(values, v)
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
		case isEmailShaped(seg):
			segments = append(segments, "{redacted}")
		case containsSecretShape(seg) || credentialPrefixedValue(seg):
			segments = append(segments, "{redacted}")
		case isCredentialPairSegment(seg):
			// api_key=huntersecret must not print; the
			// digit-bearing spelling already folded as
			// an ID, the letters-only one did not
			// (wave35).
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
	if parsed.Scheme == "" {
		return "//" + normaliseHost(parsed.Scheme, parsed.Host) + path
	}
	return strings.ToLower(parsed.Scheme) + "://" +
		normaliseHost(parsed.Scheme, parsed.Host) + path
}

// normaliseHost lowercases the host and drops the
// scheme's default port (only that scheme's), including
// bracketed IPv6 spellings.
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(foldHostIDNA(strings.TrimSpace(host)))
	hostname, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, port = h, p
	} else {
		hostname = strings.Trim(host, "[]")
	}
	hostname = canonicalOriginHost(strings.TrimRight(hostname, "."))
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.IsLoopback() {
			hostname = "localhost"
		} else if ip4 := ip.To4(); ip4 != nil {
			hostname = ip4.String()
		} else {
			hostname = ip.String()
		}
	} else if ip, ok := parseBrowserIPv4(hostname); ok {
		// inet_aton spellings browsers accept (127.1,
		// 0x7f.0.0.1, 2130706433) canonicalise with the
		// plain form (wave35).
		if ip.IsLoopback() {
			hostname = "localhost"
		} else {
			hostname = ip.String()
		}
	} else {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if len(label) > 63 || containsSecretShape(label) ||
				credentialPrefixedValue(label) ||
				models.IsTokenPathSegment(label) {
				labels[i] = "{redacted}"
			}
		}
		hostname = strings.Join(labels, ".")
	}
	// Leading-zero ports canonicalise before the
	// default-port drop (:0443 is :443), but port 0 is
	// not the default port and stays distinct (wave35).
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		port = trimmed
	} else if port != "" {
		port = "0"
	}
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

// isCredentialPairSegment reports whether a segment is a
// credential name=value / name:value pair whose value
// must not print; the name judges separator-insensitively
// (api_key, access-token, client_secret) (wave35).
func isCredentialPairSegment(seg string) bool {
	i := strings.IndexAny(seg, ":=")
	if i <= 0 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(seg[:i]))
	switch name {
	case "user", "username", "password", "passwd", "pwd",
		"pass", "passphrase", "root", "token", "secret",
		"auth", "authtoken", "session", "sessionid", "sid",
		"apikey", "accesstoken", "refreshtoken",
		"clientsecret", "privatekey", "credential",
		"credentials", "key", "jwt", "bearer", "cookie",
		"otp", "pin":
		return true
	}
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return true
		}
	}
	// CamelCase *key compounds (sessionKey=…,
	// encryptionKey=…) printed verbatim before: the
	// exact-name list never matched them and a
	// letters-only value was not token-shaped
	// (2026-12-23 review).
	if strings.HasSuffix(name, "key") && len(name) > 3 {
		switch name {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

// isUserPasswordPair reports whether s is a generic
// user:password / user=password pair whose value half
// must not print merely because the user half is not a
// known credential name (alice:huntersecret,
// alice=hunter-secret). Short route pairs (en:us,
// monkey=banana, lang=english) and digit-led pairs
// stay route structure (2026-12-28b, cookieprefix
// wave-G parity extended to the equals spelling).
func isUserPasswordPair(s string) bool {
	i := strings.IndexAny(s, ":=")
	if i <= 0 {
		return false
	}
	left, right := s[:i], s[i+1:]
	if numericRe.MatchString(left) {
		return false
	}
	for _, r := range left {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	alnum, digit := 0, false
	for _, r := range right {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}

// parseBrowserIPv4 parses the inet_aton IPv4 spellings
// browsers accept in a host (1-4 parts, decimal, octal
// with a leading zero, or hex with 0x; the last part
// fills the remaining bytes). Ordinary hostnames and
// out-of-range parts do not parse (wave35).
func parseBrowserIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base = 8
		}
		if digits == "" {
			return nil, false
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	for _, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil, false
		}
	}
	last := vals[len(vals)-1]
	if last >= uint64(1)<<(8*(5-len(vals))) {
		return nil, false
	}
	ip := make(net.IP, 4)
	for i, v := range vals[:len(vals)-1] {
		ip[i] = byte(v)
	}
	for i := 3; i >= len(vals)-1; i-- {
		ip[i] = byte(last)
		last >>= 8
	}
	return ip, true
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
			"accesscontrolalloworigin", "httporigin", "xorigin",
			// Wave7 spellings.
			"returnorigin", "returnorigins", "hostorigin",
			"requestorigin", "clientorigin", "sourceorigin",
			"originhost", "origindomain", "originuri",
			"originsite":
			return true
		}
		// Wave35: any *origin / origin* compound counts
		// (callback_origin, trusted-origin,
		// origin_whitelist), except original/originator,
		// which are different words.
		if strings.HasSuffix(norm, "origin") ||
			strings.HasSuffix(norm, "origins") ||
			(strings.HasPrefix(norm, "origin") &&
				!strings.HasPrefix(norm, "original") &&
				!strings.HasPrefix(norm, "originator")) {
			return true
		}
	}
	return false
}

// isOriginValueKey: keys carrying the URL inside an
// origin object ({"origin":{"url": ...}}).
func isOriginValueKey(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "url", "href", "value", "origin", "host", "domain", "uri", "site":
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
		// A single-label host is still an origin
		// (https://intranet, https://api): requiring a
		// dot hid reflected intranet origins
		// (2026-12-23 review). The scheme:// shape is
		// what keeps trivial values out.
		return host != "" &&
			!strings.ContainsAny(host, " \t\"'<>")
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
		if !afterOK && body[after] == '.' &&
			(after+1 >= len(body) || !isHostChar(body[after+1])) {
			// A trailing root dot (or sentence period)
			// after the reflected host is the same
			// origin; a dot followed by more host
			// characters is a different, longer host
			// and stays excluded (2026-12-23 review).
			afterOK = true
		}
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
var hexEscapeRe = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)

// decodeHexEscapes decodes \x2f style JS escapes for
// ASCII so an escape-reflected origin still counts
// (wave35).
func decodeHexEscapes(body string) string {
	if !strings.Contains(body, `\x`) {
		return body
	}
	return hexEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil || n >= 0x80 {
			return m
		}
		return string(rune(n))
	})
}

// decodePercentEscapes percent-decodes ASCII escapes in
// the response body, so https://evil%2eexample.test is
// the reflection it renders as (wave35). Invalid or
// non-ASCII escapes stay verbatim.
func decodePercentEscapes(body string) string {
	if !strings.Contains(body, "%") {
		return body
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '%' && i+2 < len(body) {
			if n, err := strconv.ParseUint(body[i+1:i+3], 16, 8); err == nil && n < 0x80 {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(body[i])
	}
	return b.String()
}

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
	// The whole label judges, not its first word:
	// "alice smith" and "alice jones" are two identities,
	// and merging them hid a multi-identity preflight
	// (wave35).
	return displayLabel(label)
}

// displayLabel is normalizeLabel's rendering half, also
// applied to hand-built entries in Detail.
func displayLabel(label string) string {
	// A control byte ends the label: "alice\nFAKE" is
	// padding/injection around alice, not a second word
	// of a name (wave42). Space-separated words stay.
	label = strings.TrimLeft(label, " \t\r\n")
	if i := strings.IndexFunc(label, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}); i >= 0 {
		label = label[:i]
	}
	// Commas/semicolons would let one label forge a
	// multi-identity list in Detail (wave35).
	label = perfReplacer3.Replace(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	if fields := strings.Fields(label); len(fields) > 0 {
		label = strings.Join(fields, " ")
	} else {
		return ""
	}
	label = strings.ToLower(label)
	credentialPrefixed := false
	for _, field := range strings.Fields(label) {
		if credentialPrefixedValue(field) || isUserPasswordPair(field) {
			credentialPrefixed = true
		}
	}
	if containsSecretShape(label) || isEmailShaped(label) || credentialPrefixed {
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
	// No dot required after the @: alice@intranet is
	// still address-shaped and printed as an identity
	// and endpoint segment before (2026-12-23 review).
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1
}

// parseRecordedURL parses a recorded URL the way a
// browser reads it: ASCII tab/CR/LF vanish anywhere,
// backslashes before the query/fragment are path
// separators (a backslash-spelled https URL is the
// https endpoint, not an opaque path), and
// percent-encoded plain host characters decode
// (wave35).
func parseRecordedURL(raw string) (*url.URL, error) {
	// WHATWG trims leading/trailing C0-or-space before
	// parsing; without it a padded recorded URL failed
	// to parse and the exchange vanished from the
	// inventory entirely (2026-12-23 review).
	raw = strings.TrimFunc(raw, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	})
	raw = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	head, tail := raw, ""
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		head, tail = raw[:i], raw[i:]
	}
	return url.Parse(decodePercentHost(
		strings.ReplaceAll(head, `\`, "/") + tail))
}

// decodePercentHost percent-decodes plain host
// characters in the authority of a raw URL, as browsers
// do; Go's url.Parse rejects percent-encoded hosts
// outright, which would drop the exchange entirely.
// Scheme-relative // authorities count too (wave35).
func decodePercentHost(raw string) string {
	start := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		start = i + 3
	} else if strings.HasPrefix(raw, "//") {
		start = 2
	} else {
		return raw
	}
	rest := raw[start:]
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
	// WriteByte, not string(byte): the latter re-encodes
	// bytes >= 0x80 as runes and mangles a multibyte host
	// (unicode-dot spellings) even with no % present
	// (wave35).
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j])
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:start] + authority[:at+1] + decoded.String() + rest[end:]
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
		case r == 0x3002 || r == 0xff61:
			// Unicode full stops are host dots to a
			// browser (wave35).
			return '.'
		case r == 0x3000:
			return ' '
		case isFormatRune(r):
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
	if folded, ok := foldExtraDisguise(r); ok {
		return folded, true
	}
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
	"whsec_", "rk_live_", "sk_live_", "npm_", "hf_",
	"pypi-", "xoxe-", "xoxr-", "xoxs-", "ghp-", "gho-",
}

// containsSecretShape: credential prefixes count as
// substrings anywhere; each separator-delimited field
// is also judged token-shaped.
func containsSecretShape(s string) bool {
	if isCredentialPairSegment(s) || isUserPasswordPair(s) {
		return true
	}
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
// (fullwidth/homoglyph OPTIONS is OPTIONS) and redacts
// secret-shaped or unbounded methods. Surrounding
// whitespace/control bytes trim, but punctuation or
// space inside the name is not silently deleted:
// "OPT IONS" and "O.P.T.I.O.N.S" are not OPTIONS and
// must not pose as a preflight (wave35). Digits survive,
// so OPTIONS2 never poses either.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	cleaned := strings.Trim(foldLookalikes(method), " \t\r\n\x00")
	for _, r := range cleaned {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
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
	parsed, err := parseRecordedURL(
		strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, endpoint))
	if err != nil || (parsed.Host == "" && parsed.Path == "") {
		if containsSecretShape(endpoint) {
			return "{redacted}"
		}
		return foldLookalikes(endpoint)
	}
	return endpointTemplate(parsed)
}

// reflectionVariants: the value as sent, without a
// trailing slash, with its authority folded (default
// port / trailing dot / userinfo dropped), every
// composition of those, and percent-encoded for
// transport (upper- and lower-case hex). Compositions
// matter: https://evil.example.test:443/ echoed as
// https://evil.example.test needs both folds at once
// (wave35).
func reflectionVariants(value string) []string {
	seen := map[string]bool{value: true}
	variants := []string{value}
	// The scheme-relative echo of an absolute origin
	// (https://evil.example sent, //evil.example echoed)
	// is the same reflection with the scheme dropped
	// (2026-12-29 lane K).
	if i := strings.Index(value, "://"); i > 0 {
		rel := "//" + value[i+3:]
		if !seen[rel] {
			seen[rel] = true
			variants = append(variants, rel)
		}
	}
	for i := 0; i < len(variants); i++ {
		for _, next := range []string{
			strings.TrimRight(variants[i], "/"),
			foldOriginAuthority(variants[i]),
		} {
			if next != "" && !seen[next] {
				seen[next] = true
				variants = append(variants, next)
			}
		}
	}
	for _, base := range append([]string{}, variants...) {
		for _, next := range []string{
			percentEncodeOrigin(base, true),
			percentEncodeOrigin(base, false),
		} {
			if !seen[next] {
				seen[next] = true
				variants = append(variants, next)
			}
		}
	}
	return variants
}

// foldOriginAuthority drops userinfo, a default port
// (:443 https, :80 http, either for a bare or
// scheme-relative host, leading zeros included) and
// host trailing dots from an origin value, and
// canonicalises a kept port's leading zeros. Values
// with no recognisable authority return unchanged
// (wave35).
func foldOriginAuthority(value string) string {
	prefix, scheme, rest := "", "", value
	if i := strings.Index(value, "://"); i >= 0 {
		prefix, scheme, rest = value[:i+3], strings.ToLower(value[:i]), value[i+3:]
	} else if strings.HasPrefix(value, "//") {
		prefix, rest = "//", value[2:]
	}
	authority, tail := rest, ""
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authority, tail = rest[:j], rest[j:]
	}
	hostport := authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		hostport = authority[at+1:]
	}
	host, port := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		if j := strings.Index(hostport, "]"); j >= 0 {
			host = hostport[:j+1]
			if rest := hostport[j+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			} else if rest != "" {
				return value
			}
		}
	} else if j := strings.LastIndex(hostport, ":"); j >= 0 {
		if candidate := hostport[j+1:]; candidate != "" &&
			strings.Trim(candidate, "0123456789") == "" {
			host, port = hostport[:j], candidate
		}
	}
	// Ideographic/fullwidth/halfwidth dots are label
	// separators under UTS46 (2026-12-29 lane AX third
	// pass), so the folded authority spells plain dots.
	host = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").
		Replace(host)
	host = strings.TrimRight(host, ".")
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil {
			return value
		}
		switch {
		case (scheme == "https" || scheme == "wss") && n == 443,
			(scheme == "http" || scheme == "ws") && n == 80,
			scheme == "" && (n == 80 || n == 443):
			port = ""
		default:
			port = strconv.Itoa(n)
		}
	}
	folded := prefix + host
	if port != "" {
		folded += ":" + port
	}
	return folded + tail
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

// The trailing semicolon is optional: browsers decode
// &#47&#47 in text as // even though it is a parse
// error, so that spelling is still a reflection
// (2026-12-23 review).
var numericEntityRe = regexp.MustCompile(`&#([xX][0-9a-fA-F]+|\d+);?`)

// decodeNumericEntities decodes &#47; / &#x2f; style
// entities for ASCII so an entity-escaped reflection
// still counts.
func decodeNumericEntities(body string) string {
	if !strings.Contains(body, "&#") {
		return body
	}
	return numericEntityRe.ReplaceAllStringFunc(body, func(m string) string {
		inner := strings.TrimSuffix(m[2:], ";")
		var n uint64
		var err error
		if strings.HasPrefix(inner, "x") || strings.HasPrefix(inner, "X") {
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
	// Collect aside first: a malformed document keeps no
	// partial values (wave35).
	var collected []string
	if !walkJSONValue(dec, "", 64, &collected) {
		return false
	}
	// Exactly one document: only whitespace may follow.
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	*values = append(*values, collected...)
	return true
}

func walkJSONValue(dec *json.Decoder, key string, depth int, values *[]string) bool {
	if depth <= 0 {
		// Wave7: nesting past the bound is not walked
		// (unbounded recursion on a hostile body).
		// Wave35: the deep subtree is skipped
		// iteratively, so a later sibling origin is
		// still collected instead of the whole
		// document failing.
		return skipJSONValue(dec)
	}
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

// skipJSONValue consumes one JSON value from the token
// stream iteratively, balancing delimiters, so a subtree
// past the walk depth bound is skipped without recursion
// and without failing the document (wave35).
func skipJSONValue(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true // string, number, bool, nil
	}
	if delim != '{' && delim != '[' {
		return false
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return true
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer(`\/`, "/", "&amp;", "&",
	"&colon;", ":", "&sol;", "/", "&period;", ".")
var perfReplacer2 = strings.NewReplacer("&lt;", "<", "&gt;", ">",
	"&quot;", `"`, "&apos;", "'", "&amp;", "&")
var perfReplacer3 = strings.NewReplacer(",", " ", ";", " ")
