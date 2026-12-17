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
	"encoding/json"
	"fmt"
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
	switch e.Verdict {
	case VerdictPreflightServedMultiIdentity:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to multiple identities (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so Access-Control-Allow-Origin/-Credentials are judged by header-policy, not here, and this may be a deliberate public CORS policy; confirm live with an Origin header before calling it exposure",
			e.Method, e.Endpoint, strings.Join(e.Identities, ", "), e.Hits, joinStatuses(e.Statuses))
	case VerdictPreflightServed:
		return fmt.Sprintf("%s %s: OPTIONS answered 2xx to a single identity (%s; %d hit(s), statuses %s) — preflight-shaped traffic only: headers are not judged by this module, so which origins are allowed cannot be told from the recording",
			e.Method, e.Endpoint, strings.Join(e.Identities, ", "), e.Hits, joinStatuses(e.Statuses))
	case VerdictOriginParamReflected:
		return fmt.Sprintf("%s %s: an origin parameter value from the query/body (value not recorded) appears verbatim in the response body (%d hit(s), identities %s, statuses %s) — body echo only: headers are not judged by this module, so this does not prove reflection in Access-Control-Allow-Origin; check the live response headers",
			e.Method, e.Endpoint, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictPreflightRefused:
		return fmt.Sprintf("%s %s: every recorded OPTIONS exchange was refused 4xx (%d hit(s), identities %s, statuses %s) — consistent with no CORS preflight handling on this route, though the unrecorded headers are what would prove it",
			e.Method, e.Endpoint, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s %s: preflight shape (%d hit(s), identities %s, statuses %s) could not be judged from the recording",
			e.Method, e.Endpoint, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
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
		if ex.Status >= 200 && ex.Status < 300 && label != "" {
			agg.servedTo[label] = true
		}
	}

	for _, ex := range exchanges {
		parsed, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil {
			continue
		}
		// Method token characters only: whitespace and
		// punctuation drop (no detail injection), but
		// digits survive so OPTIONS2 stays OPTIONS2 and
		// never poses as a preflight.
		method := strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return -1
		}, ex.Method)
		method = strings.ToUpper(method)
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
		case len(agg.servedTo) == 1:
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
	for _, value := range originValues(parsed, ex.RequestBody) {
		value = strings.TrimSpace(value)
		if !meaningfulOrigin(value) {
			continue
		}
		if reflectedWithBoundary(body, value) {
			return true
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
	trimmed := strings.TrimSpace(requestBody)
	if trimmed == "" {
		return values
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var decoded any
		if err := json.Unmarshal([]byte(trimmed), &decoded); err == nil {
			collectJSONOriginValues(decoded, "", 64, &values)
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
			collectJSONOriginValues(item, name, depth-1, values)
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
	for _, seg := range strings.Split(parsed.Path, "/") {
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
		seg = strings.ToLower(seg)
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) ||
			strings.ContainsAny(seg, ":.") {
			segments = append(segments, "{id}")
		} else {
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
	host = strings.ToLower(strings.TrimSpace(host))
	defaultPort := ""
	switch strings.ToLower(scheme) {
	case "http", "ws":
		defaultPort = "80"
	case "https", "wss":
		defaultPort = "443"
	}
	if defaultPort != "" {
		if strings.HasSuffix(host, "]:"+defaultPort) {
			host = host[:len(host)-len(defaultPort)-1]
		} else if i := strings.LastIndex(host, ":"); i >= 0 &&
			!strings.Contains(host[i:], "]") && host[i+1:] == defaultPort {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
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
	norm := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(strings.TrimSpace(name)))
	switch norm {
	case "origin", "originurl", "corsorigin", "allowedorigin":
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
		return host == "localhost" || strings.Contains(host, ".") ||
			strings.HasPrefix(host, "[")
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

// normalizeLabel folds identity padding: control and
// zero-width characters drop, first field wins, so a
// padded spelling aggregates with the clean one and can
// never inject a detail line.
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
