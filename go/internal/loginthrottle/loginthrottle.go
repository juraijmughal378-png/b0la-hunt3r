// Package loginthrottle is the login-throttling inventory
// over recorded traffic: did the recordings ever show the
// auth surface pushing back?
//
// Credential stuffing and password spraying are only cheap
// when the login endpoint answers unlimited failures at
// full speed. A throttled endpoint eventually answers 429,
// or a lockout-shaped refusal ("account locked", "too many
// attempts", "rate limit exceeded"). This package looks
// for exactly that shape in the recordings — and for its
// absence after enough failures that a throttle, if one
// existed, should plausibly have shown itself.
//
// An auth endpoint is a path carrying one of these exact
// segments, case-insensitive: login, signin or session, or
// the consecutive segment pairs auth/token and
// oauth/token. Substrings do not count (login-history,
// sessions), and neither do the pair halves alone (auth,
// oauth, token). Exchanges are grouped by method plus
// endpoint template (scheme://host/path, numeric and UUID
// path segments folded to {id}, query string and userinfo
// stripped; a relative recording templates to its path
// alone). Failed attempts are 401/403 responses, counted
// per identity and in total. A throttled response is a
// 429, or any response whose body contains "locked",
// "too many" or "rate limit", case-insensitive.
//
// Verdicts, loudest first:
//
//   - no_throttle_observed: at least FailureThreshold (8)
//     failures in total and zero throttled responses —
//     the signal worth checking live. It is a signal, not
//     a finding: the failures may be spread across
//     identities or time, throttling may key on something
//     the recording does not carry (source IP, CAPTCHA),
//     and the recording may simply stop before the
//     throttle trips.
//   - few_failures: 1–7 failures and no throttled
//     response — too few failures to judge whether a
//     throttle exists.
//   - inconclusive: no failures, no throttled response,
//     and not only 2xx (404, 400, 5xx, redirects, …) —
//     the recording cannot be judged.
//   - throttle_observed: at least one 429 or
//     lockout-shaped response was recorded, however many
//     failures surround it.
//   - login_served: only 2xx responses — the endpoint
//     served and no failure was recorded at all.
//
// Limit, stated plainly: models.Exchange records NO
// headers. There is no Retry-After, RateLimit-* or
// X-RateLimit-* header, no Set-Cookie and no source
// address in the recording, so this module cannot see a
// header-only throttle, cannot tell whether failures were
// consecutive or spread over days, and cannot tell one
// account being sprayed from many accounts failing once
// each beyond the per-identity counts it keeps. That is
// why the loud verdict is no_throttle_observed and not
// "unthrottled": confirmation needs a live probe, and the
// oracle — never this inventory — decides.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. The request body
// is never read — credentials live there. The response
// body is scanned only for the three lockout phrases and
// is never recorded; Detail is value-free.
package loginthrottle

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictNoThrottleObserved = "no_throttle_observed"
	VerdictFewFailures        = "few_failures"
	VerdictInconclusive       = "inconclusive"
	VerdictThrottleObserved   = "throttle_observed"
	VerdictLoginServed        = "login_served"
)

// FailureThreshold is the total failure count at which the
// absence of any throttled response becomes the
// no_throttle_observed signal: below it, a quiet endpoint
// may simply not have been pushed hard enough to trip.
const FailureThreshold = 8

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
)

// authSegments are the single path segments that mark an
// auth endpoint on their own.
var authSegments = map[string]bool{
	"login": true, "signin": true, "session": true,
	"sign-in": true, "log-in": true, "logon": true,
	"authenticate": true,
}

// authSegmentPairs are the consecutive segment pairs that
// mark an auth endpoint; neither half counts alone.
var authSegmentPairs = map[[2]string]bool{
	{"auth", "token"}:   true,
	{"oauth", "token"}:  true,
	{"oauth2", "token"}: true,
}

// lockoutPhrases are the response-body phrases that mark
// a lockout/rate-limit-shaped response, matched
// case-insensitively as substrings. The body itself is
// never recorded.
var lockoutPhrases = []string{
	"account locked", "locked out", "too many attempts",
	"too many requests", "rate limit", "rate-limit",
	"throttled", "slow down", "try again in",
	"maximum login attempts", "captcha required",
	"too-many-attempts", "too many failed",
}

// Entry is one method+endpoint-template inventory row: who
// hit it, how their attempts failed, whether any response
// was throttled, the statuses seen, and the verdict.
type Entry struct {
	Method     string // uppercased; "" when the recording carried none
	Endpoint   string // scheme://host/path template; no query, no userinfo
	Verdict    string // one of the Verdict* constants
	Identities []string
	// Failures counts 401/403 responses per identity.
	// Only identities with at least one failure appear;
	// the map is empty (never nil) when none failed.
	Failures map[string]int
	// Throttled counts 429 / lockout-shaped responses.
	Throttled int
	Hits      int   // recorded exchanges in the group
	Statuses  []int // distinct statuses seen, sorted
}

// TotalFailures is the group's failed-attempt count across
// every identity: the sum of the per-identity Failures.
func (e Entry) TotalFailures() int {
	total := 0
	for _, count := range e.Failures {
		total += count
	}
	return total
}

func (e Entry) subject() string {
	if e.Method == "" {
		return e.Endpoint
	}
	return e.Method + " " + e.Endpoint
}

// failureBreakdown renders the per-identity failure counts
// as "alice=5, bob=3", identity-sorted. Labels and counts
// only — never a credential or body value.
func (e Entry) failureBreakdown() string {
	identities := make([]string, 0, len(e.Failures))
	for identity := range e.Failures {
		identities = append(identities, identity)
	}
	sort.Strings(identities)
	parts := make([]string, 0, len(identities))
	for _, identity := range identities {
		parts = append(parts, fmt.Sprintf("%s=%d", identity, e.Failures[identity]))
	}
	return strings.Join(parts, ", ")
}

// Detail explains the entry in one sentence. It is
// value-free: identity labels, counts and statuses only,
// never a request/response body or credential.
func (e Entry) Detail() string {
	switch e.Verdict {
	case VerdictNoThrottleObserved:
		return fmt.Sprintf("%s: %d failed login attempt(s) (401/403; per identity %s) with no 429 or lockout-shaped response observed — signal only: failures may be spread across identities or time and headers are not judged by this module, so check throttling/lockout live; fix if confirmed: rate-limit and lock out repeated failures per account and source",
			e.subject(), e.TotalFailures(), e.failureBreakdown())
	case VerdictFewFailures:
		return fmt.Sprintf("%s: %d failed login attempt(s) (401/403; per identity %s) and no 429 or lockout-shaped response — below the %d-failure threshold, too few to judge whether throttling exists",
			e.subject(), e.TotalFailures(), e.failureBreakdown(), FailureThreshold)
	case VerdictThrottleObserved:
		return fmt.Sprintf("%s: %d throttled response(s) (429 or lockout-shaped body) among %d hit(s) with %d failed attempt(s) (401/403) — throttling/lockout was observed in the recordings",
			e.subject(), e.Throttled, e.Hits, e.TotalFailures())
	case VerdictLoginServed:
		return fmt.Sprintf("%s: served only 2xx (%s) to %s across %d hit(s) — no failed attempt recorded, so throttling cannot be judged",
			e.subject(), joinStatuses(e.Statuses), strings.Join(e.Identities, ", "), e.Hits)
	case VerdictInconclusive:
		return fmt.Sprintf("%s: no failed attempt (401/403), no throttled response and not only 2xx in the recordings (statuses %s) — cannot be judged from the recording alone",
			e.subject(), joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: login shape (statuses %s) could not be judged from the recording",
			e.subject(), joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories auth-endpoint throttling shape in
// the recordings, loudest verdict first, then method and
// endpoint order. Non-auth exchanges are ignored.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		onlyServed bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, ok := parseAuthExchange(ex)
		if !ok {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		method = strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || r == '-' {
				return r
			}
			return -1
		}, method)
		endpoint := endpointTemplate(parsed)
		key := method + "\x00" + endpoint
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry: Entry{
					Method:   method,
					Endpoint: endpoint,
					Failures: map[string]int{},
				},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				onlyServed: true,
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		label := strings.TrimSpace(ex.IdentityLabel)
		if label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
		if ex.Status < 200 || ex.Status >= 300 {
			agg.onlyServed = false
		}
		if isFailure(ex) && label != "" {
			agg.entry.Failures[label]++
		}
		if isThrottled(ex) {
			agg.entry.Throttled++
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case entry.Throttled > 0:
			entry.Verdict = VerdictThrottleObserved
		case entry.TotalFailures() >= FailureThreshold:
			entry.Verdict = VerdictNoThrottleObserved
		case entry.TotalFailures() > 0:
			entry.Verdict = VerdictFewFailures
		case agg.onlyServed:
			entry.Verdict = VerdictLoginServed
		default:
			entry.Verdict = VerdictInconclusive
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictNoThrottleObserved:
		return 0
	case VerdictFewFailures:
		return 1
	case VerdictInconclusive:
		return 2
	case VerdictThrottleObserved:
		return 3
	default: // VerdictLoginServed
		return 4
	}
}

// isThrottled reports whether a response is throttled: a
// 429 status, or a response body carrying a lockout
// phrase. The request body is never consulted.
func isFailure(ex models.Exchange) bool {
	if ex.Status == 401 || ex.Status == 403 {
		return true
	}
	if ex.Status == 400 {
		body := strings.ToLower(ex.ResponseBody)
		return strings.Contains(body, "invalid credentials") ||
			strings.Contains(body, "invalid username") ||
			strings.Contains(body, "incorrect password")
	}
	return false
}

func isThrottled(ex models.Exchange) bool {
	if ex.Status == 429 || models.HasHeader(ex.ResponseHeaders, "retry-after") {
		return true
	}
	if ex.Status >= 200 && ex.Status < 300 {
		return false
	}
	body := strings.ToLower(ex.ResponseBody)
	for _, phrase := range lockoutPhrases {
		if strings.Contains(body, phrase) {
			return true
		}
	}
	return false
}

// parseAuthExchange reports whether a recorded exchange
// hits an auth endpoint, returning its parsed URL. Only
// http(s) URLs and relative paths count; other schemes,
// malformed URLs and non-auth paths are ignored.
func parseAuthExchange(ex models.Exchange) (*url.URL, bool) {
	parsed, err := url.Parse(ex.URL)
	if err != nil {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "", "http", "https":
	default:
		return nil, false
	}
	if !pathIsAuth(parsed) {
		return nil, false
	}
	return parsed, true
}

// decodedSegments splits the escaped path into segments,
// percent-decoding each for comparison so an encoded
// spelling still matches, while the template keeps the
// escaped form.
func decodedSegments(parsed *url.URL) []string {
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
	return segments
}

// pathIsAuth reports whether the path carries an auth
// segment or an auth segment pair, case-insensitive and
// exact-segment only.
func pathIsAuth(parsed *url.URL) bool {
	segments := decodedSegments(parsed)
	for i, seg := range segments {
		lowered := authSegmentName(seg)
		if authSegments[lowered] {
			return true
		}
		if i+1 < len(segments) &&
			authSegmentPairs[[2]string{lowered, authSegmentName(segments[i+1])}] {
			return true
		}
	}
	return false
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id} and recognised auth
// segments lowercased, so spellings of one endpoint group
// together. The query string, fragment and any userinfo
// are stripped, so no credential value can land in an
// entry; scheme and host are lowercased and a trailing
// slash is dropped. A relative recording (no scheme/host)
// templates to its path alone.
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
		if seg == "oauth2" || seg == "v1" || seg == "v2" {
			segments = append(segments, seg)
		} else if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = normaliseHost(parsed.Host) + endpoint
		if parsed.Scheme != "" {
			endpoint = strings.ToLower(parsed.Scheme) + "://" + endpoint
		}
	}
	return endpoint
}

func authSegmentName(seg string) string {
	seg = strings.ToLower(seg)
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	if i := strings.LastIndex(seg, "."); i > 0 {
		seg = seg[:i]
	}
	return seg
}

func normaliseHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		if port := host[i+1:]; port == "80" || port == "443" {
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
