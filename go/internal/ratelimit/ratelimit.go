// Package ratelimit is the general rate-limit posture
// inventory over recorded traffic: beyond the login
// surface, did the recordings ever show a sensitive or
// expensive endpoint pushing back?
//
// Login throttling belongs to internal/loginthrottle
// (failed logins, lockout shapes) and recovery-token
// shapes to internal/recovery; this package deliberately
// excludes login/signin paths and looks at the rest of
// the surface where an unthrottled endpoint costs money,
// sends messages, or lets an attacker guess: OTP and
// verification, password reset, export/download, search,
// invites, coupons, uploads, AI generation/inference/
// chat/completion, SMS and email sending, resends, and
// token endpoints. OWASP API4:2023 (Unrestricted
// Resource Consumption) and API6:2023 (Unrestricted
// Access to Sensitive Business Flows) both reduce, in
// traffic, to the same question: is there any evidence a
// limit exists — a 429, a Retry-After, RateLimit-*
// headers a client can budget against, or a rate-limit
// shaped refusal body?
//
// An endpoint is sensitive/expensive when a path token
// matches the list in sensitiveTokens. Tokens come from
// splitting each percent-decoded path segment on
// non-alphanumerics and camelCase boundaries, lowercased,
// so /otp/verify, /send-email, /email/send and
// /sendEmail all match, while /research (contains
// "search"), /tokenizer and /chatter do not: substrings
// never count. Concatenated lowercase spellings
// (/sendemail, /passwordreset) are missed, stated
// plainly. Any path carrying a login or signin token is
// excluded outright — loginthrottle owns it, even when
// another sensitive token is also present.
//
// Throttle evidence is any of: a 429 status, a present
// Retry-After response header, a present RateLimit /
// RateLimit-* / X-RateLimit-* / X-Rate-Limit-* response
// header, or a response body carrying a "too many" /
// "rate limit" phrase (hyphen/underscore spellings
// included). Header values are never read: none of these
// headers is on the recorder's value allowlist
// (recorder/headers.go), so a recording carries presence
// only, and a foreign recording that smuggles a value
// has it ignored here too. Response bodies are scanned
// for the phrases and never recorded. The request body
// is never read.
//
// Verdicts, per (method, template, verdict) — several
// can coexist on one endpoint:
//
//   - ratelimit_no_evidence_many_hits (LOUD): at least
//     ServedThreshold (20) served 2xx hits, zero throttle
//     evidence of any kind, and response headers captured
//     on at least some hits, so the absence of
//     RateLimit/Retry-After headers is observed, not
//     assumed.
//   - ratelimit_429_without_retry_after (quiet): a 429
//     whose headers were captured but carried no
//     Retry-After/RateLimit guidance and no rate-limit
//     body phrase — clients cannot back off politely.
//   - ratelimit_headers_observed (quiet): a
//     Retry-After/RateLimit header was present on some
//     response — the posture is visible to clients.
//   - ratelimit_throttle_observed (quiet): a 429 with
//     retry guidance (header or body phrase), or a bare
//     429 whose headers were never captured, so guidance
//     is unjudgeable rather than absent.
//   - ratelimit_unjudgeable (quiet): at least 20 served
//     hits and no 429, but response headers were never
//     captured, so header posture cannot be judged.
//
// A body-phrase refusal without a 429 (say a 403 "too
// many requests") is throttle evidence — it suppresses
// the loud verdict — but earns no verdict of its own:
// the throttle was not observed as a 429 and no header
// posture was shown. Below 20 served hits with no
// evidence, nothing is emitted: too few hits to judge.
//
// Limits, stated plainly: recordings carry no
// timestamps, so a hit count is NOT a rate. Twenty
// served hits may span a month, a limit may key on
// source IP or a CAPTCHA the recording does not carry,
// and the recording may stop before a limit trips. The
// template is path-only (pageable convention), so the
// same path on two hosts collapses into one entry. A
// verdict is a pure, offline signal, never a finding:
// confirmation needs a live, authorised probe and the
// oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, Detail
// value-free.
package ratelimit

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictNoEvidenceManyHits   = "ratelimit_no_evidence_many_hits"
	Verdict429WithoutRetryAfter = "ratelimit_429_without_retry_after"
	VerdictHeadersObserved      = "ratelimit_headers_observed"
	VerdictThrottleObserved     = "ratelimit_throttle_observed"
	VerdictUnjudgeable          = "ratelimit_unjudgeable"
)

// ServedThreshold is the served-hit count at which the
// absence of any throttle evidence becomes the loud
// signal: below it, a quiet endpoint may simply not
// have been pushed hard enough to trip a limit. It is
// a count, not a rate — recordings have no timestamps.
const ServedThreshold = 20

// sensitiveTokens are the path tokens marking a
// sensitive or expensive endpoint. "send" covers both
// /email/send and /email-send. Common plurals are
// included (/exports is the canonical spelling);
// login/signin are deliberately absent — see
// excludedTokens.
var sensitiveTokens = map[string]bool{
	"otp": true, "verify": true, "reset": true,
	"forgot": true, "export": true, "exports": true,
	"download": true, "downloads": true, "search": true,
	"searches": true, "invite": true, "invites": true,
	"coupon": true, "coupons": true, "redeem": true,
	"upload": true, "uploads": true, "generate": true,
	"inference": true, "chat": true, "completion": true,
	"completions": true, "sms": true, "send": true,
	"resend": true, "token": true, "tokens": true,
}

// excludedTokens mark the login surface, owned by
// internal/loginthrottle. A path carrying one is
// excluded even if a sensitive token is also present.
var excludedTokens = map[string]bool{
	"login": true, "signin": true,
}

// bodyPhrases mark a rate-limit-shaped refusal body,
// matched case-insensitively as substrings. The body
// itself is never recorded.
var bodyPhrases = []string{
	"too many", "rate limit", "rate-limit",
	"rate_limited", "rate limited",
}

// Entry is one rate-limit posture signal for one
// (method, template) pair. Hits, Served, Throttled,
// Identities and Statuses describe the whole endpoint
// group, not only the exchanges behind this verdict, so
// coexisting verdicts on one endpoint stay comparable.
type Entry struct {
	Template   string
	Method     string // uppercased; "" when none recorded
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int // recorded exchanges in the group
	Served     int // 2xx responses
	Throttled  int // 429 responses
	Statuses   []int
}

func (e Entry) subject() string {
	if e.Method == "" {
		return e.Template
	}
	return e.Method + " " + e.Template
}

// Detail explains the entry in one sentence, value-free:
// counts, identity labels and statuses only — never a
// header value or body text.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), %d served 2xx, %d throttled 429, identities %s, statuses %s",
		e.Hits, e.Served, e.Throttled,
		strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictNoEvidenceManyHits:
		return fmt.Sprintf("%s: %s with zero throttle evidence (no 429, no Retry-After/RateLimit header, no rate-limit body) although response headers were captured — signal only: recordings carry no timestamps so hit count is not a rate, and a limit may key on source or CAPTCHA; check live; fix if confirmed: rate-limit per account and source and return 429 with Retry-After/RateLimit headers",
			e.subject(), seen)
	case Verdict429WithoutRetryAfter:
		return fmt.Sprintf("%s: %s; a 429 carried no Retry-After/RateLimit header and no rate-limit body phrase although headers were captured — clients cannot back off politely; fix: send Retry-After (and RateLimit-*) on every 429",
			e.subject(), seen)
	case VerdictHeadersObserved:
		return fmt.Sprintf("%s: %s; Retry-After/RateLimit response header present — rate-limit posture is visible to clients",
			e.subject(), seen)
	case VerdictThrottleObserved:
		return fmt.Sprintf("%s: %s; throttling was observed (429, with retry guidance or with headers not captured so guidance is unjudgeable)",
			e.subject(), seen)
	case VerdictUnjudgeable:
		return fmt.Sprintf("%s: %s with no 429, but response headers were never captured — header posture cannot be judged from this recording; re-record with header capture to judge",
			e.subject(), seen)
	}
	return fmt.Sprintf("%s: %s", e.subject(), seen)
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins), so the
// per-identity threshold cannot be dodged by padding and
// a label cannot inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// group accumulates one (method, template) endpoint.
type group struct {
	template, method string
	identities       map[string]bool
	statuses         map[int]bool
	hits, served     int
	servedByIdentity map[string]int
	maxServedOne     int // most served hits by one identity
	throttled        int // 429 responses
	headersCaptured  bool
	headerEvidence   bool // Retry-After/RateLimit present
	bodyEvidence     bool // rate-limit phrase in some body
	guided429        bool // 429 with header/body guidance
	unguided429      bool // 429, headers captured, no guidance
	bare429          bool // 429, headers not captured, no body guidance
}

// Analyze inventories rate-limit posture in exchanges,
// loud entries first, then template, method, verdict.
// Non-sensitive and login/signin exchanges are ignored.
func Analyze(exchanges []models.Exchange) []Entry {
	groups := map[string]*group{}
	for _, ex := range exchanges {
		parsed, ok := parseSensitive(ex)
		if !ok {
			continue
		}
		method := normalizeMethod(ex.Method)
		identity := normalizeLabel(ex.IdentityLabel)
		template := templateOf(parsed)
		key := method + "\x00" + template
		g, ok := groups[key]
		if !ok {
			g = &group{
				template: template, method: method,
				identities:       map[string]bool{},
				statuses:         map[int]bool{},
				servedByIdentity: map[string]int{},
			}
			groups[key] = g
		}
		g.hits++
		if identity != "" {
			g.identities[identity] = true
		}
		g.statuses[ex.Status] = true
		if ex.Status >= 200 && ex.Status <= 299 {
			g.served++
			g.servedByIdentity[identity]++
			if g.servedByIdentity[identity] > g.maxServedOne {
				g.maxServedOne = g.servedByIdentity[identity]
			}
		}
		captured := ex.ResponseHeaders != nil
		if captured {
			g.headersCaptured = true
		}
		header := hasRateHeader(ex.ResponseHeaders)
		if header {
			g.headerEvidence = true
		}
		body := hasBodyPhrase(ex.ResponseBody)
		if body {
			g.bodyEvidence = true
		}
		if ex.Status == 429 {
			g.throttled++
			switch {
			case header || body:
				g.guided429 = true
			case captured:
				g.unguided429 = true
			default:
				g.bare429 = true
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		base := Entry{
			Template:   g.template,
			Method:     g.method,
			Identities: sortedKeys(g.identities),
			Hits:       g.hits,
			Served:     g.served,
			Throttled:  g.throttled,
			Statuses:   sortedStatuses(g.statuses),
		}
		emit := func(verdict string, loud bool) {
			e := base
			e.Identities = append([]string{}, base.Identities...)
			e.Statuses = append([]int{}, base.Statuses...)
			e.Verdict = verdict
			e.Loud = loud
			out = append(out, e)
		}
		evidence := g.throttled > 0 || g.headerEvidence || g.bodyEvidence
		// Panel review 2026-12-12: the threshold is per
		// identity, not per template — twenty hits spread
		// across twenty accounts is normal use, twenty
		// served hits by one identity with no throttle
		// evidence is the abuse shape.
		if g.maxServedOne >= ServedThreshold && !evidence {
			if g.headersCaptured {
				emit(VerdictNoEvidenceManyHits, true)
			} else {
				emit(VerdictUnjudgeable, false)
			}
		}
		if g.unguided429 {
			emit(Verdict429WithoutRetryAfter, false)
		}
		if g.headerEvidence {
			emit(VerdictHeadersObserved, false)
		}
		if g.guided429 || g.bare429 {
			emit(VerdictThrottleObserved, false)
		}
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

// parseSensitive reports whether a recorded exchange
// hits a sensitive/expensive endpoint, returning its
// parsed URL. Only http(s) URLs and relative paths
// count; other schemes and malformed URLs are ignored.
// The query string never makes an endpoint sensitive:
// matching is by path token only.
func parseSensitive(ex models.Exchange) (*url.URL, bool) {
	parsed, err := url.Parse(ex.URL)
	if err != nil {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "", "http", "https":
	default:
		return nil, false
	}
	sensitive := false
	for _, seg := range decodedSegments(parsed) {
		for _, tok := range pathTokens(seg) {
			if excludedTokens[tok] {
				return nil, false
			}
			if sensitiveTokens[tok] {
				sensitive = true
			}
		}
	}
	if !sensitive {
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

// pathTokens splits one path segment into lowercase
// tokens on non-alphanumeric runs and camelCase
// boundaries (lower/digit followed by upper, and the
// tail of an acronym run: "OTPVerify" -> otp, verify).
func pathTokens(seg string) []string {
	tokens := []string{}
	start := -1
	flush := func(end int) {
		if start >= 0 {
			tokens = append(tokens, strings.ToLower(seg[start:end]))
			start = -1
		}
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !isAlnum(c) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := seg[i-1]
		if isUpper(c) && (isLower(prev) || isDigit(prev)) {
			flush(i)
			start = i
		} else if isUpper(c) && isUpper(prev) &&
			i+1 < len(seg) && isLower(seg[i+1]) {
			flush(i)
			start = i
		}
	}
	flush(len(seg))
	return tokens
}

func isAlnum(c byte) bool { return isLower(c) || isUpper(c) || isDigit(c) }
func isLower(c byte) bool { return 'a' <= c && c <= 'z' }
func isUpper(c byte) bool { return 'A' <= c && c <= 'Z' }
func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// hasRateHeader reports whether captured response
// headers carry a present Retry-After or RateLimit
// family header. Presence only: values are never read
// (they are not recorder-allowlisted, and a smuggled
// value in a foreign recording is ignored). Nil headers
// (not captured) and captured-empty both report false;
// the caller tracks captured-ness separately.
func hasRateHeader(headers []models.HeaderRecord) bool {
	for _, h := range headers {
		if !h.Present {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "retry-after" || name == "ratelimit" ||
			name == "x-ratelimit" || name == "x-rate-limit" ||
			strings.HasPrefix(name, "ratelimit-") ||
			strings.HasPrefix(name, "x-ratelimit-") ||
			strings.HasPrefix(name, "x-rate-limit-") {
			return true
		}
	}
	return false
}

// hasBodyPhrase reports whether a response body carries
// a rate-limit phrase. The body is scanned, never
// recorded.
func hasBodyPhrase(body string) bool {
	if body == "" {
		return false
	}
	// Bounded scan, sibling convention: a refusal phrase
	// past 256 KiB is not searched for.
	if len(body) > 256*1024 {
		body = body[:256*1024]
	}
	lower := strings.ToLower(body)
	for _, phrase := range bodyPhrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint. Segments carrying
// a sensitive token are lowercased so spellings of one
// endpoint (/OTP/Verify, /otp/verify) group together.
// Query, fragment, userinfo and host are dropped.
func templateOf(parsed *url.URL) string {
	decoded := decodedSegments(parsed)
	raw := decoded
	segments := make([]string, 0, len(raw))
	for i, seg := range raw {
		// Matrix parameters (;jsessionid=…) never print,
		// and control characters cannot inject lines.
		if j := strings.Index(seg, ";"); j >= 0 {
			seg = seg[:j]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		switch {
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg):
			segments = append(segments, "{id}")
		case segmentSensitive(decoded[i]):
			segments = append(segments, sensitiveTemplateSegment(decoded[i]))
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func segmentSensitive(seg string) bool {
	for _, tok := range pathTokens(seg) {
		if sensitiveTokens[tok] {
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

// sensitiveTemplateSegment renders a sensitive-token
// segment without leaking a secret riding in it:
// "login" stays "login", "reset-<secret>" folds to
// "reset-{redacted}", a bare secret-bearing segment
// folds whole.
func sensitiveTemplateSegment(seg string) string {
	lower := strings.ToLower(seg)
	for _, tok := range pathTokens(seg) {
		if !sensitiveTokens[tok] {
			continue
		}
		if lower == tok {
			return tok
		}
		for _, sep := range []string{"-", "_", "."} {
			if strings.HasPrefix(lower, tok+sep) {
				return tok + sep + "{redacted}"
			}
			if strings.HasSuffix(lower, sep+tok) {
				return "{redacted}" + sep + tok
			}
		}
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}
