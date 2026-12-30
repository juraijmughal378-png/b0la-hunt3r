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
// Verdicts, per (method, origin, template, verdict) —
// several can coexist on one endpoint:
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
// trips. The template is path-only (pageable convention);
// grouping and Entry.Origin carry the scheme://host, so
// the same path on two hosts never pools its hits,
// throttle evidence or header-capture (2026-12-30). A
// verdict is a pure, offline signal, never a finding:
// confirmation needs a live, authorised probe and the
// oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, Detail
// value-free.
package ratelimit

import (
	"crypto/sha256"
	"fmt"
	"html"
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
	"totp": true, "mfa": true, "passcode": true,
	"verification": true, "verifications": true,
	// 2FA and password-change surfaces are guessable
	// like otp/mfa/reset (2026-12-28).
	"2fa": true, "password": true,
	// Expensive AI operations (2026-12-29c).
	"embedding": true, "embeddings": true,
	"transcription": true, "transcribe": true,
	"translate": true, "translation": true,
	"summarize": true, "summarise": true,
}

// excludedTokens mark the login surface, owned by
// internal/loginthrottle. A path carrying one is
// excluded even if a sensitive token is also present.
var excludedTokens = map[string]bool{
	"login": true, "signin": true,
	"logon": true, "signon": true,
}

// bodyPhrases mark a rate-limit-shaped refusal body,
// matched case-insensitively as substrings. The body
// itself is never recorded.
var bodyPhrases = []string{
	"too many",
	"rate limit", "rate-limit",
	"rate_limited", "rate limited",
	// Sibling lockout wordings (2026-12-28 wave AN).
	"throttled", "quota exceeded",
	// Sibling throttle wordings (2026-12-29b).
	"throttling", "too frequent", "rate exceeded",
}

// Entry is one rate-limit posture signal for one
// (method, origin, template) endpoint. Hits, Served, Throttled,
// Identities and Statuses describe the whole endpoint
// group, not only the exchanges behind this verdict, so
// coexisting verdicts on one endpoint stay comparable.
type Entry struct {
	// Origin is the normalised scheme://host the hits
	// were recorded on ("" for a relative recording);
	// Template stays path-only.
	Origin     string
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
	// Scrubbed at render too, so a hand-built entry
	// cannot print a credential recorded as its method
	// or riding in its template.
	method := normalizeMethod(e.Method)
	template := scrubTemplate(e.Template)
	if origin := scrubOrigin(e.Origin); origin != "" {
		template = origin + template
	}
	if method == "" {
		return template
	}
	return method + " " + template
}

// scrubTemplate renders a template segment by segment
// through the same hygiene templateOf applies, so
// hand-built entries cannot leak either. Ordinary
// templates render unchanged.
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, part := range parts {
		parts[i] = scrubSegment(part)
	}
	return strings.Join(parts, "/")
}

// scrubSegment folds one template segment: matrix
// parameters dropped, format characters stripped,
// credential pairs and oversized segments redacted,
// token shapes folded by the shared models rule.
func scrubSegment(seg string) string {
	if j := strings.Index(seg, ";"); j >= 0 {
		seg = seg[:j]
	}
	seg = foldLookalikes(seg)
	seg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, seg)
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	if name, ok := credentialPairName(seg); ok {
		return name + "={redacted}"
	}
	return models.FoldPathSegment(seg)
}

// credentialPairName reports the name half of a
// credential name=value / name:value segment
// ("password=…", "user:…"), whose value must never
// print. Plain word pairs stay structure.
func credentialPairName(seg string) (string, bool) {
	for _, sep := range []string{"=", ":"} {
		i := strings.Index(seg, sep)
		if i <= 0 {
			continue
		}
		name := strings.ToLower(seg[:i])
		// Separator spellings of one carrier name are the
		// same name: asp.net_sessionid, connect.sid and
		// auth_token carry session values exactly like
		// sessionid does (2026-12-23).
		norm := perfReplacer1.
			Replace(name)
		switch norm {
		case "password", "passwd", "pwd", "secret", "token",
			"apikey", "auth", "session", "sessionid", "sid",
			"jsessionid", "phpsessid", "aspnetsessionid",
			"connectsid", "authtoken", "accesstoken",
			"refreshtoken", "bearer", "jwt", "otp",
			"passcode", "clientsecret",
			"cookie", "credential", "credentials",
			"privatekey",
			"user", "username", "root":
			return name, true
		}
	}
	return "", false
}

// Detail explains the entry in one sentence, value-free:
// counts, identity labels and statuses only — never a
// header value or body text.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), %d served 2xx, %d throttled 429, identities %s, statuses %s",
		clampCount(e.Hits), clampCount(e.Served), clampCount(e.Throttled),
		strings.Join(displayLabels(e.Identities), ", "), joinStatuses(e.Statuses))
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

// normalizeLabel folds padded/lookalike spellings of
// one identity together (first field wins), so the
// per-identity threshold cannot be dodged by padding,
// fullwidth/homoglyph letters or format characters,
// and renders secret-shaped, email-shaped or oversized
// labels redacted so a credential recorded as a label
// never prints. Case stays significant (documented):
// "alice" and "Alice" are distinct identities, but
// lookalike spellings of each aggregate.
func normalizeLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return displayLabel(fields[0])
	}
	return ""
}

// displayLabel renders one identity label safe to
// print: secret/email-shaped labels redact whole with
// a short hash suffix so distinct labels stay distinct
// records, oversized labels cap with the same suffix,
// ordinary labels pass through. Already-redacted
// labels pass through unchanged.
func displayLabel(label string) string {
	if label == "" || strings.HasPrefix(label, "{redacted}") {
		return label
	}
	if containsSecretShape(label) || isEmailShaped(label) ||
		strings.ContainsAny(label, ",;") {
		return "{redacted}~" + labelHash(label)
	}
	if runes := []rune(label); len(runes) > 128 {
		return string(runes[:128]) + "~" + labelHash(label)
	}
	return label
}

func displayLabels(labels []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, label := range labels {
		display := displayLabel(foldLookalikes(label))
		if display == "" || seen[display] {
			continue
		}
		seen[display] = true
		out = append(out, display)
	}
	return out
}

func clampCount(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func labelHash(label string) string {
	sum := sha256.Sum256([]byte(label))
	return fmt.Sprintf("%x", sum[:4])
}

func isEmailShaped(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1 &&
		strings.Contains(s[at+1:], ".") &&
		!strings.ContainsAny(s, " \t")
}

// secretPrefixes are credential shapes that must never
// print wherever they ride (identity label, recorded
// method). Specific prefixes count glued anywhere;
// bare "sk-" counts only at a field start so ordinary
// words ("task-force") stay readable.
var secretPrefixes = []string{
	"sk-live-", "sk_live_", "sk-proj-", "ghp_", "gho_", "github_pat_",
	"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
	"dop_v1_", "npm_", "pypi-", "shpat_", "-----begin",
	"whsec_", "rk_live_", "hf_", "ghu_", "ghs_", "ghr_",
}

func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(lower, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' ||
			r == ',' || r == ';' || unicode.IsSpace(r)
	}) {
		if strings.HasPrefix(field, "sk-") && len(field) > 8 {
			return true
		}
		if (strings.HasPrefix(field, "akia") ||
			strings.HasPrefix(field, "asia") ||
			strings.HasPrefix(field, "aiza")) && len(field) >= 16 {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// foldLookalikes maps fullwidth ASCII and Cyrillic/
// Greek lookalike letters to the Latin letter they
// imitate and drops format/bidi/variation characters,
// so a lookalike spelling aggregates with the plain
// one instead of splitting below a threshold or
// riding into a report. Legitimately non-Latin names
// partially fold — the sibling-module tradeoff.
func foldLookalikes(s string) string {
	changed := false
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			r -= 0xfee0
			changed = true
		case r == 0x3000:
			r = ' '
			changed = true
		case isFormatRune(r):
			changed = true
			continue
		default:
			if mapped, ok := confusableLatin[r]; ok {
				r = mapped
				changed = true
			} else if mapped, ok := foldExtraLetter(r); ok {
				r = mapped
				changed = true
			}
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

func isFormatRune(r rune) bool {
	return r == 0x00ad || r == 0x061c || r == 0x180e ||
		(r >= 0x200b && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2060 && r <= 0x2064) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0xfeff || (r >= 0xfe00 && r <= 0xfe0f) ||
		(r >= 0xe0000 && r <= 0xe007f)
}

var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u043a': 'k', '\u0455': 's',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
	'\u03ba': 'k', '\u03bd': 'v', '\u03c9': 'w',
}

// normalizeMethod upper-cases a method, folds
// lookalike spellings and drops whitespace/control
// characters inside it, so spellings of one verb
// group together. A credential recorded as the
// method, an oversized method, or one carrying
// characters no method carries renders "{redacted}"
// instead of printing.
func normalizeMethod(method string) string {
	folded := foldLookalikes(method)
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, folded)
	cleaned = strings.ToUpper(cleaned)
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(folded) || len(cleaned) > 16 {
		return "{redacted}"
	}
	for _, r := range cleaned {
		if !(('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') || r == '-') {
			return "{redacted}"
		}
	}
	return cleaned
}

func joinStatuses(statuses []int) string {
	seen := map[int]bool{}
	parts := []string{}
	for _, s := range statuses {
		if s < 100 || s > 999 || seen[s] {
			continue
		}
		seen[s] = true
		parts = append(parts, strconv.Itoa(s))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// group accumulates one (method, origin, template) endpoint.
type group struct {
	origin           string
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
// loud entries first, then template, method, origin, verdict.
// Non-sensitive and login/signin exchanges are ignored.
func Analyze(exchanges []models.Exchange) []Entry {
	groups := map[string]*group{}
	for _, ex := range exchanges {
		parsed, ok := parseSensitive(ex)
		if !ok {
			continue
		}
		method := effectiveMethod(ex, parsed)
		identity := normalizeLabel(ex.IdentityLabel)
		template := templateOf(parsed)
		origin := originOf(parsed)
		key := method + "\x00" + origin + "\x00" + template
		g, ok := groups[key]
		if !ok {
			g = &group{
				origin:   origin,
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
			Origin:     g.origin,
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
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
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
	parsed, err := url.Parse(decodePercentHost(ex.URL))
	if err != nil {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "", "http", "https":
	default:
		return nil, false
	}
	sensitive := false
	prev := ""
	for _, seg := range decodedSegments(parsed) {
		for _, tok := range pathTokens(seg) {
			// sign-in / log-in spellings are the login
			// surface too, tokenised as two tokens.
			if excludedTokens[tok] ||
				(tok == "in" && (prev == "sign" || prev == "log")) {
				return nil, false
			}
			if sensitiveTokens[tok] {
				sensitive = true
			}
			prev = tok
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
// escaped form. Backslash is a separator too (the
// /api\\otp spelling is the same endpoint), and dot
// segments resolve lexically so /api/./otp and
// /api/x/../otp group with /api/otp.
func decodedSegments(parsed *url.URL) []string {
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		for _, part := range strings.Split(seg, "\\") {
			switch part {
			case "", ".":
				continue
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
			default:
				segments = append(segments, part)
			}
		}
	}
	return segments
}

// pathTokens splits one path segment into lowercase
// tokens on non-alphanumeric runs and camelCase
// boundaries (lower/digit followed by upper, and the
// tail of an acronym run: "OTPVerify" -> otp, verify).
func pathTokens(seg string) []string {
	seg = foldLookalikes(seg)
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
		name := strings.ToLower(strings.TrimSpace(foldLookalikes(h.Name)))
		// Underscore spellings (retry_after,
		// x_ratelimit_limit) are the same header as
		// recorded through CGI-style capture.
		name = strings.ReplaceAll(name, "_", "-")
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
	// HTML entities are the same refusal (Too&#32;many,
	// too&nbsp;many) — decode before matching (wave AN).
	body = strings.ReplaceAll(html.UnescapeString(body),
		"\u00a0", " ")
	lower := strings.ToLower(foldLookalikes(
		decodeJSONUnicodeEscapes(body)))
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
// Query, fragment and userinfo are dropped; the host
// is carried separately as the group origin.
func templateOf(parsed *url.URL) string {
	decoded := decodedSegments(parsed)
	segments := make([]string, 0, len(decoded))
	for _, seg := range decoded {
		seg = foldLookalikes(seg)
		if j := strings.Index(seg, ";"); j >= 0 {
			seg = seg[:j]
		}
		if seg == "" {
			continue
		}
		switch {
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg):
			segments = append(segments, "{id}")
		case segmentSensitive(seg):
			segments = append(segments, sensitiveTemplateSegment(seg))
		default:
			segments = append(segments, scrubSegment(seg))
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "\t", "")
