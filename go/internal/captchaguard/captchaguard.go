// Package captchaguard inventories anti-automation
// (captcha) markers on sensitive flows in recorded
// traffic: login, signup, recovery, checkout, payment
// and verification surfaces, and whether a captcha
// challenge stands in front of them.
//
// Why it matters: a credential-stuffing or card-testing
// run needs thousands of cheap attempts. A sensitive
// form served with no captcha marker (reCAPTCHA,
// hCaptcha, Turnstile) and no other visible friction is
// the shape those runs look for. A captcha token
// accepted more than once is worse: tokens are meant to
// be single-use, so the same token value submitted in
// two recorded requests means replay is not being
// checked server-side — one solved challenge can be
// recycled for the whole run.
//
// Sensitive means: a URL path segment (or form action
// path segment) matching login/signin/signup/register/
// recovery/reset-password/forgot/checkout/payment/otp/
// verify, or an HTML form carrying a password field.
// Page verdicts come from served (2xx) responses; the
// replay verdict comes from request bodies. Token
// values are compared internally only and are NEVER
// printed — field names and counts only.
//
// Verdicts:
//   - captchaguard_sensitive_no_captcha (loud):
//     sensitive page/form served with no captcha marker
//     in the response or request body.
//   - captchaguard_sensitive_with_captcha (quiet):
//     sensitive page/form with a captcha marker — the
//     expected shape.
//   - captchaguard_captcha_token_replayed_shape (loud):
//     the same captcha token field value submitted in
//     2+ recorded requests.
//
// Signals, not findings: rate limiting, MFA, device
// fingerprinting or a WAF may be the real control and
// leave no marker in the recording; absence of a
// captcha is a question, not a verdict on the defence.
package captchaguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictSensitiveNoCaptcha   = "captchaguard_sensitive_no_captcha"
	VerdictSensitiveWithCaptcha = "captchaguard_sensitive_with_captcha"
	VerdictTokenReplayedShape   = "captchaguard_captcha_token_replayed_shape"
)

// maxBodyScan bounds the bodies scanned per exchange.
const maxBodyScan = 256 * 1024

// minTokenLen ignores placeholder-shaped token values
// when judging replay; real captcha tokens are long.
const minTokenLen = 8

var sensitiveSegments = map[string]bool{
	"login": true, "signin": true, "signup": true,
	"register": true, "recovery": true,
	"reset-password": true, "forgot": true,
	"checkout": true, "payment": true, "otp": true,
	"verify": true,
}

// captchaMarkers are body substrings (lower-cased)
// indicating a captcha challenge or its token field.
var captchaMarkers = []string{
	"recaptcha", "hcaptcha", "h-captcha", "turnstile",
	"cf-turnstile", "g-recaptcha-response",
	"h-captcha-response",
}

// tokenFields are the form fields carrying captcha
// tokens, checked for replay across requests.
var tokenFields = []string{
	"g-recaptcha-response", "h-captcha-response",
	"cf-turnstile-response",
}

var (
	formActionRe = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']([^"']*)["']`)
	passwordRe   = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	tokenJSONRe  = regexp.MustCompile(`"(g-recaptcha-response|h-captcha-response|cf-turnstile-response)"\s*:\s*"([^"]*)"`)
)

// Entry is one aggregated captchaguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	// Fields holds captcha token field names seen in a
	// replay shape (names only, never token values).
	Fields []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	switch e.Verdict {
	case VerdictSensitiveNoCaptcha:
		return fmt.Sprintf("%s %s is a sensitive flow served with no captcha marker — credential-stuffing / card-testing runs look for exactly this frictionless shape; %d hit(s), identities %s, statuses %v — signal only: rate limiting, MFA or a WAF may be the real control and leave no marker; fix if nothing else throttles it: add a captcha challenge (or equivalent friction) and server-side attempt limits",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictTokenReplayedShape:
		return fmt.Sprintf("%s %s submitted the same captcha token value (%s) in %d recorded request(s) — tokens are single-use, so reuse means replay is not checked server-side and one solved challenge can be recycled; identities %s, statuses %v — signal only: confirm the provider verify call enforces single-use/expiry; fix: verify every token server-side and reject reuse (token value never recorded here)",
			e.Method, e.Template, strings.Join(e.Fields, ", "), e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s is a sensitive flow with a captcha marker present — the expected shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories captcha markers on sensitive
// flows, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		fields     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, field string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				fields:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if field != "" {
			g.fields[field] = true
		}
	}

	// Replay pass: token value -> exchanges carrying it.
	// Values live only in this map, never in an Entry.
	type tokenUse struct {
		field string
		ex    models.Exchange
	}
	byToken := map[string][]tokenUse{}
	for _, ex := range exchanges {
		for field, value := range tokenValues(ex.RequestBody) {
			byToken[value] = append(byToken[value], tokenUse{field, ex})
		}
	}
	for _, uses := range byToken {
		if len(uses) < 2 {
			continue
		}
		for _, use := range uses {
			add(use.ex, templateOf(use.ex.URL),
				VerdictTokenReplayedShape, true, use.field)
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		respBody := bounded(ex.ResponseBody)
		if !isSensitive(ex.URL, respBody) {
			continue
		}
		template := templateOf(ex.URL)
		if hasCaptchaMarker(respBody) || hasCaptchaMarker(bounded(ex.RequestBody)) {
			add(ex, template, VerdictSensitiveWithCaptcha, false, "")
		} else {
			add(ex, template, VerdictSensitiveNoCaptcha, true, "")
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Fields = sortedKeys(g.fields)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

func bounded(body string) string {
	if len(body) > maxBodyScan {
		return body[:maxBodyScan]
	}
	return body
}

// isSensitive reports whether the URL path, a form
// action path, or a password field marks the exchange
// as a sensitive flow.
func isSensitive(rawURL, respBody string) bool {
	if pathSensitive(rawURL) {
		return true
	}
	if passwordRe.MatchString(respBody) {
		return true
	}
	for _, m := range formActionRe.FindAllStringSubmatch(respBody, -1) {
		if pathSensitive(m[1]) {
			return true
		}
	}
	return false
}

// pathSensitive matches whole path segments, or
// hyphen/underscore sub-segments, against the sensitive
// set (so /forgot-password and /user/login both match,
// /logins-history does not match on a substring).
func pathSensitive(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		seg = strings.ToLower(seg)
		if sensitiveSegments[seg] {
			return true
		}
		for _, sub := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			if sensitiveSegments[sub] {
				return true
			}
		}
	}
	return false
}

func hasCaptchaMarker(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range captchaMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// tokenValues extracts captcha token field values from
// a form-encoded or JSON request body. Values shorter
// than minTokenLen are placeholders and ignored.
func tokenValues(body string) map[string]string {
	body = bounded(body)
	out := map[string]string{}
	if values, err := url.ParseQuery(body); err == nil {
		for _, field := range tokenFields {
			if v := values.Get(field); len(v) >= minTokenLen {
				out[field] = v
			}
		}
	}
	for _, m := range tokenJSONRe.FindAllStringSubmatch(body, -1) {
		if len(m[2]) >= minTokenLen {
			out[m[1]] = m[2]
		}
	}
	return out
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
