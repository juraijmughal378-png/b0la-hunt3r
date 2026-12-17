// Package headerpolicy judges recorded response-header
// policy — cache privacy, credentialed CORS, security-
// header posture and session-cookie flags — from the
// opt-in header records (recorder headers.go): wave 5,
// 2026-12-10, the first consumer of header capture;
// hardening/cookie verdicts added wave 6, same day. The
// hardening verdicts extend this module rather than
// starting a new one: they are the same question (the
// target's declared header posture) over the same records,
// and one command/report keeps the posture in one place.
//
// Why a new module instead of extending safetypolicy:
// safetypolicy answers "is it safe to replay this
// recording?" (a property of the recording and the tool).
// Cache/CORS verdicts answer "is the target's header
// policy exposing private data?" (a property of the
// target). Mixing them would blur both reports and the
// remediation text; the roll-up keeps them as separate
// modules, like cachedeception (URL-shape cache risk) vs
// this package (declared cache policy).
//
// Verdicts, each requiring the relevant header value to
// have been recorded (allowlisted) — absent or uncaptured
// headers are unjudgeable and produce nothing, never a
// "missing header" claim:
//
//   - private_response_public_cache: an authenticated
//     request (Authorization/Cookie presence recorded, or
//     Set-Cookie on the response) answered 2xx with
//     Cache-Control: public and no no-store/no-cache/
//     private. A shared cache may store and re-serve one
//     identity's response to another.
//   - private_response_shared_cacheable: same, with
//     s-maxage > 0 instead of public — the directive that
//     explicitly authorises shared caches for authorised
//     responses.
//   - cors_wildcard_with_credentials: Access-Control-
//     Allow-Origin: * together with Access-Control-Allow-
//     Credentials: true. Browsers reject the combination,
//     but it marks a CORS policy that intended to be
//     credentialed and wide open.
//   - cors_null_origin_with_credentials: ACAO: null with
//     credentials — sandboxed/file origins become trusted.
//   - cors_credentialed_external_origin: ACAO exactly
//     equals the recorded request Origin, that origin's
//     host differs from the target host, and credentials
//     are allowed. May be a legitimate trusted frontend —
//     ranked non-loud in the roll-up; the operator
//     confirms the origin is theirs.
//
// Hardening verdicts (wave 6) are the exception to
// "absent is unjudgeable": an absent hardening header IS
// the posture, so absence is judged — but only when
// response-header capture was on (ResponseHeaders
// non-nil). Nil capture stays unjudgeable and produces
// nothing. A header present with no recorded value (an
// over-long value dropped at capture) is neither missing
// nor weak: its value is simply not known.
//
//   - hsts_missing / hsts_weak: an https response with no
//     Strict-Transport-Security, or a max-age under one
//     year (31536000) / unparseable. includeSubDomains
//     and preload are not required.
//   - content_type_options_missing / _invalid: no
//     X-Content-Type-Options, or a value other than
//     nosniff.
//   - frame_protection_missing / _weak: no X-Frame-
//     Options DENY/SAMEORIGIN. The CSP value is never
//     recorded (nonces), so a present Content-Security-
//     Policy suppresses both verdicts — frame-ancestors
//     may be doing the job and cannot be verified from
//     the recording; Coverage.FrameCSPOnly counts those.
//   - referrer_policy_missing / _weak: no Referrer-
//     Policy, or an effective policy of unsafe-url (or
//     no recognised token at all).
//   - permissions_policy_missing: neither Permissions-
//     Policy nor legacy Feature-Policy present. The
//     value's contents are not judged.
//   - session_cookie_missing_secure / _missing_httponly /
//     _missing_samesite / _samesite_invalid /
//     _samesite_none_without_secure: from the attribute
//     flags recorded per Set-Cookie (no name/value is
//     stored; SessionLike was computed from the name at
//     capture and the name discarded). Only session-like
//     cookies are judged — a preference cookie without
//     HttpOnly is not a signal. The name heuristic can
//     miss an opaquely-named session cookie and can flag
//     a non-session "auth_*" cookie; stated, not hidden.
//     SameSite=None without Secure replaces (does not
//     duplicate) the generic missing-Secure verdict for
//     that exchange.
//
// Honest limits: only GET/HEAD 2xx responses are judged
// for cache verdicts (other methods are not stored by
// shared caches in the ordinary way); "authenticated" is
// presence evidence only — a public asset fetched with a
// cookie header will be flagged for review, which is why
// these are signals, not findings. Detail lines never echo
// raw header values.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package headerpolicy

import (
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, loudest first.
const (
	VerdictPrivatePublicCache  = "private_response_public_cache"
	VerdictPrivateSharedCache  = "private_response_shared_cacheable"
	VerdictCORSWildcardCreds   = "cors_wildcard_with_credentials"
	VerdictCORSNullOriginCreds = "cors_null_origin_with_credentials"
	VerdictCORSCredentialedExt = "cors_credentialed_external_origin"

	VerdictSessionCookieNoSecure   = "session_cookie_missing_secure"
	VerdictSessionCookieNoHTTPOnly = "session_cookie_missing_httponly"
	VerdictSessionCookieNoneNoSec  = "session_cookie_samesite_none_without_secure"
	VerdictHSTSMissing             = "hsts_missing"
	VerdictHSTSWeak                = "hsts_weak"
	VerdictFrameMissing            = "frame_protection_missing"
	VerdictFrameWeak               = "frame_protection_weak"
	VerdictXCTOMissing             = "content_type_options_missing"
	VerdictXCTOInvalid             = "content_type_options_invalid"
	VerdictReferrerMissing         = "referrer_policy_missing"
	VerdictReferrerWeak            = "referrer_policy_weak"
	VerdictPermissionsMissing      = "permissions_policy_missing"
	VerdictSessionCookieNoSameSite = "session_cookie_missing_samesite"
	VerdictSessionCookieBadSame    = "session_cookie_samesite_invalid"
)

// Entry is one aggregated header-policy signal.
type Entry struct {
	Verdict    string
	Method     string
	Endpoint   string // templated path
	Hits       int
	Identities []string
}

// Detail explains the exposure and the safe policy.
func (e Entry) Detail() string {
	switch e.Verdict {
	case VerdictPrivatePublicCache:
		return e.Method + " " + e.Endpoint + " answered an authenticated request with Cache-Control: public — a shared cache may store one identity's response and serve it to another; use no-store (or private) on authenticated data"
	case VerdictPrivateSharedCache:
		return e.Method + " " + e.Endpoint + " answered an authenticated request with s-maxage — shared caches are explicitly authorised to store it; remove s-maxage and use no-store (or private) on authenticated data"
	case VerdictCORSWildcardCreds:
		return e.Method + " " + e.Endpoint + " sent Access-Control-Allow-Origin: * with credentials allowed — allowlist exact trusted origins for credentialed CORS, never a wildcard"
	case VerdictCORSNullOriginCreds:
		return e.Method + " " + e.Endpoint + " trusted the null origin with credentials allowed — sandboxed and file origins can read credentialed responses; allowlist exact origins and never reflect null"
	case VerdictSessionCookieNoSecure:
		return e.Method + " " + e.Endpoint + " set a session-like cookie without Secure — it can travel over plain http; add Secure (and __Host- prefix where possible) to session cookies"
	case VerdictSessionCookieNoHTTPOnly:
		return e.Method + " " + e.Endpoint + " set a session-like cookie without HttpOnly — script can read it, so any XSS becomes session theft; add HttpOnly"
	case VerdictSessionCookieNoneNoSec:
		return e.Method + " " + e.Endpoint + " set a session-like cookie with SameSite=None but no Secure — browsers reject or downgrade it and cross-site sending is intended; add Secure or tighten SameSite to Lax/Strict"
	case VerdictHSTSMissing:
		return e.Method + " " + e.Endpoint + " answered over https with no Strict-Transport-Security — a downgrade to http is not prevented; send Strict-Transport-Security: max-age=31536000; includeSubDomains"
	case VerdictHSTSWeak:
		return e.Method + " " + e.Endpoint + " sent Strict-Transport-Security with a max-age under one year (or unparseable) — raise max-age to at least 31536000"
	case VerdictFrameMissing:
		return e.Method + " " + e.Endpoint + " sent no X-Frame-Options and no Content-Security-Policy was recorded — the page may be framed for clickjacking; send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors"
	case VerdictFrameWeak:
		return e.Method + " " + e.Endpoint + " sent an X-Frame-Options value other than DENY/SAMEORIGIN and no Content-Security-Policy was recorded — use DENY/SAMEORIGIN or CSP frame-ancestors"
	case VerdictXCTOMissing:
		return e.Method + " " + e.Endpoint + " sent no X-Content-Type-Options — browsers may MIME-sniff the body into a scriptable type; send X-Content-Type-Options: nosniff"
	case VerdictXCTOInvalid:
		return e.Method + " " + e.Endpoint + " sent X-Content-Type-Options with a value other than nosniff — the only effective value is nosniff"
	case VerdictReferrerMissing:
		return e.Method + " " + e.Endpoint + " sent no Referrer-Policy — full URLs (with any tokens in them) may leak to other origins; send Referrer-Policy: strict-origin-when-cross-origin or stricter"
	case VerdictReferrerWeak:
		return e.Method + " " + e.Endpoint + " sent a Referrer-Policy whose effective value is unsafe-url (or unrecognised) — full URLs leak cross-origin; use strict-origin-when-cross-origin or stricter"
	case VerdictPermissionsMissing:
		return e.Method + " " + e.Endpoint + " sent no Permissions-Policy — powerful browser features are unrestricted by policy; send a Permissions-Policy disabling what the app does not use"
	case VerdictSessionCookieNoSameSite:
		return e.Method + " " + e.Endpoint + " set a session-like cookie with no SameSite attribute — modern browsers default to Lax, but the policy should be explicit; set SameSite=Lax or Strict"
	case VerdictSessionCookieBadSame:
		return e.Method + " " + e.Endpoint + " set a session-like cookie with an unrecognised SameSite value — browsers may ignore it; use Lax, Strict or None (with Secure)"
	default:
		return e.Method + " " + e.Endpoint + " allowed credentialed CORS for an external origin — confirm that origin is a trusted frontend you control, otherwise remove it from the allowlist"
	}
}

// Coverage reports how many exchanges carried the header
// records needed to judge at all. Unjudgeable exchanges
// (no capture, or the relevant value not recorded) are
// counted, never silently treated as clean.
type Coverage struct {
	Scanned         int
	CacheJudged     int // cache-control value recorded
	CORSJudged      int // ACAO value recorded
	HardeningJudged int // response-header capture was on
	CookieJudged    int // set-cookie attribute flags recorded
	FrameCSPOnly    int // CSP present, XFO not strong: frame aspect unjudgeable
	Unjudgeable     int // no cache/CORS value and no response capture
}

// CoverageOf computes Coverage for exchanges.
func CoverageOf(exchanges []models.Exchange) Coverage {
	c := Coverage{Scanned: len(exchanges)}
	for _, ex := range exchanges {
		_, cache := models.HeaderValue(ex.ResponseHeaders, "cache-control")
		_, cors := models.HeaderValue(ex.ResponseHeaders, "access-control-allow-origin")
		if cache {
			c.CacheJudged++
		}
		if cors {
			c.CORSJudged++
		}
		if ex.ResponseHeaders != nil {
			c.HardeningJudged++
			if len(cookieFlagsOf(ex)) > 0 {
				c.CookieJudged++
			}
			if frameCSPOnly(ex) {
				c.FrameCSPOnly++
			}
		}
		if !cache && !cors && ex.ResponseHeaders == nil {
			c.Unjudgeable++
		}
	}
	return c
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func templateOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		// Never echo the raw URL: it may carry userinfo
		// or a query secret (wave-8 review).
		return "/"
	}
	segments := []string{}
	// EscapedPath, decoded per segment: an encoded slash
	// or control (%2F, %0A) is one segment's data, never
	// template structure or a Detail line (wave 43).
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, escapeSegment(models.FoldPathSegment(seg)))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// escapeSegment percent-escapes a rendered segment
// carrying characters that would change the template's
// shape (decoded slash, control, space, ?/#/%).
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

// cacheDirectives parses a Cache-Control value into
// directive -> value ("" for valueless directives).
func cacheDirectives(value string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		if name, val, ok := strings.Cut(part, "="); ok {
			out[strings.TrimSpace(name)] = strings.Trim(strings.TrimSpace(val), `"`)
		} else {
			out[part] = ""
		}
	}
	return out
}

func authenticated(ex models.Exchange) bool {
	return models.HasHeader(ex.RequestHeaders, "authorization") ||
		models.HasHeader(ex.RequestHeaders, "cookie") ||
		models.HasHeader(ex.ResponseHeaders, "set-cookie")
}

// Analyze judges recorded exchanges. Entries are loudest
// first, then method, then endpoint.
func Analyze(exchanges []models.Exchange) []Entry {
	type acc struct {
		entry      Entry
		identities map[string]bool
	}
	accs := map[string]*acc{}
	add := func(verdict, method, endpoint, identity string) {
		key := verdict + "\x00" + method + "\x00" + endpoint
		a, ok := accs[key]
		if !ok {
			a = &acc{entry: Entry{Verdict: verdict, Method: method, Endpoint: endpoint},
				identities: map[string]bool{}}
			accs[key] = a
		}
		a.entry.Hits++
		if identity = normalizeLabel(identity); identity != "" {
			a.identities[identity] = true
		}
	}

	for _, ex := range exchanges {
		method := normalizeMethod(ex.Method)
		endpoint := templateOf(ex.URL)
		success := ex.Status >= 200 && ex.Status < 300

		// Cache privacy: judged only when the value was
		// recorded, the response succeeded, and the
		// request/response carries authentication evidence.
		if cc, ok := models.HeaderValue(ex.ResponseHeaders, "cache-control"); ok &&
			success && (method == "GET" || method == "HEAD") && authenticated(ex) {
			d := cacheDirectives(cc)
			_, noStore := d["no-store"]
			// Field-qualified private/no-cache
			// (private="Set-Cookie") restricts only
			// those fields; the rest stays
			// shared-cacheable (wave 43).
			noCacheVal, hasNoCache := d["no-cache"]
			privateVal, hasPrivate := d["private"]
			noCache := hasNoCache && noCacheVal == ""
			private := hasPrivate && privateVal == ""
			if !noStore && !noCache && !private {
				if _, public := d["public"]; public {
					add(VerdictPrivatePublicCache, method, endpoint, ex.IdentityLabel)
				} else if raw, has := d["s-maxage"]; has && positiveDeltaSeconds(raw) {
					add(VerdictPrivateSharedCache, method, endpoint, ex.IdentityLabel)
				}
			}
		}

		// Credentialed CORS: judged only when both ACAO
		// and ACAC values were recorded.
		acao, hasACAO := models.HeaderValue(ex.ResponseHeaders, "access-control-allow-origin")
		acac, hasACAC := models.HeaderValue(ex.ResponseHeaders, "access-control-allow-credentials")
		if hasACAO && hasACAC && strings.EqualFold(strings.TrimSpace(acac), "true") {
			acao = strings.TrimSpace(acao)
			switch {
			case acao == "*":
				add(VerdictCORSWildcardCreds, method, endpoint, ex.IdentityLabel)
			case strings.EqualFold(acao, "null"):
				add(VerdictCORSNullOriginCreds, method, endpoint, ex.IdentityLabel)
			default:
				if origin, ok := models.HeaderValue(ex.RequestHeaders, "origin"); ok &&
					strings.EqualFold(strings.TrimSpace(origin), acao) &&
					externalOrigin(acao, ex.URL) {
					add(VerdictCORSCredentialedExt, method, endpoint, ex.IdentityLabel)
				}
			}
		}
		// Hardening + cookie posture: absence is judged
		// only when response-header capture was on.
		if ex.ResponseHeaders != nil {
			for _, verdict := range hardeningVerdicts(ex) {
				add(verdict, method, endpoint, ex.IdentityLabel)
			}
		}
	}

	entries := []Entry{}
	for _, a := range accs {
		ids := make([]string, 0, len(a.identities))
		for id := range a.identities {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		a.entry.Identities = ids
		entries = append(entries, a.entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if rank(entries[i].Verdict) != rank(entries[j].Verdict) {
			return rank(entries[i].Verdict) < rank(entries[j].Verdict)
		}
		if entries[i].Method != entries[j].Method {
			return entries[i].Method < entries[j].Method
		}
		return entries[i].Endpoint < entries[j].Endpoint
	})
	return entries
}

func externalOrigin(origin, rawURL string) bool {
	o, err1 := parseURLLoose(origin)
	u, err2 := parseURLLoose(rawURL)
	if err1 != nil || err2 != nil || o.Host == "" || u.Host == "" {
		return false
	}
	// Host spellings of one authority (default port,
	// trailing dot, percent-encoded, loopback forms)
	// are not external (wave 43).
	return canonicalAuthority(o) != canonicalAuthority(u)
}

// canonicalAuthority renders scheme-default-port-folded
// host:port with the hostname canonicalised.
func canonicalAuthority(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := canonicalHostname(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := strings.TrimLeft(u.Port(), "0")
	if port == "" ||
		scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		return host
	}
	return host + ":" + port
}

// cookieFlagsOf returns every recorded Set-Cookie flag set.
func cookieFlagsOf(ex models.Exchange) []models.CookieFlags {
	var out []models.CookieFlags
	for _, h := range ex.ResponseHeaders {
		if h.Present && strings.EqualFold(h.Name, "set-cookie") {
			out = append(out, h.Cookies...)
		}
	}
	return out
}

func frameStrong(ex models.Exchange) bool {
	v, ok := models.HeaderValue(ex.ResponseHeaders, "x-frame-options")
	if !ok {
		return false
	}
	v = strings.ToUpper(strings.TrimSpace(v))
	return v == "DENY" || v == "SAMEORIGIN"
}

// frameCSPOnly reports the honest-unjudgeable frame shape:
// a CSP was recorded (presence only — its value, and thus
// frame-ancestors, is never stored) and X-Frame-Options is
// not strong, so framing protection may or may not exist.
func frameCSPOnly(ex models.Exchange) bool {
	return models.HasHeader(ex.ResponseHeaders, "content-security-policy") &&
		!frameStrong(ex)
}

const hstsMinMaxAge = 31536000 // one year

func hstsWeak(value string) bool {
	for _, part := range strings.Split(value, ";") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "max-age") {
			// Compare as digit strings: an overflowing
			// or zero-padded max-age at/above one year
			// is strong, not unparseable (wave 43).
			digits := strings.TrimLeft(
				strings.Trim(strings.TrimSpace(val), `"`), "0")
			if digits == "" {
				return true // zero
			}
			for _, r := range digits {
				if r < '0' || r > '9' {
					return true
				}
			}
			min := strconv.Itoa(hstsMinMaxAge)
			if len(digits) != len(min) {
				return len(digits) < len(min)
			}
			return digits < min
		}
	}
	return true // no max-age directive at all
}

var referrerTokens = map[string]bool{
	"no-referrer": true, "no-referrer-when-downgrade": true,
	"origin": true, "origin-when-cross-origin": true,
	"same-origin": true, "strict-origin": true,
	"strict-origin-when-cross-origin": true, "unsafe-url": true,
}

// referrerWeak: the effective policy is the last recognised
// token (fallback-list semantics); weak when that is
// unsafe-url, or when no token is recognised.
func referrerWeak(value string) bool {
	effective := ""
	for _, tok := range strings.Split(value, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if referrerTokens[tok] {
			effective = tok
		}
	}
	return effective == "" || effective == "unsafe-url"
}

// hardeningVerdicts judges absent/weak hardening headers
// and session-cookie flags for one exchange. Called only
// when response-header capture was on (non-nil records):
// absence is the posture being judged, so nil capture must
// never reach here.
func hardeningVerdicts(ex models.Exchange) []string {
	resp := ex.ResponseHeaders
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}

	if u, err := url.Parse(ex.URL); err == nil &&
		strings.EqualFold(u.Scheme, "https") {
		if !models.HasHeader(resp, "strict-transport-security") {
			add(VerdictHSTSMissing)
		} else if v, ok := models.HeaderValue(resp, "strict-transport-security"); ok && hstsWeak(v) {
			add(VerdictHSTSWeak)
		}
	}
	if !models.HasHeader(resp, "x-content-type-options") {
		add(VerdictXCTOMissing)
	} else if v, ok := models.HeaderValue(resp, "x-content-type-options"); ok &&
		!strings.EqualFold(strings.TrimSpace(v), "nosniff") {
		add(VerdictXCTOInvalid)
	}
	// Frame: a recorded CSP suppresses the verdict (its
	// frame-ancestors cannot be verified); see Coverage.
	if !models.HasHeader(resp, "content-security-policy") {
		if !models.HasHeader(resp, "x-frame-options") {
			add(VerdictFrameMissing)
		} else if _, ok := models.HeaderValue(resp, "x-frame-options"); ok && !frameStrong(ex) {
			add(VerdictFrameWeak)
		}
	}
	if !models.HasHeader(resp, "referrer-policy") {
		add(VerdictReferrerMissing)
	} else if v, ok := models.HeaderValue(resp, "referrer-policy"); ok && referrerWeak(v) {
		add(VerdictReferrerWeak)
	}
	if !models.HasHeader(resp, "permissions-policy") &&
		!models.HasHeader(resp, "feature-policy") {
		add(VerdictPermissionsMissing)
	}
	for _, c := range cookieFlagsOf(ex) {
		if !c.SessionLike {
			continue
		}
		// Judge the flag in any recorded case (wave 43).
		sameSite := strings.ToLower(strings.TrimSpace(c.SameSite))
		if sameSite == "none" && !c.Secure {
			add(VerdictSessionCookieNoneNoSec)
		} else if !c.Secure {
			add(VerdictSessionCookieNoSecure)
		}
		if !c.HTTPOnly {
			add(VerdictSessionCookieNoHTTPOnly)
		}
		switch sameSite {
		case "":
			add(VerdictSessionCookieNoSameSite)
		case "invalid":
			add(VerdictSessionCookieBadSame)
		}
	}
	// SameSite=None-without-Secure is the specific form of
	// missing Secure; do not double-report the generic one
	// for the same exchange.
	if seen[VerdictSessionCookieNoneNoSec] && seen[VerdictSessionCookieNoSecure] {
		filtered := out[:0]
		for _, v := range out {
			if v != VerdictSessionCookieNoSecure {
				filtered = append(filtered, v)
			}
		}
		out = filtered
	}
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictPrivatePublicCache:
		return 0
	case VerdictPrivateSharedCache:
		return 1
	case VerdictCORSWildcardCreds:
		return 2
	case VerdictCORSNullOriginCreds:
		return 3
	case VerdictCORSCredentialedExt:
		return 4
	case VerdictSessionCookieNoSecure:
		return 5
	case VerdictSessionCookieNoHTTPOnly:
		return 6
	case VerdictSessionCookieNoneNoSec:
		return 7
	case VerdictHSTSMissing:
		return 8
	case VerdictHSTSWeak:
		return 9
	case VerdictFrameMissing:
		return 10
	case VerdictFrameWeak:
		return 11
	case VerdictXCTOMissing:
		return 12
	case VerdictXCTOInvalid:
		return 13
	case VerdictReferrerMissing:
		return 14
	case VerdictReferrerWeak:
		return 15
	case VerdictPermissionsMissing:
		return 16
	case VerdictSessionCookieNoSameSite:
		return 17
	default:
		return 18
	}
}

// normalizeLabel folds an identity label to its first
// field with controls blanked and zero-width characters
// dropped, so padding spellings aggregate and a label
// cannot inject Detail lines (wave 43, sibling pattern).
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

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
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
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	return host
}

// positiveDeltaSeconds reports whether a delta-seconds
// value is a positive integer, however many digits it
// carries (an overflowing s-maxage is still > 0).
func positiveDeltaSeconds(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	positive := false
	for _, r := range raw {
		if r < '0' || r > '9' {
			return false
		}
		if r != '0' {
			positive = true
		}
	}
	return positive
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
	if derr != nil || decoded == authority {
		return nil, err
	}
	return url.Parse(rawURL[:i+3] + decoded + tail)
}
