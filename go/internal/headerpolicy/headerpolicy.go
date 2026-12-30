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
//     responses (must-revalidate with a positive max-age
//     is the other RFC 9111 spelling of that authorisation;
//     duplicate Cache-Control records combine as a list).
//   - cors_wildcard_with_credentials: Access-Control-
//     Allow-Origin: * together with Access-Control-Allow-
//     Credentials: true. Browsers reject the combination,
//     but it marks a CORS policy that intended to be
//     credentialed and wide open.
//   - cors_null_origin_with_credentials: ACAO: null with
//     credentials — sandboxed/file origins become trusted.
//   - cors_credentialed_external_origin: ACAO exactly
//     equals the recorded request Origin, that origin
//     differs from the target origin (scheme or host),
//     and credentials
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
//     Options DENY/SAMEORIGIN and no CSP frame-ancestors.
//     The CSP value is never recorded (nonces), but its
//     directive shape is: when every recorded policy's
//     shape is known and none sets frame-ancestors (which
//     has no default-src fallback), the verdict fires.
//     Duplicate policies intersect, so one policy setting
//     frame-ancestors suppresses it, as does a policy
//     whose shape was not recorded; Coverage.FrameCSPOnly
//     counts those suppressed cases. A report-only policy
//     enforces nothing and never suppresses.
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
	"crypto/sha256"
	"encoding/hex"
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
// Method and endpoint are re-scrubbed so a hand-built
// entry cannot leak a secret or bidi spoof either.
func (e Entry) Detail() string {
	e.Method = normalizeMethod(e.Method)
	e.Endpoint = displayEndpoint(e.Endpoint)
	switch e.Verdict {
	case VerdictPrivatePublicCache:
		return e.Method + " " + e.Endpoint + " answered an authenticated request with Cache-Control: public — a shared cache may store one identity's response and serve it to another; use no-store (or private) on authenticated data"
	case VerdictPrivateSharedCache:
		return e.Method + " " + e.Endpoint + " answered an authenticated request with a shared-cache authorisation (s-maxage, or must-revalidate with a freshness lifetime) — shared caches may store it; remove that authorisation and use no-store (or private) on authenticated data"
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
		return e.Method + " " + e.Endpoint + " sent no X-Frame-Options and no CSP frame-ancestors was recorded — the page may be framed for clickjacking; send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors"
	case VerdictFrameWeak:
		return e.Method + " " + e.Endpoint + " sent an X-Frame-Options value other than DENY/SAMEORIGIN and no CSP frame-ancestors was recorded — use DENY/SAMEORIGIN or CSP frame-ancestors"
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
	case VerdictCORSCredentialedExt:
		return e.Method + " " + e.Endpoint + " allowed credentialed CORS for an external origin — confirm that origin is a trusted frontend you control, otherwise remove it from the allowlist"
	default:
		return e.Method + " " + e.Endpoint + " carries an unrecognised header-policy verdict — not judged here"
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
		_, cache := headerValueFolded(ex.ResponseHeaders, "cache-control")
		_, cors := headerValueFolded(ex.ResponseHeaders, "access-control-allow-origin")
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

// cleanRecordedURL applies the WHATWG cleanups a browser
// applies before navigating: leading/trailing C0-or-space
// trimmed, tab/CR/LF removed anywhere. A padded recorded
// URL is the same endpoint, not an unparseable one
// (2026-12-23 review; cookieprefix/corspreflight already
// cleaned, this package dropped the HSTS verdict and
// templated the endpoint as "/").
func cleanRecordedURL(rawURL string) string {
	rawURL = strings.TrimFunc(rawURL, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	})
	rawURL = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, rawURL)
	// WHATWG special schemes: backslash is a slash and
	// the authority slashes may be missing or single
	// (https:\\host\path, https:host/path are the
	// https://host/path a browser navigated to), so
	// HSTS/CORS/templating judge that origin, not an
	// opaque path (2026-12-28 second pass). Only the
	// part before any query/fragment is rewritten; a
	// percent-encoded %5C stays segment data.
	lower := strings.ToLower(rawURL)
	for _, scheme := range []string{"https", "http", "wss", "ws"} {
		if !strings.HasPrefix(lower, scheme+":") {
			continue
		}
		rest := rawURL[len(scheme)+1:]
		head, tail := rest, ""
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			head, tail = rest[:i], rest[i:]
		}
		head = strings.TrimLeft(
			strings.ReplaceAll(head, `\`, "/"), "/")
		return scheme + "://" + head + tail
	}
	return rawURL
}

func templateOf(rawURL string) string {
	u, err := url.Parse(cleanRecordedURL(rawURL))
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
		seg = stripFormat(seg)
		if len([]rune(seg)) > 128 {
			segments = append(segments, "{redacted}")
			continue
		}
		// A credential-pair segment (sessionKey=…) or an
		// email segment must not print in the entry
		// endpoint itself, not only in Detail
		// (2026-12-23 review); secret shape is judged
		// before the ID fold so a token renders
		// {redacted}, not {id} (2026-12-26 wave-7).
		if segmentLeakShape(seg) {
			segments = append(segments, "{redacted}")
		} else if numericRe.MatchString(seg) || uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || segmentIDShape(seg) {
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

// splitQuoted splits on sep outside double quotes, so a
// quoted extension value cannot fabricate a directive or
// smuggle one past a separator (2026-12-19 hardening).
func splitQuoted(value string, sep byte) []string {
	var out []string
	start, inQuote := 0, false
	for i := 0; i < len(value); i++ {
		switch {
		case inQuote && value[i] == '\\':
			i++
		case value[i] == '"':
			inQuote = !inQuote
		case !inQuote && value[i] == sep:
			out = append(out, value[start:i])
			start = i + 1
		}
	}
	return append(out, value[start:])
}

// cacheDirectives parses a Cache-Control value into
// directive -> value ("" for valueless directives).
// Duplicate spellings merge conservatively: an
// unqualified directive beats a field-qualified one, and
// a positive delta-seconds beats a zero one, because
// some shared cache will honour the permissive reading.
func cacheDirectives(value string) map[string]string {
	out := map[string]string{}
	for _, part := range splitQuoted(value, ',') {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		name, val := part, ""
		if n, v, ok := strings.Cut(part, "="); ok {
			name, val = strings.TrimSpace(n),
				strings.Trim(strings.TrimSpace(v), `"`)
		}
		if old, ok := out[name]; ok {
			if old == "" || val == "" {
				out[name] = ""
				continue
			}
			if positiveDeltaSeconds(old) && !positiveDeltaSeconds(val) {
				continue
			}
		}
		out[name] = val
	}
	return out
}

func authenticated(ex models.Exchange) bool {
	return hasHeaderFolded(ex.RequestHeaders, "authorization") ||
		hasHeaderFolded(ex.RequestHeaders, "cookie") ||
		hasHeaderFolded(ex.ResponseHeaders, "set-cookie")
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
		// A value-dropped CC duplicate could carry
		// no-store/private, so the combined list is
		// unjudgeable while any record is unrecorded
		// (2026-12-30b).
		if ccs := headerValuesFolded(ex.ResponseHeaders, "cache-control"); len(ccs) > 0 &&
			presentCount(ex.ResponseHeaders, "cache-control") == len(ccs) &&
			success && (method == "GET" || method == "HEAD") && authenticated(ex) {
			// Cache-Control is a list header: duplicate
			// records combine before judging.
			d := cacheDirectives(strings.Join(ccs, ", "))
			// no-store takes no argument: a qualified
			// spelling (no-store="x", no-store=1) is not
			// the directive a shared cache must honour,
			// so only the unqualified form suppresses the
			// verdict, like private/no-cache below
			// (2026-12-23 review). Permissive directives
			// (public, s-maxage) still count in any
			// spelling: some cache will honour them.
			noStoreVal, hasNoStore := d["no-store"]
			// RFC 9111 section 5.2.2.3: a cache that
			// understands the status code SHOULD ignore
			// the no-store accompanying must-understand,
			// so that pairing does not suppress a
			// public/s-maxage shared-storage verdict
			// (2026-12-28 second pass). must-understand
			// alone still authorises nothing.
			_, mustUnderstand := d["must-understand"]
			noStore := hasNoStore && noStoreVal == "" && !mustUnderstand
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
				} else if _, mr := d["must-revalidate"]; mr &&
					positiveDeltaSeconds(d["max-age"]) {
					// RFC 9111 section 3.5: must-revalidate
					// with a freshness lifetime also lets a
					// shared cache store an authorised
					// response.
					add(VerdictPrivateSharedCache, method, endpoint, ex.IdentityLabel)
				}
			}
		}

		// Credentialed CORS: judged only when both ACAO
		// and ACAC values were recorded, exactly once
		// each. Duplicate records combine into one field
		// value a browser's CORS check rejects outright
		// ("https://a, https://b" is no origin, "true,
		// false" is not true), so judging the first
		// record alone claimed an allowance that never
		// took effect — and flipped with record order
		// (2026-12-23 review).
		acao, hasACAO := headerValueFolded(ex.ResponseHeaders, "access-control-allow-origin")
		acac, hasACAC := headerValueFolded(ex.ResponseHeaders, "access-control-allow-credentials")
		if hasACAO && hasACAC &&
			presentCount(ex.ResponseHeaders, "access-control-allow-origin") == 1 &&
			presentCount(ex.ResponseHeaders, "access-control-allow-credentials") == 1 &&
			strings.EqualFold(strings.TrimSpace(acac), "true") {
			acao = strings.TrimSpace(acao)
			switch {
			case acao == "*":
				add(VerdictCORSWildcardCreds, method, endpoint, ex.IdentityLabel)
			case strings.EqualFold(acao, "null"):
				add(VerdictCORSNullOriginCreds, method, endpoint, ex.IdentityLabel)
			default:
				// A duplicate Origin is judged by
				// neither record: browsers send
				// exactly one, so reflecting the
				// first of two recorded values
				// claims an allowance that never
				// took effect, as with duplicate
				// ACAO/ACAC above (2026-12-30).
				if origin, ok := headerValueFolded(ex.RequestHeaders, "origin"); ok &&
					presentCount(ex.RequestHeaders, "origin") == 1 &&
					sameOrigin(origin, acao) &&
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

// sameOrigin compares two serialized-origin spellings by
// canonical scheme+authority, so a default-port or
// expanded-IP reflection still counts as reflected.
func sameOrigin(a, b string) bool {
	ua, err1 := parseURLLoose(strings.TrimSpace(a))
	ub, err2 := parseURLLoose(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || ua.Host == "" || ub.Host == "" ||
		ua.User != nil || ub.User != nil ||
		ua.RawQuery != "" || ub.RawQuery != "" ||
		ua.Fragment != "" || ub.Fragment != "" ||
		(ua.Path != "" && ua.Path != "/") ||
		(ub.Path != "" && ub.Path != "/") {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		canonicalAuthority(ua) == canonicalAuthority(ub)
}

func externalOrigin(origin, rawURL string) bool {
	o, err1 := parseURLLoose(strings.TrimSpace(origin))
	u, err2 := parseURLLoose(cleanRecordedURL(rawURL))
	if err1 != nil || err2 != nil || o.Host == "" || u.Host == "" {
		return false
	}
	// Host spellings of one authority (default port,
	// trailing dot, percent-encoded, loopback forms)
	// are not external (wave 43). The scheme is part of
	// the origin, though: a credentialed http origin
	// trusted by the https service on the same host is
	// still a cross-origin trust — and a downgrade —
	// the host-only comparison hid (2026-12-23 review).
	// ws/wss name the http/https origin of the page.
	return canonicalScheme(o.Scheme) != canonicalScheme(u.Scheme) ||
		canonicalAuthority(o) != canonicalAuthority(u)
}

func canonicalScheme(scheme string) string {
	switch strings.ToLower(scheme) {
	case "ws":
		return "http"
	case "wss":
		return "https"
	}
	return strings.ToLower(scheme)
}

// canonicalAuthority renders scheme-default-port-folded
// host:port with the hostname canonicalised.
func canonicalAuthority(u *url.URL) string {
	// ws/wss name the http/https origin, default port
	// included (2026-12-28): ws://host:80 is http://host.
	scheme := canonicalScheme(u.Scheme)
	host := canonicalHostname(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0" // an explicit :0 is not the default port
	}
	if port == "" ||
		scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		return host
	}
	return host + ":" + port
}

// presentCount counts present records for one header
// name, valued or not: a second record whose value was
// dropped at capture is still a duplicate on the wire.
func presentCount(headers []models.HeaderRecord, name string) int {
	n := 0
	for _, h := range headers {
		if h.Present && foldHeaderName(h.Name) == name {
			n++
		}
	}
	return n
}

// lastHeaderValueRecorded reports whether the last present
// record for name carries a recorded, safe value.
func lastHeaderValueRecorded(headers []models.HeaderRecord, name string) bool {
	recorded := false
	for _, h := range headers {
		if h.Present && foldHeaderName(h.Name) == name {
			recorded = h.Value != "" && headerValueSafeLocal(h.Value)
		}
	}
	return recorded
}

// cookieFlagsOf returns every recorded Set-Cookie flag set.
func cookieFlagsOf(ex models.Exchange) []models.CookieFlags {
	var out []models.CookieFlags
	for _, h := range ex.ResponseHeaders {
		if h.Present && foldHeaderName(h.Name) == "set-cookie" {
			out = append(out, h.Cookies...)
		}
	}
	return out
}

func frameStrong(ex models.Exchange) bool {
	vs := headerValuesFolded(ex.ResponseHeaders, "x-frame-options")
	// A value-dropped duplicate is still a list element:
	// "unknown, DENY" is neither DENY nor SAMEORIGIN
	// (2026-12-30b).
	if len(vs) == 0 ||
		presentCount(ex.ResponseHeaders, "x-frame-options") != len(vs) {
		return false
	}
	// Duplicate records combine into one list value,
	// which is neither DENY nor SAMEORIGIN.
	v := strings.ToUpper(strings.TrimSpace(strings.Join(vs, ", ")))
	return v == "DENY" || v == "SAMEORIGIN"
}

// cspFrameState judges what the recorded CSP shapes say
// about framing. The policy value is never stored, but
// its directive shape is (models.CSPShape), and
// frame-ancestors has no default-src fallback: when
// every present policy's shape is known and none sets
// frame-ancestors, framing is unprotected by CSP —
// presence alone used to suppress the verdict anyway
// (2026-12-23 review). Duplicate policies intersect, so
// any one policy setting frame-ancestors restricts
// framing (its source list is unknown, so that stays
// unjudgeable), and a policy with no recorded shape
// might set it. Report-only policies enforce nothing
// and are ignored here.
func cspFrameState(ex models.Exchange) (present, unjudgeable bool) {
	for _, h := range ex.ResponseHeaders {
		if !h.Present ||
			foldHeaderName(h.Name) != "content-security-policy" {
			continue
		}
		present = true
		if h.CSP == nil || h.CSP.FrameAncestorsSet {
			unjudgeable = true
		}
	}
	return present, unjudgeable
}

// frameCSPOnly reports the honest-unjudgeable frame shape:
// a CSP was recorded, X-Frame-Options is not strong, and
// the CSP shapes cannot settle framing (a policy may set
// frame-ancestors, or one does with an unknown source
// list), so framing protection may or may not exist.
func frameCSPOnly(ex models.Exchange) bool {
	present, unjudgeable := cspFrameState(ex)
	return present && unjudgeable && !frameStrong(ex)
}

const hstsMinMaxAge = 31536000 // one year

func hstsWeak(value string) bool {
	for _, part := range splitQuoted(value, ';') {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "max-age") {
			// Compare as digit strings: an overflowing
			// or zero-padded max-age at/above one year
			// is strong, not unparseable (wave 43).
			// delta-seconds is unquoted: a quoted
			// max-age="31536000" is not a valid STS
			// directive and browsers ignore it, so the
			// quote stays and fails the digit check
			// below instead of earning a strong verdict
			// (2026-12-23 review).
			digits := strings.TrimLeft(strings.TrimSpace(val), "0")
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

	if u, err := url.Parse(cleanRecordedURL(ex.URL)); err == nil &&
		strings.EqualFold(u.Scheme, "https") {
		if !hasHeaderFolded(resp, "strict-transport-security") {
			add(VerdictHSTSMissing)
		} else if v, ok := firstHeaderValueFolded(resp, "strict-transport-security"); ok && hstsWeak(v) {
			// Browsers process only the first STS
			// header (RFC 6797), so a value-dropped
			// first record makes the posture
			// unjudgeable — a weak second record
			// must not claim hsts_weak (2026-12-30).
			add(VerdictHSTSWeak)
		}
	}
	if !hasHeaderFolded(resp, "x-content-type-options") {
		add(VerdictXCTOMissing)
	} else if vs := headerValuesFolded(resp, "x-content-type-options"); len(vs) > 0 &&
		// A value-dropped duplicate makes the combined
		// list value not exactly nosniff (2026-12-30b).
		(presentCount(resp, "x-content-type-options") != len(vs) ||
			!strings.EqualFold(strings.TrimSpace(strings.Join(vs, ", ")), "nosniff")) {
		add(VerdictXCTOInvalid)
	}
	// Frame: a recorded CSP suppresses the verdict only
	// when its shapes cannot settle frame-ancestors;
	// see cspFrameState and Coverage.
	if _, cspUnjudgeable := cspFrameState(ex); !cspUnjudgeable {
		if !hasHeaderFolded(resp, "x-frame-options") {
			add(VerdictFrameMissing)
		} else if _, ok := headerValueFolded(resp, "x-frame-options"); ok && !frameStrong(ex) {
			add(VerdictFrameWeak)
		}
	}
	if !hasHeaderFolded(resp, "referrer-policy") {
		add(VerdictReferrerMissing)
	} else if vs := headerValuesFolded(resp, "referrer-policy"); len(vs) > 0 &&
		// Fallback-list semantics: a value-dropped LAST
		// record could carry the overriding strict token,
		// so weak is unjudgeable then (2026-12-30b).
		lastHeaderValueRecorded(resp, "referrer-policy") &&
		referrerWeak(strings.Join(vs, ", ")) {
		add(VerdictReferrerWeak)
	}
	if !permissionsPolicyPresent(resp) {
		add(VerdictPermissionsMissing)
	}
	for _, c := range cookieFlagsOf(ex) {
		if !c.SessionLike {
			continue
		}
		// Judge the flag in any recorded case (wave 43).
		sameSite := strings.ToLower(strings.TrimSpace(foldSegmentSpelling(c.SameSite)))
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
		case "lax", "strict", "none":
		default:
			// "invalid" from capture, or any other
			// unrecognised category in a foreign record.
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

// permissionsPolicyPresent reports whether a
// Permissions-Policy or legacy Feature-Policy header
// actually restricts anything. A header recorded with a
// known-empty value (whitespace or separators only)
// restricts nothing and counts as missing; a present
// header whose value was not recorded stays unjudgeable,
// per the absent-is-unjudgeable rule (2026-12-29 lane K).
func permissionsPolicyPresent(resp []models.HeaderRecord) bool {
	for _, name := range []string{"permissions-policy", "feature-policy"} {
		if !hasHeaderFolded(resp, name) {
			continue
		}
		values := headerValuesFolded(resp, name)
		if len(values) == 0 {
			return true // value not recorded: unjudgeable
		}
		for _, v := range values {
			if strings.Trim(v, " \t,;") != "" {
				return true
			}
		}
	}
	return false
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

// isFormatRune reports bidi/format/variation characters
// that must never ride into a report or split an
// aggregation key.
func isFormatRune(r rune) bool {
	return r == 0x00ad || r == 0x061c || r == 0x180e ||
		r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 ||
		r >= 0x2066 && r <= 0x206f ||
		r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff
}

func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// foldFullwidth folds fullwidth ASCII spellings to the
// ASCII they imitate.
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		}
		return r
	}, s)
}

var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "github_pat_",
	"akia", "asia", "aiza", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
	"xoxs-", "glpat-", "hf_", "npm_", "pypi-",
	"whsec_", "ghu_", "ghs_", "ghr_",
}

// containsSecretShape reports a credential glued into a
// label/method/segment in any spelling (shadow rule):
// known prefixes anywhere, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if isCredentialPair(s) {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return strings.ContainsRune(" /:\\|,;", r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// isCredentialPair reports a name=value / name:value
// pair whose name names a credential (token=…,
// sessionKey=…, client_secret:…). The camelCase key
// compounds printed verbatim before: no separator split
// them and the value was too short to look token-shaped
// (2026-12-23 review).
func isCredentialPair(s string) bool {
	i := strings.IndexAny(s, "=:")
	if i <= 0 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(s[:i]))
	switch name {
	case "key", "token", "secret", "password", "passwd", "pwd",
		"auth", "session", "sessionid", "sid", "apikey",
		"credential", "credentials", "privatekey", "bearer",
		"cookie", "otp", "pin", "user", "username", "root":
		return true
	}
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return true
		}
	}
	// *key compounds (sessionKey, encryptionKey,
	// signingKey…), minus the ordinary words that merely
	// end in the letters.
	if strings.HasSuffix(name, "key") && len(name) > 3 {
		switch name {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

func looksLikeEmail(s string) bool {
	// No dot required after the @: alice@intranet is
	// still an address-shaped label/segment, and
	// cookieprefix already redacted any @ form.
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1 &&
		!strings.ContainsAny(s, " /")
}

// normalizeLabel folds an identity label to its first
// field, fullwidth/format spellings folded and case
// lowered so padding spellings aggregate; a secret- or
// email-shaped label renders redacted with a hash suffix
// so distinct labels stay distinct records
// (2026-12-19 hardening).
func normalizeLabel(label string) string {
	label = foldDisguiseRunes(stripFormat(decodeEncodedLabel(label)))
	label = strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, label)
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
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || looksLikeEmail(label) {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		// Distinct over-long labels sharing a prefix are
		// distinct identities, not one pooled label
		// (2026-12-28): keep a hash suffix, as secret
		// labels already do.
		sum := sha256.Sum256([]byte(label))
		label = string(runes[:119]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// normalizeMethod folds a recorded method to upper-case
// ASCII; a secret-shaped, over-long or non-token method
// renders redacted rather than printing verbatim.
func normalizeMethod(method string) string {
	method = foldDisguiseRunes(stripFormat(method))
	method = strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, method)
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if len(method) > 32 || containsSecretShape(method) {
		return "{redacted}"
	}
	for _, r := range method {
		if !strings.ContainsRune(
			"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~", r) {
			return "{redacted}"
		}
	}
	return method
}

// displayEndpoint re-scrubs a (possibly hand-built)
// endpoint for Detail: format characters stripped,
// secret/long segments folded.
func displayEndpoint(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	segments := strings.Split(endpoint, "/")
	for i, seg := range segments {
		seg = stripFormat(seg)
		switch {
		case seg == "{id}" || seg == "{redacted}":
		case len([]rune(seg)) > 128 || segmentLeakShape(seg):
			seg = "{redacted}"
		case segmentIDShape(seg):
			seg = "{id}"
		default:
			seg = escapeSegment(models.FoldPathSegment(seg))
		}
		segments[i] = seg
	}
	return strings.Join(segments, "/")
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
	// Ideographic/fullwidth/halfwidth dots are label
	// separators under UTS46 (2026-12-29 lane AX third
	// pass).
	host = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").
		Replace(host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	host = canonicalOriginHost(host)
	if isLoopbackHost(host) {
		return "localhost"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if ip, ok := atonIPv4(host); ok {
		return ip
	}
	return host
}

// atonIPv4 canonicalises an inet_aton numeric host
// (3232235777, 192.168.257, 0xc0a80101) to dotted quad,
// with the range checks browsers apply.
func atonIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return "", false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return "", false
		}
		values = append(values, v)
	}
	limits := []uint64{0xffffffff, 0xffffff, 0xffff, 0xff}
	if values[len(values)-1] > limits[len(values)-1] {
		return "", false
	}
	for _, v := range values[:len(values)-1] {
		if v > 0xff {
			return "", false
		}
	}
	addr := values[len(values)-1]
	for i, v := range values[:len(values)-1] {
		addr |= v << (24 - 8*i)
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)).String(), true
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
	rawURL = cleanRecordedURL(rawURL)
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
