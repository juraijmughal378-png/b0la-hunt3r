package recorder

// Opt-in header capture (wave 5, 2026-12-10).
//
// Recordings historically carried no headers at all, which
// made whole verdict classes unjudgeable: cache privacy
// (Cache-Control), credentialed CORS
// (Access-Control-Allow-Origin/-Credentials), and even
// whether a request was authenticated. Storing raw headers
// would fix the blindness by putting Authorization and
// Cookie values into every export — exactly the leak the
// export format was designed to prevent.
//
// The compromise is names + presence for every header, and
// values only for a conservative allowlist of headers whose
// values are policy, not secrets. Everything else —
// Authorization, Cookie, Set-Cookie, X-Api-Key, any token
// header, and any header nobody has classified — is
// recorded as {name, present: true} with no value. The
// allowlist (not a denylist) is the security property: a
// novel secret-bearing header is redacted by default.
//
// Deliberately NOT allowlisted, although they look like
// policy: Content-Security-Policy (carries script nonces),
// Location (carries reset/presigned tokens), ETag (can be
// a content hash of private data), Set-Cookie (the value
// is the session), WWW-Authenticate (realm/challenge
// detail), Server/X-Powered-By (fingerprinting detail the
// tool does not need). Adding a header to the allowlist
// requires arguing its value can never be a secret.
//
// Capture is opt-in per Recorder (SetHeaderCapture) and
// per HAR import (LoadHarWithHeaders / import-har
// --headers); the default recording is byte-for-byte the
// old format. Sanitisation runs again at every boundary —
// capture, DumpExchanges, LoadExchanges, HAR import — so a
// hand-edited or foreign export that smuggles a value for
// a non-allowlisted header has it dropped on load and can
// never re-export it.
//
// Set-Cookie is the one presence-only header that also
// yields attribute flags (wave 6): per cookie, Secure /
// HttpOnly / SameSite category / Path presence, plus a
// SessionLike boolean computed from the cookie name at
// capture time. The cookie name and value are discarded
// before the record exists; the sanitizer keeps flags only
// on set-cookie records and coerces any SameSite text
// outside {lax, strict, none} to the category "invalid",
// so a planted secret in a foreign export's cookie fields
// cannot survive load or re-export.
//
// Limits, stated plainly: header *names* are stored, so a
// target that encodes secrets into header names (not a
// real-world pattern) would leak them; Go's transport adds
// some request headers (User-Agent, Accept-Encoding) after
// the recorder snapshots, so those names may be missing
// from request_headers; Host/Content-Length are not in
// http.Header and are not recorded. Values longer than
// maxHeaderValueBytes are dropped to presence-only rather
// than truncated, so a verdict never reads a cut value as
// the whole policy.

import (
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	maxHeaderRecords    = 100
	maxHeaderNameBytes  = 128
	maxHeaderValueBytes = 1024
	maxCookieRecords    = 50
)

// valueAllowlist is the complete set of headers whose
// values may be stored. Keep it small; see the package
// comment above for what was excluded and why.
var valueAllowlist = map[string]bool{
	// Request policy / negotiation.
	"accept":                         true,
	"access-control-request-headers": true,
	"access-control-request-method":  true,
	"content-type":                   true,
	"origin":                         true,
	// Response cache + CORS policy.
	"access-control-allow-credentials": true,
	"access-control-allow-headers":     true,
	"access-control-allow-methods":     true,
	"access-control-allow-origin":      true,
	"access-control-expose-headers":    true,
	"cache-control":                    true,
	"expires":                          true,
	"pragma":                           true,
	"vary":                             true,
	// Response hardening policy (values are directives,
	// never secrets).
	"cross-origin-embedder-policy": true,
	"cross-origin-opener-policy":   true,
	"cross-origin-resource-policy": true,
	"feature-policy":               true,
	"permissions-policy":           true,
	"referrer-policy":              true,
	"strict-transport-security":    true,
	"x-content-type-options":       true,
	"x-frame-options":              true,
}

// isCSPHeader reports whether name is a CSP policy
// header whose shape (never value) may be recorded.
func isCSPHeader(name string) bool {
	return name == "content-security-policy" ||
		name == "content-security-policy-report-only"
}

// ValueAllowlisted reports whether name's value may be
// stored in a recording.
func ValueAllowlisted(name string) bool {
	return valueAllowlist[strings.ToLower(strings.TrimSpace(name))]
}

// SanitizeHeaders normalises header records to the storage
// contract: lower-cased trimmed names, duplicates merged
// (allowlisted values joined with ", " per RFC list
// semantics), values dropped for every non-allowlisted or
// over-long header, sorted by name, capped in count.
// Records with an empty or over-long name are dropped.
// It never mutates its input.
func SanitizeHeaders(in []models.HeaderRecord) []models.HeaderRecord {
	if in == nil {
		return nil // not captured
	}
	if len(in) == 0 {
		// Captured, but no headers recorded: preserve the
		// non-nil empty slice. Nil means "not captured"
		// (unjudgeable) across the header inventories;
		// collapsing captured-empty to nil would silently
		// downgrade judgeable recordings (found 2026-12-12
		// verifying raceguard's guard verdict).
		return []models.HeaderRecord{}
	}
	merged := map[string]*models.HeaderRecord{}
	valuePoisoned := map[string]bool{} // join overflowed: presence-only forever
	for _, h := range in {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "" || len(name) > maxHeaderNameBytes || !validHeaderName(name) {
			continue
		}
		if canary.MaskMarkers(name) != name {
			// A header *name* can itself be the canary
			// marker (it is a valid token): storing the
			// name would put the raw marker in every
			// export (lane B).
			continue
		}
		rec, ok := merged[name]
		if !ok {
			rec = &models.HeaderRecord{Name: name}
			merged[name] = rec
		}
		if h.Present {
			rec.Present = true
		}
		if !h.Present {
			continue // a not-present record carries no payload
		}
		if name == "set-cookie" {
			for _, c := range h.Cookies {
				if len(rec.Cookies) < maxCookieRecords {
					rec.Cookies = append(rec.Cookies, sanitizeCookieFlags(c))
				}
			}
		}
		if isCSPHeader(name) && h.CSP != nil {
			// Boolean categories only — nothing textual
			// to coerce. Duplicate policies merge by
			// intersection, as browsers apply them.
			if rec.CSP == nil {
				shape := *h.CSP
				rec.CSP = &shape
			} else {
				merged := models.MergeCSPShapes(*rec.CSP, *h.CSP)
				rec.CSP = &merged
			}
		}
		if h.Value != "" && valueAllowlist[name] && !valuePoisoned[name] {
			// Even a policy value can be filled with
			// credentials by a hostile peer (an Origin
			// carrying userinfo); scrub before storing.
			v := scrubAllowlistedValue(strings.TrimSpace(h.Value))
			switch {
			case len(v) > maxHeaderValueBytes || hasControlChar(v):
				// An unstoreable part poisons the join: a
				// later part alone would read as the whole
				// policy.
				rec.Value = ""
				valuePoisoned[name] = true
			case rec.Value == "":
				rec.Value = v
			case len(rec.Value)+2+len(v) <= maxHeaderValueBytes:
				rec.Value += ", " + v
			default:
				// Joined policy would overflow: drop to
				// presence-only rather than store a
				// truncated policy.
				rec.Value = ""
				valuePoisoned[name] = true
			}
		}
	}
	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	// Policy-bearing records (allowlisted values,
	// set-cookie flags, CSP shape) win the cap over junk
	// names a hostile server floods in; output stays
	// name-sorted.
	sort.Slice(names, func(i, j int) bool {
		pi, pj := headerPriority(names[i]), headerPriority(names[j])
		if pi != pj {
			return pi < pj
		}
		return names[i] < names[j]
	})
	if len(names) > maxHeaderRecords {
		names = names[:maxHeaderRecords]
	}
	sort.Strings(names)
	out := make([]models.HeaderRecord, 0, len(names))
	for _, name := range names {
		out = append(out, *merged[name])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// An allowlisted name does not make its value policy: a
// hostile peer can fill Origin/Cache-Control/Content-Type
// with a credential pair, Bearer/Basic material, or a raw
// canary marker, and userinfo scrubbing alone stored it
// (wave 2B). Scrub those shapes before storage; the
// genuine policy around them stays readable. A bare
// unlabelled secret in a policy value remains
// indistinguishable from a directive — stated limit.
var (
	allowlistedCredPairRe = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|oauth|session|cookie|signature|hmac|api[_-]?key|sid|jwt|otp|code|credential|refresh|access|magic[_-]?link|verification[_-]?code|reset[_-]?code)[a-z0-9_-]*)=[^&\s;,>"']+`)
	allowlistedBearerRe   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	// Colon-shaped credential text ("password: …") in a
	// policy value, with no '=' pair to key on (lane B).
	allowlistedCredColonRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|passcode|authcode|token|secret|api[_-]?key|private[_-]?key|signing[_-]?key|master[_-]?key|encryption[_-]?key|ssh[_-]?key|authorization|auth|oauth|session|cookie|signature|hmac|jwt|otp|csrf|xsrf|sid|credential|refresh|access|pass|pin)(?:[-_][a-z0-9]+)*)\s*:\s*(?:"[^"]*"|'[^']*'|[^\s;,>"']+)`)
)

// Segment-bounded pass/pin pairs ("pin=1234",
// "user_pass=…"): the substring pair pattern above
// cannot name them without also matching compass /
// pinterest, so they get their own bounded shape
// (lane J 2026-12-25).
var allowlistedPassPinPairRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[-_])*(?:pass|pin)(?:[-_][a-z0-9]+)*)=[^&\s;,>"']+`)

func scrubAllowlistedValue(v string) string {
	v = canary.MaskMarkers(scrubUserinfo(v))
	// XML/YAML-shaped credential text in a policy value
	// is the same leak as in a body (lane L wave 2).
	v = scrubTextCredentials(v)
	v = allowlistedBearerRe.ReplaceAllString(v, "$1 REDACTED")
	v = allowlistedPassPinPairRe.ReplaceAllString(v, "$1=REDACTED")
	v = allowlistedCredPairRe.ReplaceAllString(v, "$1=REDACTED")
	return allowlistedCredColonRe.ReplaceAllString(v, "$1: REDACTED")
}

// headerPriority ranks records for the count cap:
// 0 = policy-bearing, 1 = presence-only.
func headerPriority(name string) int {
	if valueAllowlist[name] || name == "set-cookie" || isCSPHeader(name) {
		return 0
	}
	return 1
}

// sanitizeCookieFlags coerces flags to the storage
// contract: booleans pass through, SameSite becomes one of
// "", "lax", "strict", "none", "invalid" — any other text
// (a planted secret, say) is replaced by the category,
// never stored.
func sanitizeCookieFlags(c models.CookieFlags) models.CookieFlags {
	switch strings.ToLower(strings.TrimSpace(c.Prefix)) {
	case "":
		c.Prefix = ""
	case "host", "secure", "host-case", "secure-case":
		c.Prefix = strings.ToLower(strings.TrimSpace(c.Prefix))
	default:
		c.Prefix = ""
	}
	switch strings.ToLower(strings.TrimSpace(c.SameSite)) {
	case "":
		c.SameSite = ""
	case "lax", "strict", "none":
		c.SameSite = strings.ToLower(strings.TrimSpace(c.SameSite))
	default:
		c.SameSite = "invalid"
	}
	return c
}

// parseSetCookie reduces one raw Set-Cookie value to
// attribute flags. The cookie name feeds only the
// SessionLike boolean and is discarded with the value;
// nothing from the raw text is retained.
func parseSetCookie(raw string) models.CookieFlags {
	parts := strings.Split(raw, ";")
	flags := models.CookieFlags{}
	if len(parts) > 0 {
		name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
		flags.SessionLike = sessionLikeCookieName(name)
		trimmed := strings.TrimSpace(name)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(trimmed, "__Host-"):
			flags.Prefix = "host"
		case strings.HasPrefix(trimmed, "__Secure-"):
			flags.Prefix = "secure"
		case strings.HasPrefix(lower, "__host-"):
			flags.Prefix = "host-case"
		case strings.HasPrefix(lower, "__secure-"):
			flags.Prefix = "secure-case"
		}
	}
	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}
		key, val, hasVal := strings.Cut(attr, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "secure":
			flags.Secure = true
		case "httponly":
			flags.HTTPOnly = true
		case "samesite":
			if hasVal {
				flags.SameSite = sanitizeCookieFlags(
					models.CookieFlags{SameSite: val}).SameSite
			} else {
				flags.SameSite = "invalid"
			}
		case "path":
			if hasVal && strings.TrimSpace(val) != "" {
				flags.PathPresent = true
				flags.PathRoot = strings.TrimSpace(val) == "/"
			}
		case "domain":
			if hasVal && strings.TrimSpace(val) != "" {
				flags.DomainPresent = true
			}
		}
	}
	return flags
}

// sessionLikeCookieName reports whether a cookie name is
// session/auth/token-shaped. It runs at capture time only;
// the name itself is never stored. Heuristic, stated
// plainly: a session cookie with an opaque name (e.g.
// "a3f9") is missed, and a preference cookie named
// "auth_theme" is flagged for review — signals, not
// findings.
func sessionLikeCookieName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimPrefix(n, "__host-")
	n = strings.TrimPrefix(n, "__secure-")
	for _, marker := range []string{"session", "auth", "token", "jwt"} {
		if strings.Contains(n, marker) {
			return true
		}
	}
	for _, seg := range strings.FieldsFunc(n, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	}) {
		switch seg {
		case "sid", "sess", "phpsessid", "jsessionid", "connect":
			return true
		}
	}
	switch n {
	case "phpsessid", "jsessionid", "connect.sid", "sid":
		return true
	}
	return false
}

func validHeaderName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// captureHTTPHeaders snapshots an http.Header into storage
// records, sanitised. Values pass through SanitizeHeaders,
// so secret values are dropped here, at capture time, and
// never reach the Exchange.
func captureHTTPHeaders(h http.Header) []models.HeaderRecord {
	if len(h) == 0 {
		// Captured, but empty: non-nil, so judgeable
		// recordings are not downgraded to not-captured.
		return []models.HeaderRecord{}
	}
	raw := make([]models.HeaderRecord, 0, len(h))
	for name, values := range h {
		if len(values) == 0 {
			raw = append(raw, models.HeaderRecord{Name: name, Present: true})
			continue
		}
		for _, v := range values {
			rec := models.HeaderRecord{Name: name, Present: true, Value: v}
			if strings.EqualFold(name, "set-cookie") {
				rec.Cookies = []models.CookieFlags{parseSetCookie(v)}
			}
			if isCSPHeader(strings.ToLower(name)) {
				shape := models.ParseCSPShape(v)
				rec.CSP = &shape
			}
			raw = append(raw, rec)
		}
	}
	return SanitizeHeaders(raw)
}

// harHeaders converts a HAR headers array ([{name, value}])
// into storage records, sanitised the same way. Malformed
// entries are skipped, matching LoadHar's tolerance.
func harHeaders(v any) []models.HeaderRecord {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	raw := make([]models.HeaderRecord, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		value, _ := m["value"].(string)
		if name == "" {
			continue
		}
		rec := models.HeaderRecord{Name: name, Present: true, Value: value}
		if strings.EqualFold(name, "set-cookie") {
			rec.Cookies = []models.CookieFlags{parseSetCookie(value)}
		}
		if isCSPHeader(strings.ToLower(name)) {
			shape := models.ParseCSPShape(value)
			rec.CSP = &shape
		}
		raw = append(raw, rec)
	}
	return SanitizeHeaders(raw)
}

// hasControlChar reports whether v carries a control
// character other than tab (ESC/DEL included): such a
// value printed into a report could drive a terminal,
// so it is dropped to presence-only like an over-long
// value.
func hasControlChar(v string) bool {
	for i := 0; i < len(v); i++ {
		if (v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f {
			return true
		}
	}
	return false
}
