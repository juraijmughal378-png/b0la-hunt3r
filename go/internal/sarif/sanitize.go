package sarif

// Wave 53 hardening: every string that reaches the SARIF
// JSON passes through here first. URL positions were already
// redacted (wave 9), but free-text and structural fields
// (identity, object, detail, operation, field path, signal
// module/verdict/subject/detail, a hand-built Log) were
// copied verbatim, so secret-shaped material riding in any
// of them landed in a report meant for CI upload. The rule
// is shape-based and conservative in the prose direction:
// ordinary labels, field paths and sentences survive
// untouched; token/secret/canary-shaped substrings, encoded
// spellings of them, credential key=value pairs, bearer
// tokens, emails and URLs with userinfo/query/fragment do
// not. Structural fields are additionally single-line,
// length-bounded and canonicalised so padding, newline
// injection and input ordering cannot change the output.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	maxResultsPerRun = 10000
	maxRulesPerRun   = 10000
	maxLabelLen      = 256
	maxDetailLen     = 2048
	maxMessageLen    = 4096
	maxPropertyLen   = 1024
	maxIdentities    = 32
	maxIdentityIn    = 4096
	// maxScanResults bounds normalisation work for a
	// hand-built log / oversized input before the output
	// cap applies: output semantics are unchanged up to
	// this many results, work stays bounded beyond it.
	maxScanResults = 50000
	maxScanRules   = 50000
	redacted       = "{redacted}"
)

var (
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [^-]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	urlInTextRe  = regexp.MustCompile(
		`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+` +
			`|//(?:[^\s/"'<>@]+@)?[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}` +
			`(?::[0-9]+)?(?:/[^\s"'<>]*)?`)
	opaqueURIRe = regexp.MustCompile(
		`(?i)\b(?:javascript|data|file|vbscript|tel|mailto|sms|blob|view-source):[^\s"'<>]+`)
	userinfoRe = regexp.MustCompile(
		`\b[A-Za-z0-9._%+-]+:[^\s@/"'<>]{3,}@(?:localhost|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?:/[^\s"'<>]*)?`)
	cardRe      = regexp.MustCompile(`\b\d(?:[ .-]?\d){12,18}\b`)
	ssnRe       = regexp.MustCompile(`\b\d{3}[- .]\d{2}[- .]\d{4}\b`)
	ibanRe      = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?\b`)
	cnicRe      = regexp.MustCompile(`\b\d{5}[- ]\d{7}[- ]\d\b`)
	phoneRe     = regexp.MustCompile(`\+\d{1,3}(?:[ -]\d{2,7}){1,4}\b`)
	emailRe     = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	bearerRe    = regexp.MustCompile(`(?i)\b(Bearer|Basic|Digest|Negotiate|NTLM|Token|ApiKey|api[-_ ]?key)(?:\s*[:=]\s*|\s+)[A-Za-z0-9._~+/=\-]+`)
	cookieHdrRe = regexp.MustCompile(`(?i)\b(set-cookie|cookie)(\s*:\s*)[^\s=;]+=[^\r\n]*`)
	authHdrRe   = regexp.MustCompile(`(?i)\b(proxy-authorization|authorization|www-authenticate|proxy-authenticate)(\s*:\s*)[^\r\n]+`)
	// Credential key=value in every spelling a recorded
	// exchange carries: bare, JSON-quoted (including
	// backslash-escaped), compound (auth_token, csrf-token,
	// x-api-key) and spaced (api key). The key and separator
	// survive; only the value is redacted.
	// Wave4: passphrase/pin/cvv/signature/otp/signing-key
	// labels, "password is …" form, and quoted values
	// with spaces (a quoted passphrase is one value).
	// Wave30 (second pass): glued prefixes (userPassword,
	// csrfmiddlewaretoken), camel/separator suffixes
	// (passwordHash, password_hash — suffix binds the whole
	// alternation, lowercase suffixes like secretary/author
	// still cannot match), session-cookie names (sid,
	// JSESSIONID, PHPSESSID, connect.sid), one-time /
	// verification / backup codes, account/license/
	// encryption/master keys, remember-me, nonce, Digest
	// response and PII labels.
	sensitiveKVRe = regexp.MustCompile(`(?i)((?:\\?["'])?(?:[A-Za-z0-9]+[-_.])*(?:[A-Za-z]+)?(?:www-authenticate|proxy-authenticate|authorization|cookie|verification[-_. ]?code|one[-_. ]?time[-_. ]?(?:code|password|pin)|backup[-_. ]?code|recovery[-_. ]?code|auth[-_. ]?code|mfa[-_. ]?code|passcode|access[-_. ]?code|login[-_. ]?code|(?:security|confirmation|sms|email|authenticator)[-_. ]?code|passphrase|pass[-_. ]?word|password|passwd|pwd|secret|token|api[-_. ]?key|client[-_. ]?secret|private[-_. ]?key|signing[-_. ]?key|encryption[-_. ]?key|account[-_. ]?key|license[-_. ]?key|activation[-_. ]?key|product[-_. ]?key|master[-_. ]?key|ssh[-_. ]?key|access[-_. ]?key|secret[-_. ]?key|session[-_. ]?id|jsessionid|phpsessid|sessid|sid|session|csrf(?:[-_. ]?token)?|remember[-_. ]?me|credentials?|auth|otp|totp|hotp|pin|cvv|cvc|signature|sig|nonce|response|phone|mobile|telephone|passport|cnic|ssn|iban)(?:s)?(?:(?-i:[A-Z])[A-Za-z0-9]*|[-_.][A-Za-z0-9]+|hash|value|cookie|header|field|key)*(?:\\?["'])?(?:\s*[:=]\s*|\s+is\s+))(\\?"[^"\r\n]*\\?"|\\?'[^'\r\n]*\\?'|[^\s,;}\]"']+)`)
	xmlSecretRe   = regexp.MustCompile(`(?i)<\s*((?:[A-Za-z0-9]+:)?[A-Za-z]*(?:password|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?token|client[-_]?secret|private[-_]?key|account[-_]?key|session[-_]?id|sid|credential|signature|otp|totp|pin|cvv|nonce|verification[-_]?code)[A-Za-z]*)\s*(?:\s[^>]*)?>[^<]+</\s*[^>]+>`)
	b64SlashRe    = regexp.MustCompile(`[A-Za-z0-9+]{8,}(?:/[A-Za-z0-9+]{4,})+={0,2}`)
	candidateRe   = regexp.MustCompile(`[A-Za-z0-9%_~+=\-]{4,}(?:\.[A-Za-z0-9%_~+=\-]{1,})*`)
	canaryRe      = regexp.MustCompile(`(?i)(?:canary[-_][A-Za-z0-9]{4,}|[A-Za-z0-9]{2,}canary|canary[A-Za-z0-9]{4,})`)
	methodRe      = regexp.MustCompile(`^[A-Z][A-Z0-9\-]{0,15}$`)
	hex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// foldRunes canonicalises lookalike and invisible
// characters before any shape check: fullwidth ASCII folds
// to ASCII (a fullwidth marker renders as the marker) and
// format characters (soft hyphen, bidi controls, variation
// selectors, tag characters, zero-width) are removed so
// they cannot split a marker past the checks or reorder
// displayed text. Ordinary control characters in prose
// are preserved (JSON escapes them; pinned by test).
func foldRunes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　' || r == '\u00a0' || r == '\u202f' ||
			r == '\u2007' || (r >= '\u2000' && r <= '\u200a'):
			// Unicode spaces are separators a reader sees;
			// "password\u00a0is\u00a0…" is the prose form.
			return ' '
		case (r >= 0x0300 && r <= 0x036f) ||
			(r >= 0x1ab0 && r <= 0x1aff) ||
			(r >= 0x1dc0 && r <= 0x1dff) ||
			(r >= 0x20d0 && r <= 0x20ff) ||
			(r >= 0xfe20 && r <= 0xfe2f):
			// Combining diacritical spliced into a label.
			return -1
		case r == '\u00ad' || r == '\u034f' || r == '\u061c' ||
			r == '\u2800' || (r >= '\ufff9' && r <= '\ufffc') ||
			(r >= '\U0001bca0' && r <= '\U0001bca3') ||
			(r >= '\U0001d173' && r <= '\U0001d17a') ||
			(r >= '\u115f' && r <= '\u1160') ||
			(r >= '\u17b4' && r <= '\u17b5') ||
			(r >= '\u180b' && r <= '\u180f') ||
			(r >= '\u200b' && r <= '\u200f') ||
			(r >= '\u202a' && r <= '\u202e') ||
			(r >= '\u2060' && r <= '\u206f') ||
			r == '\u3164' || (r >= '\ufe00' && r <= '\ufe0f') ||
			r == '\ufeff' || r == '\uffa0' ||
			(r >= '\U000e0000' && r <= '\U000e01ef'):
			return -1
		default:
			return r
		}
	}, s)
}

// scrubText replaces secret-shaped substrings of s with
// {redacted}, leaving ordinary prose untouched.
func scrubText(s string) string {
	s = foldRunes(s)
	// Wave4: encoded spellings are judged decoded, as in
	// the report scrubber — %70assword=, &#112;assword=
	// and \u0070assword= are the label, not prose. Space
	// spellings stay encoded so URL boundaries survive.
	for i := 0; i < 4; i++ {
		decoded := decodeEncodedASCII(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	s = foldIfSensitive(s)
	lower := strings.ToLower(s)
	if strings.Contains(lower, "private key") {
		s = privateKeyRe.ReplaceAllString(s, redacted)
	}
	if strings.Contains(s, "<") {
		s = xmlSecretRe.ReplaceAllString(s, "<$1>"+redacted+"</$1>")
	}
	if strings.Contains(s, "://") || strings.Contains(s, "//") {
		s = urlInTextRe.ReplaceAllStringFunc(s, func(m string) string {
			trimmed := strings.TrimRight(m, ".,;:!?)]}\"'")
			return artifactURI(trimmed) + m[len(trimmed):]
		})
	}
	if strings.Contains(s, ":") {
		s = opaqueURIRe.ReplaceAllString(s, redacted)
	}
	if strings.Contains(s, "@") {
		s = userinfoRe.ReplaceAllString(s, redacted)
		s = emailRe.ReplaceAllString(s, redacted)
	}
	s = scrubPII(s)
	lower = strings.ToLower(s)
	// Whole headers: every Cookie pair and every
	// Authorization parameter is as secret as the first.
	if strings.Contains(lower, "cookie") {
		s = cookieHdrRe.ReplaceAllString(s, "$1$2"+redacted)
	}
	if strings.Contains(lower, "authorization") ||
		strings.Contains(lower, "authenticate") {
		s = authHdrRe.ReplaceAllString(s, "$1$2"+redacted)
	}
	if strings.Contains(lower, "bearer") || strings.Contains(lower, "basic") ||
		strings.Contains(lower, "digest") || strings.Contains(lower, "negotiate") ||
		strings.Contains(lower, "ntlm") ||
		strings.Contains(lower, "token") || strings.Contains(lower, "api") {
		s = bearerRe.ReplaceAllStringFunc(s, scrubBearerMatch)
	}
	if (strings.ContainsAny(s, "=:") || strings.Contains(lower, " is ")) &&
		hasSensitiveLabelStem(s, lower) {
		s = sensitiveKVRe.ReplaceAllStringFunc(s, scrubSensitiveKV)
	}
	// A base64 secret whose encoding contains '/' (the AWS
	// secret-key shape) must not slip past by being split
	// at the slashes. All three character classes, a
	// secret-sized length and a successful decode keep
	// ordinary routes in prose untouched.
	if !strings.Contains(s, "/") {
		return neutraliseClaimText(candidateRe.ReplaceAllStringFunc(s, scrubCandidate))
	}
	s = b64SlashRe.ReplaceAllStringFunc(s, func(m string) string {
		trimmed := strings.TrimRight(m, "=")
		if len(trimmed) < 32 || !hasUpperAndLower(trimmed) ||
			!strings.ContainsAny(trimmed, "0123456789") {
			return m
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
		} {
			if raw, err := enc.DecodeString(trimmed); err == nil && len(raw) >= 24 {
				return redacted
			}
		}
		return m
	})
	return neutraliseClaimText(candidateRe.ReplaceAllStringFunc(s, scrubCandidate))
}

// sensitiveLabelStems are substrings every sensitiveKVRe
// label alternative contains (lane X, 2026-12-25):
// password/passphrase/passport via "pass", api key via
// "key", verification/backup/recovery/auth code via
// "code", jsessionid via "session", phpsessid/sessid
// via "sid", totp/hotp via "otp",
// telephone via "phone", and so on. The monster pattern
// otherwise runs over any prose carrying a colon —
// including this package's own rule descriptions on
// every Marshal, which was most of scrubText's cost and
// made the fuzz seed baseline too slow for 15s.
var sensitiveLabelStems = []string{
	"auth", "cookie", "code", "pass", "pwd", "secret",
	"token", "key", "session", "sid", "csrf", "remember",
	"credential", "otp", "pin", "cvv", "cvc", "signature",
	"nonce", "phone", "mobile", "cnic", "ssn", "iban",
}

// hasSensitiveLabelStem reports whether lower (already
// lowercased, lookalike-folded text) can contain a
// sensitiveKVRe label. The two SimpleFold extras RE2's
// (?i) honours beyond ASCII case — long s for s and
// Kelvin sign for k — are normalised first so a
// "pa\u017f\u017fword=" label still reaches the pattern.
func hasSensitiveLabelStem(s, lower string) bool {
	if strings.ContainsAny(lower, "\u017f\u212a") {
		lower = strings.NewReplacer(
			"\u017f", "s", "\u212a", "k").Replace(lower)
	}
	for _, stem := range sensitiveLabelStems {
		if strings.Contains(lower, stem) {
			return true
		}
	}
	// Bare "sig" and "response" are labels too, but as
	// plain stems they fire on ordinary prose ("BOLA
	// signal:", "the response carries…") — this
	// package's own rule descriptions. Judge their
	// occurrences: a label occurrence is followed by a
	// separator, a suffix form, or a camelCase suffix,
	// never by a lowercase continuation ("signal",
	// "response carries").
	return labelOccurrence(s, lower, "sig") ||
		labelOccurrence(s, lower, "response")
}

// labelOccurrence reports whether stem occurs in lower
// in a position sensitiveKVRe could match as a label:
// followed by \s*[:=], \s+is\s+, an optional closing
// quote before those, a [-_.]word suffix, a glued
// hash/value/cookie/header/field/key suffix, or a
// camelCase suffix (uppercase in the original s).
// Non-ASCII s falls back to true: lowercasing may have
// shifted byte offsets, and the guard must never skip
// a possible label.
func labelOccurrence(s, lower, stem string) bool {
	for i := 0; i+len(stem) <= len(lower); {
		j := strings.Index(lower[i:], stem)
		if j < 0 {
			return false
		}
		at := i + j
		rest := lower[at+len(stem):]
		if rest == "" {
			return false
		}
		switch {
		case rest[0] == '=' || rest[0] == ':':
			return true
		case rest[0] == '-' || rest[0] == '_' || rest[0] == '.':
			if len(rest) > 1 && isLowerAlnum(rest[1]) {
				return true
			}
		case strings.HasPrefix(rest, "hash") ||
			strings.HasPrefix(rest, "value") ||
			strings.HasPrefix(rest, "cookie") ||
			strings.HasPrefix(rest, "header") ||
			strings.HasPrefix(rest, "field") ||
			strings.HasPrefix(rest, "key"):
			return true
		case rest[0] == ' ' || rest[0] == '\t' ||
			rest[0] == '"' || rest[0] == '\'' || rest[0] == '\\':
			trimmed := strings.TrimLeft(rest, " \t\"'\\")
			if strings.HasPrefix(trimmed, "=") ||
				strings.HasPrefix(trimmed, ":") ||
				strings.HasPrefix(trimmed, "is ") ||
				strings.HasPrefix(trimmed, "is\t") {
				return true
			}
		case 'a' <= rest[0] && rest[0] <= 'z':
			// Lowercase continuation: prose ("signal"),
			// unless the original carries a camelCase
			// suffix at this offset.
			if at+len(stem) < len(s) &&
				'A' <= s[at+len(stem)] && s[at+len(stem)] <= 'Z' {
				return true
			}
			if !isASCII(s) {
				return true
			}
		}
		i = at + 1
	}
	return false
}

func isLowerAlnum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// scrubSensitiveKV redacts a labelled value, keeping
// stoplist prose ("token=missing"), an already-redacted
// placeholder, and a numeric Digest/status response.
func scrubSensitiveKV(match string) string {
	parts := sensitiveKVRe.FindStringSubmatch(match)
	if parts == nil {
		return match
	}
	bare := strings.Trim(parts[2], "\\\"'")
	if strings.HasPrefix(bare, redacted) {
		return match
	}
	switch strings.ToLower(bare) {
	case "missing", "absent", "none", "null", "nil", "true",
		"false", "present", "observed", "required", "invalid",
		"expired", "redacted", "unknown", "empty", "unset",
		"n/a", "yes", "no", "verified", "valid", "checked",
		"ok", "bearer", "basic":
		return match
	}
	if strings.Contains(strings.ToLower(parts[1]), "response") &&
		isAllDigits(bare) {
		return match
	}
	return parts[1] + redacted
}

func isAllDigits(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// decodeEncodedASCII decodes one pass of percent, numeric
// entity and JSON/JS escape spellings of printable ASCII.
// Space spellings decode too (password%20is%20… is the
// prose form); a %20 inside a URL then splits it, and the
// remainder is still judged by the labelled/URL passes.
func decodeEncodedASCII(s string) string {
	if !strings.ContainsAny(s, "%&\\") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseInt(s[i+1:i+3], 16, 32); err == nil &&
				v >= 0x20 && v <= 0x7e {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		if c == '&' && i+2 < len(s) && s[i+1] == '#' {
			end := strings.IndexByte(s[i:], ';')
			if end < 0 || end > 10 {
				// Numeric references parse without the
				// semicolon in HTML text: &#112assword.
				end = 2
				for end < len(s)-i && end <= 10 &&
					(('0' <= s[i+end] && s[i+end] <= '9') ||
						('a' <= s[i+end] && s[i+end] <= 'f') ||
						('A' <= s[i+end] && s[i+end] <= 'F') ||
						s[i+end] == 'x' || s[i+end] == 'X') {
					end++
				}
				// A trailing letter that is not a hex
				// digit belongs to the label, not the
				// reference; the value check below
				// rejects overlong digit runs.
				for end > 2 {
					body := s[i+2 : i+end]
					base := 10
					if strings.HasPrefix(body, "x") || strings.HasPrefix(body, "X") {
						body, base = body[1:], 16
					}
					if v, err := strconv.ParseInt(body, base, 32); err == nil &&
						v >= 0x20 && v <= 0x7e {
						break
					}
					end--
				}
			}
			if end > 2 && end <= 10 {
				body := s[i+2 : i+end]
				base := 10
				if strings.HasPrefix(body, "x") || strings.HasPrefix(body, "X") {
					body, base = body[1:], 16
				}
				if v, err := strconv.ParseInt(body, base, 32); err == nil &&
					v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += end
					if i < len(s) && s[i] == ';' {
						i++
					}
					continue
				}
			}
		}
		if c == '\\' && i+2 < len(s) && s[i+1] == 'u' && s[i+2] == '{' {
			if end := strings.IndexByte(s[i:], '}'); end > 3 && end <= 10 {
				if v, err := strconv.ParseInt(s[i+3:i+end], 16, 32); err == nil &&
					v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += end + 1
					continue
				}
			}
		}
		if c == '\\' && i+1 < len(s) &&
			(s[i+1] == 'u' || s[i+1] == 'x' || s[i+1] == 'U') {
			n := 4
			if s[i+1] == 'x' {
				n = 2
			}
			if s[i+1] == 'U' {
				n = 8
			}
			if i+2+n <= len(s) {
				if v, err := strconv.ParseInt(s[i+2:i+2+n], 16, 32); err == nil &&
					v >= 0x20 && v <= 0x7e {
					b.WriteByte(byte(v))
					i += 2 + n
					continue
				}
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// scrubCandidate judges one token-shaped substring, redacting
// only the secret-shaped dot/hyphen/underscore part when the
// whole is ordinary structure (a field path, a slug).
func scrubCandidate(candidate string) string {
	// Lane X fast path: a candidate under 8 bytes with
	// no % cannot be secretish — canary and known-prefix
	// shapes need >= 8, JWT/hex/base64/token-segment
	// shapes more, the candidate charset carries no @
	// for the email shape, and its separator parts are
	// shorter still (already skipped below at < 8).
	if len(candidate) < 8 && !strings.Contains(candidate, "%") {
		return candidate
	}
	if secretish(candidate, 0) {
		return redacted
	}
	for _, sep := range []string{".", "-", "_"} {
		if strings.Contains(candidate, sep) {
			parts := strings.Split(candidate, sep)
			changed := false
			for i, part := range parts {
				if len(part) >= 8 && secretish(part, 0) {
					parts[i] = redacted
					changed = true
				}
			}
			if changed {
				return strings.Join(parts, sep)
			}
		}
	}
	return candidate
}

var secretPrefixes = []string{
	"sk-", "sk_live", "sk_test", "rk_live", "rk_test",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"xapp-", "hf_", "npm_", "pypi-", "dop_v1_", "gsk_",
	"sg.", "ya29.", "gocspx-",
	"akia", "asia", "abia", "acca", "aiza", "-----begin",
	"age-secret-key-", "shpat_", "sq0atp-", "xai-",
	"lin_api_", "pplx-", "tvly-", "whsec_",
}

// secretish reports whether s is shaped like a secret, token
// or planted canary marker, in raw or encoded spelling.
func secretish(s string, depth int) bool {
	if s == "" || depth > 3 {
		return false
	}
	lower := strings.ToLower(s)
	if canaryRe.MatchString(s) {
		return true
	}
	// Unsigned JWT (header.payload, empty signature) and
	// PASETO shapes: candidate splitting drops the trailing
	// dot, so judge the two-part form here.
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") >= 1 &&
		len(s) >= 24 {
		return true
	}
	if len(s) > 24 && (strings.HasPrefix(lower, "v1.local.") ||
		strings.HasPrefix(lower, "v2.local.") ||
		strings.HasPrefix(lower, "v3.local.") ||
		strings.HasPrefix(lower, "v4.local.") ||
		strings.HasPrefix(lower, "v1.public.") ||
		strings.HasPrefix(lower, "v2.public.") ||
		strings.HasPrefix(lower, "v3.public.") ||
		strings.HasPrefix(lower, "v4.public.")) {
		return true
	}
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lower, prefix) && len(s) > len(prefix)+4 {
			return true
		}
	}
	if strings.Contains(s, "%") {
		if decoded, err := url.PathUnescape(s); err == nil && decoded != s {
			if secretish(decoded, depth+1) {
				return true
			}
			// A decoded separator means a token was glued
			// into one segment; judge the parts.
			for _, part := range strings.FieldsFunc(decoded, func(r rune) bool {
				return r == '/' || r == '\\' || r == ' ' || r == '=' || r == '&' || r == '?'
			}) {
				if secretish(part, depth+1) {
					return true
				}
			}
		}
	}
	if models.IsTokenPathSegment(s) {
		return true
	}
	// Standard base64 (with +/=) of something secret-shaped:
	// long, mixed-case and decodable. Upper-case snake_case
	// identifiers (rule IDs) also decode as base64url, so a
	// single letter class never qualifies on its own.
	trimmed := strings.TrimRight(s, "=")
	if len(trimmed) >= 24 && mixedClasses(trimmed) &&
		(hasUpperAndLower(trimmed) || strings.ContainsAny(s, "+/=")) {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if raw, err := enc.DecodeString(trimmed); err == nil && len(raw) >= 16 {
				return true
			}
		}
	}
	return false
}

func hasUpperAndLower(s string) bool {
	var upper, lower bool
	for i := 0; i < len(s); i++ {
		upper = upper || ('A' <= s[i] && s[i] <= 'Z')
		lower = lower || ('a' <= s[i] && s[i] <= 'z')
	}
	return upper && lower
}

func mixedClasses(s string) bool {
	var upper, lower, digit bool
	for i := 0; i < len(s); i++ {
		switch {
		case 'A' <= s[i] && s[i] <= 'Z':
			upper = true
		case 'a' <= s[i] && s[i] <= 'z':
			lower = true
		case '0' <= s[i] && s[i] <= '9':
			digit = true
		}
	}
	return (upper && lower) || (digit && (upper || lower))
}

// truncateRunes bounds s to max runes, marking the cut.
func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + "…"
}

// preBound caps the scan cost of a huge input before
// scrubbing; anything past the cap is dropped anyway.
func preBound(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.ToValidUTF8(s, "�")
}

// cleanFreeText scrubs and bounds prose, preserving its
// whitespace and control characters (JSON escapes them).
// Bidi and format characters are folded away in scrubText.
func cleanFreeText(s string, max int) string {
	return truncateRunes(scrubText(preBound(s, 16384)), max)
}

// cleanSingleLine canonicalises a structural field: one
// line, collapsed padding, no zero-width or control
// characters, scrubbed and bounded.
func cleanSingleLine(s string, max int) string {
	s = preBound(s, 4096)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\ufeff' || (r >= '\u200b' && r <= '\u200f'):
			return -1
		case unicode.IsSpace(r) || unicode.IsControl(r):
			return ' '
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(scrubText(s), max)
}

func cleanLabel(s, fallback string) string {
	if cleaned := cleanSingleLine(s, maxLabelLen); cleaned != "" {
		return cleaned
	}
	return fallback
}

// cleanMethod normalises an HTTP method: padding and case
// are canonicalised, anything that is not a method token
// (including a planted secret) becomes UNKNOWN.
func cleanMethod(method string) string {
	fields := strings.Fields(cleanSingleLine(method, 64))
	if len(fields) == 0 {
		return "UNKNOWN"
	}
	upper := strings.ToUpper(fields[0])
	if !methodRe.MatchString(upper) || secretish(upper, 0) {
		return "UNKNOWN"
	}
	return upper
}

func cleanEnum(s string, allowed map[string]bool, fallback string) string {
	lower := strings.ToLower(cleanSingleLine(s, 64))
	if allowed[lower] {
		return lower
	}
	return fallback
}

func cleanLevel(level string) string {
	return cleanEnum(level, map[string]bool{
		"none": true, "note": true, "warning": true, "error": true,
	}, "note")
}

func clampStatus(status int) int {
	if status < 0 || status > 999 {
		return 0
	}
	return status
}

func clampOccurrences(n int) int {
	if n < 0 {
		return 0
	}
	if n > 1000000 {
		return 1000000
	}
	return n
}

// cleanIdentities canonicalises an identity list: cleaned,
// deduplicated, sorted and capped, never nil. The second
// return counts distinct identities the caps omitted
// (lane J 2026-12-31: disclosed, never silent).
func cleanIdentities(identities []string) ([]string, int) {
	omitted := 0
	if len(identities) > maxIdentityIn {
		omitted += len(identities) - maxIdentityIn
		identities = identities[:maxIdentityIn]
	}
	seen := map[string]bool{}
	out := []string{}
	for _, identity := range identities {
		cleaned := cleanSingleLine(identity, 128)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	sort.Strings(out)
	if len(out) > maxIdentities {
		omitted += len(out) - maxIdentities
		out = out[:maxIdentities]
	}
	return out, omitted
}

// cleanPath renders a decoded URL path safe: token-shaped
// segments fold to {redacted} (models rule plus the wider
// scrub), unsafe bytes percent-encode, length is bounded.
func cleanPath(path string) string {
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	var b strings.Builder
	for i, segment := range segments {
		if i > 0 {
			b.WriteByte('/')
		}
		if b.Len() > 1024 {
			b.WriteString("{truncated}")
			break
		}
		if segment == "." || segment == ".." {
			// Dot segments in a machine-consumed artifact
			// URI traverse out of the scanned tree.
			segment = "{redacted}"
			b.WriteString(encodePathSegment(segment))
			continue
		}
		segment = models.FoldPathSegment(segment)
		segment = scrubText(preBound(segment, 1024))
		segment = truncateRunes(segment, 128)
		b.WriteString(encodePathSegment(segment))
	}
	if b.Len() == 0 {
		return "/"
	}
	return b.String()
}

func encodePathSegment(segment string) string {
	var b strings.Builder
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
			('0' <= c && c <= '9') ||
			strings.ContainsRune("-._~!$()*+,;=:@{}", rune(c)) && c != '@' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func cleanHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") {
		// IPv6 literal: hex, colons and dots only.
		if end := strings.Index(host, "]"); end > 0 {
			inner := host[1:end]
			for i := 0; i < len(inner); i++ {
				c := inner[i]
				if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || c == ':' || c == '.') {
					return "redacted"
				}
			}
			return host[:end+1] + cleanPort(host[end+1:])
		}
		return "redacted"
	}
	name, port := host, ""
	if i := strings.LastIndex(host, ":"); i >= 0 {
		name, port = host[:i], host[i:]
	}
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if !validHostLabel(label) || secretish(label, 0) {
			// Only LDH labels survive: a label carrying
			// "=value", an underscore or a lookalike
			// unicode letter is not a host a reader can
			// trust, and may be a secret in host position.
			labels[i] = "redacted"
		}
	}
	return strings.Join(labels, ".") + cleanPort(port)
}

func validHostLabel(label string) bool {
	if label == "" || len(label) > 63 ||
		label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !(('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func cleanPort(port string) string {
	if port == "" {
		return ""
	}
	n, err := strconv.Atoi(strings.TrimPrefix(port, ":"))
	if err != nil || n < 0 || n > 65535 {
		return ""
	}
	return ":" + strconv.Itoa(n)
}

// artifactURI renders a request URL as a SARIF artifact
// location: http/https only, userinfo/query/fragment
// dropped, host labels and path segments scrubbed and
// encoded, bounded. Anything else renders its cleaned
// path or "/".
func artifactURI(rawURL string) string {
	// Browsers read backslashes as slashes in special
	// schemes: https:\\user:pass@host is an authority,
	// not a path segment carrying the password.
	rawURL = strings.ReplaceAll(
		strings.TrimSpace(preBound(rawURL, 8192)), "\\", "/")
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "" && scheme != "http" && scheme != "https" {
		return "/"
	}
	path := cleanPath(parsed.Path)
	if parsed.Host == "" {
		return path
	}
	host := cleanHost(parsed.Host)
	if scheme == "" {
		return "//" + host + path
	}
	return scheme + "://" + host + path
}

// artifactPath is the cleaned path component of a URL,
// always rooted, for logical locations.
func artifactPath(rawURL string) string {
	parsed, err := url.Parse(strings.ReplaceAll(
		strings.TrimSpace(preBound(rawURL, 8192)), "\\", "/"))
	if err != nil {
		return "/"
	}
	if scheme := strings.ToLower(parsed.Scheme); scheme != "" &&
		scheme != "http" && scheme != "https" {
		return "/"
	}
	path := cleanPath(parsed.Path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

// endpointName renders "METHOD /path" with both halves
// canonicalised; never the raw URL.
func endpointName(method, rawURL string) string {
	return cleanMethod(method) + " " + artifactPath(rawURL)
}

// subjectParts splits a signal subject or operation into a
// safe artifact URI and a logical-location name.
func subjectParts(subject string) (artifact, logical string) {
	cleaned := cleanSingleLine(subject, maxLabelLen)
	if cleaned == "" {
		return "/", "/"
	}
	fields := strings.Fields(cleaned)
	if len(fields) >= 2 {
		method := cleanMethod(fields[0])
		rest := strings.Join(fields[1:], " ")
		if method != "UNKNOWN" || fields[0] == "UNKNOWN" {
			if strings.Contains(rest, "://") {
				return artifactURI(rest), method + " " + artifactPath(rest)
			}
			if strings.HasPrefix(rest, "/") {
				return artifactURI(rest), method + " " + artifactPath(rest)
			}
		}
	}
	if strings.Contains(cleaned, "://") {
		uri := artifactURI(cleaned)
		return uri, uri
	}
	if strings.HasPrefix(cleaned, "/") {
		path := artifactPath(cleaned)
		return path, path
	}
	// Free-text subject: no URI to point at.
	return "/", cleaned
}

func cleanOperation(operation string) string {
	_, logical := subjectParts(operation)
	return logical
}

// fingerprint is the stable dedupe key for one result.
// Parts are length-prefixed so boundaries cannot collide,
// and callers pass only cleaned/redacted values, so a
// secret riding in a query string cannot change (or be
// brute-forced from) the fingerprint.
func fingerprint(parts ...string) string {
	var b strings.Builder
	for _, part := range parts {
		fmt.Fprintf(&b, "%d:%s;", len(part), part)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func fingerprintOf(r Result) string {
	return r.Fingerprints["b0la/v1"]
}

func canonicalResult(r Result) string {
	data, err := json.Marshal(r)
	if err != nil {
		return r.RuleID + "|" + fingerprintOf(r) + "|" + r.Message.Text
	}
	return string(data)
}

// sortAndDedupeResults orders results by rule, fingerprint
// and finally full canonical form (so same-fingerprint
// results are input-order independent) and collapses exact
// duplicates.
func sortAndDedupeResults(results []Result) []Result {
	type keyed struct {
		result Result
		key    string
	}
	seen := map[string]bool{}
	unique := make([]keyed, 0, len(results))
	for _, result := range results {
		key := canonicalResult(result)
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, keyed{result, key})
	}
	sort.SliceStable(unique, func(i, j int) bool {
		a, b := unique[i].result, unique[j].result
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if fa, fb := fingerprintOf(a), fingerprintOf(b); fa != fb {
			return fa < fb
		}
		return unique[i].key < unique[j].key
	})
	out := make([]Result, 0, len(unique))
	for _, item := range unique {
		out = append(out, item.result)
	}
	return out
}

// --- Marshal-time normalisation ---------------------------
// Marshal is the last line of defence: even a hand-built Log
// marshals to a structurally valid, secret-free SARIF
// document (never "null", never an undeclared rule, invalid
// level, empty message/URI or non-hex fingerprint).

func cleanRuleID(id string) string {
	id = preBound(id, 4096)
	if canaryRe.MatchString(id) {
		return "REDACTED"
	}
	cleaned := strings.ToUpper(cleanSingleLine(id, 128))
	var b strings.Builder
	for _, r := range cleaned {
		if ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') ||
			r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_.-")
	if out == "" {
		return "UNKNOWN_RULE"
	}
	return neutraliseClaimRuleID(out)
}

func levelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}

func sanitizePropertyValue(value any, depth int) (any, bool) {
	if depth > 4 {
		return nil, false
	}
	switch v := value.(type) {
	case nil:
		return nil, false
	case string:
		return cleanFreeText(v, maxPropertyLen), true
	case bool:
		return v, true
	case int:
		return v, true
	case int8:
		return int64(v), true
	case int16:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return uint64(v), true
	case uint8:
		return uint64(v), true
	case uint16:
		return uint64(v), true
	case uint32:
		return uint64(v), true
	case uint64:
		return v, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, true
		}
		return f, true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, true
		}
		if f, err := v.Float64(); err == nil &&
			!math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
		return nil, false
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, true
		}
		return v, true
	case []string:
		out := make([]any, 0, len(v))
		for _, item := range v {
			if len(out) >= maxIdentities {
				break
			}
			out = append(out, cleanSingleLine(item, 128))
		}
		return out, true
	case []any:
		out := []any{}
		for _, item := range v {
			if len(out) >= maxIdentities {
				break
			}
			if cleaned, ok := sanitizePropertyValue(item, depth+1); ok {
				out = append(out, cleaned)
			}
		}
		return out, true
	case map[string]any:
		return sanitizeProperties(v, depth+1), true
	default:
		return nil, false
	}
}

// sensitiveKeyName reports whether a property key names
// credential material (password, api_key, authToken,
// client-secret, ...). Such a value is secret by name,
// whatever its shape or type, so it is redacted without
// judging the value. Word parts are split on separators
// and camel-case transitions, so "secretary" and "author"
// do not qualify.
func sensitiveKeyName(key string) bool {
	var parts []string
	var part strings.Builder
	flush := func() {
		if part.Len() > 0 {
			parts = append(parts, strings.ToLower(part.String()))
			part.Reset()
		}
	}
	runes := []rune(key)
	for i, r := range runes {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			if unicode.IsUpper(r) && part.Len() > 0 &&
				(unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1])) {
				flush()
			}
			part.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	// Plural parts name the same secret (2026-12-29c);
	// normalise before judging, so backup+codes and
	// api+keys pair up as their singular forms do.
	for i, p := range parts {
		switch p {
		case "codes", "keys", "tokens", "passwords", "secrets":
			parts[i] = p[:len(p)-1]
		}
	}
	for i, p := range parts {
		switch p {
		case "password", "passwd", "pwd", "passphrase", "secret", "token",
			"authorization", "cookie", "session", "credential",
			"credentials", "auth", "apikey", "privatekey",
			"otp", "totp", "hotp", "pin", "cvv", "cvc", "signature", "sig",
			"sid", "sessid", "jsessionid", "phpsessid", "sessionid",
			"nonce", "remember", "phone", "mobile", "telephone",
			"passport", "cnic", "ssn", "iban",
			"accountkey", "accesskey", "secretkey", "signingkey",
			"encryptionkey", "licensekey", "masterkey",
			"verificationcode", "backupcode", "recoverycode",
			"passcode", "accesscode", "logincode",
			"authtoken", "clientsecret", "accesstoken",
			"refreshtoken", "idtoken", "sessiontoken", "csrftoken":
			return true
		case "api", "private", "signing", "access", "encryption",
			"account", "license", "activation", "product",
			"master", "ssh":
			if i+1 < len(parts) && (parts[i+1] == "key" ||
				(p == "access" && parts[i+1] == "code")) {
				return true
			}
		case "login", "pass":
			// loginCode / passCode (review 2026-12-29).
			if i+1 < len(parts) && parts[i+1] == "code" {
				return true
			}
		case "verification", "backup", "recovery", "mfa",
			"security", "confirmation", "sms", "email",
			"authenticator":
			if i+1 < len(parts) && parts[i+1] == "code" {
				return true
			}
		}
	}
	return false
}

func sanitizeProperties(properties map[string]any, depth int) map[string]any {
	out := map[string]any{}
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if len(out) >= 64 {
			break
		}
		cleanedKey := cleanSingleLine(key, 64)
		if cleanedKey == "" {
			continue
		}
		// Lane H 2026-12-25: variant/nested honesty
		// claims are dropped; normalizeResult forces
		// the one top-level pair.
		if honestyPropertyKey(cleanedKey) ||
			claimPropertyValue(cleanedKey, properties[key]) {
			continue
		}
		if sensitiveKeyName(cleanedKey) {
			out[cleanedKey] = redacted
			continue
		}
		if value, ok := sanitizePropertyValue(properties[key], depth); ok {
			out[cleanedKey] = value
		}
	}
	return out
}

func normalizeResult(result Result) Result {
	result.RuleID = canonicalHonestyRuleID(cleanRuleID(result.RuleID))
	// Lane E 2026-12-23: a supplied ruleIndex is stale
	// the moment rules are sorted/deduped, so it is
	// dropped here and recomputed in normalizeLog once
	// the final rules array is known. Kind is the SARIF
	// result kind enum; anything else is a failure.
	result.RuleIndex = nil
	result.Kind = cleanEnum(result.Kind, map[string]bool{
		"notapplicable": true, "pass": true, "fail": true,
		"review": true, "open": true, "informational": true,
	}, "fail")
	if result.Kind == "notapplicable" {
		result.Kind = "notApplicable"
	}
	result.Level = cleanLevel(result.Level)
	message := cleanFreeText(result.Message.Text, maxMessageLen)
	if strings.TrimSpace(message) == "" {
		message = "result recorded"
	}
	result.Message = Text{message}
	if len(result.Locations) == 0 {
		result.Locations = []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: "/"},
				Region:           &Region{StartLine: 1}},
			LogicalLocations: []LogicalLocation{{Name: "UNKNOWN /", Kind: "function"}},
		}}
	}
	// Lane J 2026-12-31: location caps disclose their
	// omission on the result (below), never silently.
	locationsOmitted := 0
	if len(result.Locations) > 4 {
		locationsOmitted += len(result.Locations) - 4
		result.Locations = result.Locations[:4]
	}
	for i := range result.Locations {
		location := &result.Locations[i]
		uri := strings.TrimSpace(preBound(
			location.PhysicalLocation.ArtifactLocation.URI, 8192))
		switch {
		case uri == "":
			uri = "/"
		case strings.HasPrefix(uri, "\\\\"):
			uri = artifactURI("//" + strings.TrimLeft(uri, "\\"))
		case strings.Contains(uri, "://") || strings.HasPrefix(uri, "/") ||
			strings.HasPrefix(uri, "//"):
			uri = artifactURI(uri)
		case isAuthorityLike(uri):
			// user:pass@host/x with no scheme is an
			// authority, not a relative path: the
			// password must not ride through encoded.
			uri = artifactURI("//" + uri)
		case strings.Contains(uri, " "):
			uri, _ = subjectParts(uri)
		default:
			// Relative artifact path: drop query/fragment,
			// scrub and encode segments.
			if cut := strings.IndexAny(uri, "?#"); cut >= 0 {
				uri = uri[:cut]
			}
			uri = cleanPath(uri)
		}
		location.PhysicalLocation.ArtifactLocation.URI = uri
		// Lane E 2026-12-23: region.startLine must be
		// >= 1 for code-scanning ingestion; a missing,
		// zero or absurd region is repaired, not shipped.
		if location.PhysicalLocation.Region == nil ||
			location.PhysicalLocation.Region.StartLine < 1 {
			location.PhysicalLocation.Region = &Region{StartLine: 1}
		} else if location.PhysicalLocation.Region.StartLine > 1000000000 {
			location.PhysicalLocation.Region = &Region{StartLine: 1000000000}
		}
		if len(location.LogicalLocations) == 0 {
			location.LogicalLocations = []LogicalLocation{{Name: "UNKNOWN /", Kind: "function"}}
		}
		if len(location.LogicalLocations) > 4 {
			locationsOmitted += len(location.LogicalLocations) - 4
			location.LogicalLocations = location.LogicalLocations[:4]
		}
		for j := range location.LogicalLocations {
			logical := &location.LogicalLocations[j]
			logical.Name = cleanLabel(logical.Name, "UNKNOWN /")
			logical.Kind = cleanLabel(logical.Kind, "function")
		}
	}
	fingerprints := map[string]string{}
	// Sorted keys: spellings that canonicalise to one key
	// resolve deterministically, never by map order.
	fingerprintKeys := make([]string, 0, len(result.Fingerprints))
	for key := range result.Fingerprints {
		fingerprintKeys = append(fingerprintKeys, key)
	}
	sort.Strings(fingerprintKeys)
	for _, key := range fingerprintKeys {
		value := result.Fingerprints[key]
		cleanedKey := cleanSingleLine(key, 64)
		if cleanedKey == "" {
			continue
		}
		// Lane H 2026-12-25: variant/nested honesty
		// claims are dropped; normalizeResult forces
		// the one top-level pair.
		if honestyPropertyKey(cleanedKey) {
			continue
		}
		if !hex64Re.MatchString(value) {
			// Derive from cleaned fields only: hashing
			// the supplied value would publish a
			// brute-forceable hash of a possible secret.
			value = fingerprint(result.RuleID, result.Message.Text,
				result.Locations[0].PhysicalLocation.ArtifactLocation.URI,
				cleanedKey)
		}
		fingerprints[cleanedKey] = value
	}
	if _, ok := fingerprints["b0la/v1"]; !ok {
		fingerprints["b0la/v1"] = fingerprint(result.RuleID, result.Message.Text,
			result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	result.Fingerprints = fingerprints
	result.Properties = sanitizeProperties(result.Properties, 0)
	// Lane AJ 2026-12-24 + lane H 2026-12-25: nothing
	// this package marshals is an oracle-confirmed or
	// authenticated finding — it has no such input type
	// and stamps every run B0LA-HUNT3R — so the honesty
	// properties are forced false for every result,
	// whatever rule ID or key spelling a hand-built Log
	// claimed them under.
	result.Properties["isFinding"] = false
	result.Properties["authenticatedFinding"] = false
	if locationsOmitted > 0 {
		result.Properties["locationsOmitted"] = locationsOmitted
	} else {
		delete(result.Properties, "locationsOmitted")
	}
	if reportedOmittedCount(result.Properties, "identitiesOmitted") == 0 {
		delete(result.Properties, "identitiesOmitted")
	}
	capHonestyLevelKind(&result)
	return result
}

// isAuthorityLike reports whether a scheme-less URI
// carries userinfo in its first segment.
func isAuthorityLike(uri string) bool {
	first := uri
	if i := strings.Index(uri, "/"); i >= 0 {
		first = uri[:i]
	}
	return strings.Contains(first, "@")
}

var pascalNameRe = regexp.MustCompile(`^[A-Z][a-z]+(?:[A-Z][a-z]+|[0-9]+)*$`)

func normalizeRule(rule Rule) Rule {
	rule.ID = canonicalHonestyRuleID(cleanRuleID(rule.ID))
	// A PascalCase rule name is an identifier, not a
	// secret: the long camelCase names this package emits
	// (ExcessiveDataExposureSensitiveField) are base64-
	// shaped enough for the generic scrub to redact them.
	// Anything else goes through the full label scrub.
	if name := strings.Join(strings.Fields(
		preBound(rule.Name, 4096)), " "); pascalNameRe.MatchString(name) &&
		len(name) <= 128 && !canaryRe.MatchString(name) {
		rule.Name = name
	} else {
		rule.Name = cleanLabel(rule.Name, rule.ID)
	}
	rule.ShortDescription = Text{cleanLabel(rule.ShortDescription.Text,
		"Access-control result "+rule.ID+".")}
	rule.FullDescription = Text{cleanFreeText(rule.FullDescription.Text, maxMessageLen)}
	if strings.TrimSpace(rule.FullDescription.Text) == "" {
		rule.FullDescription = rule.ShortDescription
	}
	rule.DefaultConfiguration.Level = cleanLevel(rule.DefaultConfiguration.Level)
	// Lane H: a declared known/signal rule defaults at
	// most at its builder level, like its results.
	probe := Result{RuleID: rule.ID, Level: rule.DefaultConfiguration.Level}
	capHonestyLevelKind(&probe)
	rule.DefaultConfiguration.Level = probe.Level
	return rule
}

// truncationProperties is the run-level disclosure for
// capped output (lane J 2026-12-31): nil when nothing
// was omitted, so a complete log carries no claim.
func truncationProperties(resultsOmitted, rulesOmitted, runsOmitted int) map[string]any {
	if resultsOmitted <= 0 && rulesOmitted <= 0 && runsOmitted <= 0 {
		return nil
	}
	props := map[string]any{"truncated": true}
	if resultsOmitted > 0 {
		props["resultsOmitted"] = resultsOmitted
	}
	if rulesOmitted > 0 {
		props["rulesOmitted"] = rulesOmitted
	}
	if runsOmitted > 0 {
		props["runsOmitted"] = runsOmitted
	}
	return props
}

// runsOmittedFor attaches the runs-cap disclosure to the
// first emitted run only.
func runsOmittedFor(runIdx, runsOmitted int) int {
	if runIdx == 0 {
		return runsOmitted
	}
	return 0
}

// reportedOmitted reads a builder-recorded resultsOmitted
// count off a run's properties, clamped to a sane range.
func reportedOmitted(props map[string]any) int {
	return reportedOmittedCount(props, "resultsOmitted")
}

func reportedOmittedCount(props map[string]any, key string) int {
	if props == nil {
		return 0
	}
	var n float64
	switch v := props[key].(type) {
	case int:
		n = float64(v)
	case int64:
		n = float64(v)
	case float64:
		n = v
	default:
		return 0
	}
	if n <= 0 || math.IsNaN(n) {
		return 0
	}
	if n > 1e9 {
		return 1000000000
	}
	return int(n)
}

func normalizeLog(log *Log) *Log {
	out := &Log{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
	}
	var runs []Run
	if log != nil {
		runs = log.Runs
	}
	if len(runs) == 0 {
		runs = []Run{{}}
	}
	// Lane J 2026-12-31: every cap below was silent, so a
	// partial log marshalled as if complete. Omitted
	// counts are disclosed on the run properties; a
	// builder-reported resultsOmitted (the builders cap
	// their input before this stage) is carried through.
	// A hand-built claim can only overstate omission —
	// claiming less completeness, never more.
	runsOmitted := 0
	if len(runs) > 16 {
		runsOmitted = len(runs) - 16
		runs = runs[:16]
	}
	for runIdx, run := range runs {
		resultsOmitted := reportedOmitted(run.Properties)
		scanResults := run.Results
		if len(scanResults) > maxScanResults {
			resultsOmitted += len(scanResults) - maxScanResults
			scanResults = scanResults[:maxScanResults]
		}
		results := make([]Result, 0, len(scanResults))
		for _, result := range scanResults {
			results = append(results, normalizeResult(result))
		}
		results = sortAndDedupeResults(results)
		if len(results) > maxResultsPerRun {
			// Bounded output even for a hand-built log;
			// sort order makes the kept set deterministic.
			resultsOmitted += len(results) - maxResultsPerRun
			results = results[:maxResultsPerRun]
		}

		ruleByID := map[string]Rule{}
		rulesOmitted := 0
		scanRules := run.Tool.Driver.Rules
		if len(scanRules) > maxScanRules {
			rulesOmitted += len(scanRules) - maxScanRules
			scanRules = scanRules[:maxScanRules]
		}
		for _, rule := range scanRules {
			normalized := normalizeRule(rule)
			if existing, ok := ruleByID[normalized.ID]; ok {
				// Order-independent choice among duplicates.
				a, _ := json.Marshal(existing)
				b, _ := json.Marshal(normalized)
				if string(b) < string(a) {
					ruleByID[normalized.ID] = normalized
				}
				continue
			}
			ruleByID[normalized.ID] = normalized
		}
		// Every result's rule is declared.
		for _, result := range results {
			if _, ok := ruleByID[result.RuleID]; !ok {
				ruleByID[result.RuleID] = normalizeRule(Rule{
					ID:                   result.RuleID,
					DefaultConfiguration: Configuration{Level: result.Level},
				})
			}
		}
		rules := make([]Rule, 0, len(ruleByID))
		for _, rule := range ruleByID {
			rules = append(rules, rule)
		}
		sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
		if len(rules) > maxRulesPerRun {
			rulesOmitted += len(rules) - maxRulesPerRun
			// Keep every rule a kept result references
			// first, then declared rules in ID order.
			used := map[string]bool{}
			for _, result := range results {
				used[result.RuleID] = true
			}
			kept := make([]Rule, 0, maxRulesPerRun)
			for _, rule := range rules {
				if used[rule.ID] && len(kept) < maxRulesPerRun {
					kept = append(kept, rule)
				}
			}
			for _, rule := range rules {
				if !used[rule.ID] && len(kept) < maxRulesPerRun {
					kept = append(kept, rule)
				}
			}
			sort.Slice(kept, func(i, j int) bool { return kept[i].ID < kept[j].ID })
			rules = kept
		}
		// Lane E 2026-12-23: ruleIndex is recomputed
		// against the final (sorted, capped) rules array;
		// a result whose rule was capped away carries no
		// index rather than a wrong one.
		ruleIndexByID := make(map[string]int, len(rules))
		for i, rule := range rules {
			ruleIndexByID[rule.ID] = i
		}
		for i := range results {
			if idx, ok := ruleIndexByID[results[i].RuleID]; ok {
				results[i].RuleIndex = &idx
			} else {
				results[i].RuleIndex = nil
			}
		}

		out.Runs = append(out.Runs, Run{
			Tool: Tool{Driver: Driver{
				Name:            "B0LA-HUNT3R",
				Version:         ToolVersion,
				InformationURI:  "https://github.com/juraijmughal378-png/b0la-hunt3r",
				Rules:           rules,
				FullDescription: Text{"The verification-first BOLA / access-control testing agent. No finding without proof."},
			}},
			Results: results,
			Properties: truncationProperties(resultsOmitted,
				rulesOmitted, runsOmittedFor(runIdx, runsOmitted)),
		})
	}
	return out
}

// scrubPII folds payment-card, SSN and IBAN shapes that
// validate (Luhn / SSA ranges / mod-97), so ordinary
// order numbers, dates and slugs survive.
func scrubPII(s string) string {
	if strings.ContainsAny(s, "0123456789") {
		s = cardRe.ReplaceAllStringFunc(s, func(m string) string {
			if validCard(m) {
				return redacted
			}
			return m
		})
		s = ssnRe.ReplaceAllStringFunc(s, func(m string) string {
			if validSSN(m) {
				return redacted
			}
			return m
		})
		s = ibanRe.ReplaceAllStringFunc(s, func(m string) string {
			if validIBAN(m) {
				return redacted
			}
			return m
		})
		s = cnicRe.ReplaceAllString(s, redacted)
	}
	if strings.Contains(s, "+") {
		s = phoneRe.ReplaceAllStringFunc(s, func(m string) string {
			digits := 0
			for i := 0; i < len(m); i++ {
				if m[i] >= '0' && m[i] <= '9' {
					digits++
				}
			}
			if digits >= 10 && digits <= 15 {
				return redacted
			}
			return m
		})
	}
	return s
}

func validCard(m string) bool {
	var digits []int
	for i := 0; i < len(m); i++ {
		if m[i] >= '0' && m[i] <= '9' {
			digits = append(digits, int(m[i]-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 ||
		digits[0] < 2 || digits[0] > 6 {
		return false
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if (len(digits)-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func validSSN(m string) bool {
	area := int(m[0]-'0')*100 + int(m[1]-'0')*10 + int(m[2]-'0')
	group := int(m[4]-'0')*10 + int(m[5]-'0')
	serial := int(m[7]-'0')*1000 + int(m[8]-'0')*100 +
		int(m[9]-'0')*10 + int(m[10]-'0')
	return area != 0 && area != 666 && area < 900 &&
		group != 0 && serial != 0
}

func validIBAN(m string) bool {
	m = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(m))
	if len(m) < 15 || len(m) > 34 {
		return false
	}
	rem := 0
	for _, c := range m[4:] + m[:4] {
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			v := int(c-'A') + 10
			rem = (rem*10 + v/10) % 97
			rem = (rem*10 + v%10) % 97
		}
	}
	return rem == 1
}

// foldIfSensitive folds lookalike spellings (Cyrillic/
// Greek confusables, circled and mathematical letters,
// small caps) to ASCII, word by word, but only for a
// word whose folded form carries a sensitive label or
// marker — ordinary non-Latin prose in the same field
// is never mangled.
func foldIfSensitive(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); {
		if !isWordRuneForFold(runes[i]) {
			b.WriteRune(runes[i])
			i++
			continue
		}
		j := i
		for j < len(runes) && isWordRuneForFold(runes[j]) {
			j++
		}
		word := string(runes[i:j])
		if folded, ok := sensitiveFold(word); ok {
			b.WriteString(folded)
		} else {
			b.WriteString(word)
		}
		i = j
	}
	return b.String()
}

func isWordRuneForFold(r rune) bool {
	// Lane J 2026-12-31: circled letters are category So,
	// not letters, so a circled label ("ⓟⓐⓢⓢ…") never
	// formed a word for the folder and leaked its value.
	return unicode.IsLetter(r) || unicode.IsDigit(r) ||
		(r >= 0x24b6 && r <= 0x24e9) ||
		r == '-' || r == '_' || r == '.' || r == '@' || r == '$'
}

// sensitiveFold returns the ASCII form of a word when
// that form carries a sensitive label: lookalike folding,
// separator stripping to an exact label (pass-word,
// session.id) and leetspeak (passw0rd, p@ssword, $ecret).
// Ordinary compound labels keep their spelling, and a
// canary marker is never mangled past the canary pass.
// Hoisted replacers (lane X, 2026-12-25): building a
// strings.Replacer per word was a quarter of
// normalizeLog's cost on a 10k-result hand-built log.
var (
	separatorStripper = strings.NewReplacer("-", "", "_", "", ".", "")
	leetReplacer      = strings.NewReplacer(
		"0", "o", "1", "i", "3", "e", "4", "a",
		"5", "s", "7", "t", "@", "a", "$", "s")
)

func sensitiveFold(word string) (string, bool) {
	folded, changed := foldLookalikes(word)
	if changed && sensitiveFoldedWord(folded) {
		return folded, true
	}
	if strings.Contains(strings.ToLower(folded), "canary") {
		return word, false
	}
	stripped := separatorStripper.Replace(folded)
	leet := leetReplacer.Replace(stripped)
	if leet != stripped && sensitiveFoldedWord(leet) {
		return leet, true
	}
	if stripped != word && exactSensitiveLabel(stripped) &&
		!compoundLabelSpelling(word) {
		return stripped, true
	}
	return word, false
}

func exactSensitiveLabel(s string) bool {
	switch strings.ToLower(s) {
	case "password", "passwd", "passphrase", "secret", "token",
		"apikey", "sessionid", "authorization", "cookie",
		"credential", "credentials", "signature", "bearer",
		"privatekey", "secretkey", "accesskey", "authtoken",
		"accesstoken", "refreshtoken", "clientsecret", "canary":
		return true
	}
	return false
}

// compoundLabelSpelling reports whether a separated
// word is already a normal compound label (api_key,
// auth-token, session.id, pass-word): the labelled pass
// owns those spellings, folding must not mangle them.
// Arbitrary splits (sec-ret, tok-en) are not compound
// spellings and still fold to the exact label.
func compoundLabelSpelling(word string) bool {
	parts := strings.FieldsFunc(strings.ToLower(word), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		switch part {
		case "api", "key", "auth", "token", "client", "secret",
			"session", "id", "pass", "word", "private", "access",
			"refresh", "signing", "encryption", "account",
			"license", "master", "verification", "code",
			"backup", "recovery", "remember", "me", "csrf",
			"credential", "credentials", "signature", "bearer",
			"password", "passwd", "passphrase", "cookie",
			"authorization", "sid", "nonce", "otp", "totp":
		default:
			return false
		}
	}
	return true
}

func sensitiveFoldedWord(folded string) bool {
	lower := strings.ToLower(folded)
	switch lower {
	case "api", "otp", "totp", "pin", "cvv", "cvc", "sig", "auth",
		"sid", "nonce", "iban", "cnic", "ssn", "phone":
		return true
	}
	for _, w := range []string{"password", "passwd", "passphrase",
		"secret", "token", "canary", "authorization", "cookie",
		"credential", "session", "private", "bearer", "apikey",
		"api-key", "api_key", "signature", "verification",
		"accountkey", "licensekey", "encryptionkey", "remember",
		"passport", "middleware", "jsessionid", "phpsessid"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u0405': 'S', '\u0455': 's', '\u0408': 'J', '\u0458': 'j',
	'\u04ba': 'H', '\u04bb': 'h', '\u0585': 'o', '\u03b2': 'B',
	'\u03ba': 'k', '\u03bd': 'v', '\u03c5': 'u', '\u03c9': 'w',
	'\u0433': 'r', '\u0454': 'e', '\u03b7': 'n',
	'\u0501': 'd',
	// Accented Latin-1 to base letter (lane J).
	'\u00e0': 'a', '\u00e1': 'a', '\u00e2': 'a', '\u00e3': 'a',
	'\u00e4': 'a', '\u00e5': 'a', '\u00e8': 'e', '\u00e9': 'e',
	'\u00ea': 'e', '\u00eb': 'e', '\u00ec': 'i', '\u00ed': 'i',
	'\u00ee': 'i', '\u00ef': 'i', '\u00f2': 'o', '\u00f3': 'o',
	'\u00f4': 'o', '\u00f5': 'o', '\u00f6': 'o', '\u00f9': 'u',
	'\u00fa': 'u', '\u00fb': 'u', '\u00fc': 'u', '\u00fd': 'y',
	'\u00ff': 'y', '\u00f1': 'n', '\u00e7': 'c',
	'\u00c0': 'A', '\u00c1': 'A', '\u00c2': 'A', '\u00c3': 'A',
	'\u00c4': 'A', '\u00c5': 'A', '\u00c8': 'E', '\u00c9': 'E',
	'\u00ca': 'E', '\u00cb': 'E', '\u00cc': 'I', '\u00cd': 'I',
	'\u00ce': 'I', '\u00cf': 'I', '\u00d2': 'O', '\u00d3': 'O',
	'\u00d4': 'O', '\u00d5': 'O', '\u00d6': 'O', '\u00d9': 'U',
	'\u00da': 'U', '\u00db': 'U', '\u00dc': 'U', '\u00dd': 'Y',
	'\u00d1': 'N', '\u00c7': 'C',
}

func foldLookalikes(s string) (string, bool) {
	// Lane X fast path: every lookalike mapping is
	// non-ASCII, so an all-ASCII word folds to itself.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s, false
	}
	changed := false
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		mapped := r
		switch {
		case r >= 0x24b6 && r <= 0x24cf: // circled A-Z
			mapped = 'A' + (r - 0x24b6)
		case r >= 0x24d0 && r <= 0x24e9: // circled a-z
			mapped = 'a' + (r - 0x24d0)
		default:
			if m, ok := confusableLatin[r]; ok {
				mapped = m
			} else if m, ok := mathAlphanumeric(r); ok {
				mapped = m
			}
		}
		if mapped != r {
			changed = true
		}
		b.WriteRune(mapped)
	}
	return b.String(), changed
}

func mathAlphanumeric(r rune) (rune, bool) {
	for _, start := range []rune{0x1d400, 0x1d434, 0x1d468,
		0x1d49c, 0x1d504, 0x1d538, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670} {
		if r >= start && r < start+26 {
			return 'A' + (r - start), true
		}
		if r >= start+26 && r < start+52 {
			return 'a' + (r - start - 26), true
		}
	}
	for _, start := range []rune{0x1d7ce, 0x1d7d8, 0x1d7e2,
		0x1d7ec, 0x1d7f6} {
		if r >= start && r < start+10 {
			return '0' + (r - start), true
		}
	}
	return r, false
}

// scrubBearerMatch redacts an auth-scheme value. Bearer/
// Basic values always go; Token/ApiKey space forms keep
// stoplist prose ("token missing", "api key expired").
func scrubBearerMatch(match string) string {
	parts := bearerRe.FindStringSubmatch(match)
	if parts == nil {
		return match
	}
	scheme := strings.ToLower(parts[1])
	rest := match[len(parts[1]):]
	if scheme != "bearer" && scheme != "basic" &&
		scheme != "digest" && scheme != "negotiate" && scheme != "ntlm" {
		trimmed := strings.TrimSpace(rest)
		if strings.HasPrefix(trimmed, ":") || strings.HasPrefix(trimmed, "=") {
			// "Token: …" / "apiKey=…" is a labelled value.
			return match
		}
	}
	value := strings.Trim(rest, " \t:=")
	if scheme != "bearer" && scheme != "basic" &&
		scheme != "digest" && scheme != "negotiate" && scheme != "ntlm" {
		switch strings.ToLower(value) {
		case "missing", "absent", "none", "present", "expired",
			"invalid", "required", "observed", "unknown",
			"empty", "unset", "redacted", "verified", "valid":
			return match
		}
	}
	return parts[1] + " " + redacted
}
