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
	maxLabelLen    = 256
	maxDetailLen   = 2048
	maxMessageLen  = 4096
	maxPropertyLen = 1024
	maxIdentities  = 32
	maxIdentityIn  = 4096
	redacted       = "{redacted}"
)

var (
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
	urlInTextRe  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	opaqueURIRe  = regexp.MustCompile(`(?i)\b(?:javascript|data|file|vbscript):[^\s"'<>]+`)
	emailRe      = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	bearerRe     = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]+`)
	cookieHdrRe  = regexp.MustCompile(`(?i)\b(set-cookie|cookie)(\s*:\s*)[^\s=;]+=[^\r\n]*`)
	authHdrRe    = regexp.MustCompile(`(?i)\b(proxy-authorization|authorization)(\s*:\s*)[^\r\n]+`)
	// Credential key=value in every spelling a recorded
	// exchange carries: bare, JSON-quoted (including
	// backslash-escaped), compound (auth_token, csrf-token,
	// x-api-key) and spaced (api key). The key and separator
	// survive; only the value is redacted.
	sensitiveKVRe = regexp.MustCompile(`(?i)((?:\\?["'])?(?:[A-Za-z0-9]+[-_])*(?:password|passwd|pwd|secret|token|api[-_ ]?key|client[-_ ]?secret|private[-_ ]?key|authorization|cookie|session(?:id)?|credential|auth)(?:[-_][A-Za-z0-9]+)*(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?)[^\s,;}\]"']+`)
	b64SlashRe    = regexp.MustCompile(`[A-Za-z0-9+]{8,}(?:/[A-Za-z0-9+]{4,})+={0,2}`)
	unicodeEscRe  = regexp.MustCompile(`[A-Za-z0-9_\-]*(?:\\u[0-9a-fA-F]{4}[A-Za-z0-9_\-]*)+`)
	htmlEntityRe  = regexp.MustCompile(`[A-Za-z0-9_\-]*(?:&#(?:x[0-9a-fA-F]+|[0-9]+);[A-Za-z0-9_\-]*)+`)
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
		case r == '　':
			return ' '
		case r == '\u00ad' || r == '\u034f' || r == '\u061c' ||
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
	s = privateKeyRe.ReplaceAllString(s, redacted)
	s = urlInTextRe.ReplaceAllStringFunc(s, func(m string) string {
		trimmed := strings.TrimRight(m, ".,;:!?)]}\"'")
		return artifactURI(trimmed) + m[len(trimmed):]
	})
	s = opaqueURIRe.ReplaceAllString(s, redacted)
	s = emailRe.ReplaceAllString(s, redacted)
	// Whole headers: every Cookie pair and every
	// Authorization parameter is as secret as the first.
	s = cookieHdrRe.ReplaceAllString(s, "$1$2"+redacted)
	s = authHdrRe.ReplaceAllString(s, "$1$2"+redacted)
	s = bearerRe.ReplaceAllString(s, "$1 "+redacted)
	s = sensitiveKVRe.ReplaceAllString(s, "$1"+redacted)
	s = unicodeEscRe.ReplaceAllStringFunc(s, func(m string) string {
		if secretish(decodeUnicodeEscapes(m), 0) {
			return redacted
		}
		return m
	})
	s = htmlEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		if secretish(decodeHTMLEntities(m), 0) {
			return redacted
		}
		return m
	})
	// A base64 secret whose encoding contains '/' (the AWS
	// secret-key shape) must not slip past by being split
	// at the slashes. All three character classes, a
	// secret-sized length and a successful decode keep
	// ordinary routes in prose untouched.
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
	return candidateRe.ReplaceAllStringFunc(s, scrubCandidate)
}

func decodeUnicodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
			if n, err := strconv.ParseInt(s[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func decodeHTMLEntities(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '&' && s[i+1] == '#' {
			if end := strings.IndexByte(s[i:], ';'); end > 0 {
				body := s[i+2 : i+end]
				base := 10
				if strings.HasPrefix(body, "x") || strings.HasPrefix(body, "X") {
					body, base = body[1:], 16
				}
				if n, err := strconv.ParseInt(body, base, 32); err == nil {
					b.WriteRune(rune(n))
					i += end + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// scrubCandidate judges one token-shaped substring, redacting
// only the secret-shaped dot/hyphen/underscore part when the
// whole is ordinary structure (a field path, a slug).
func scrubCandidate(candidate string) string {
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
	"sk-", "sk_live", "sk_test", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
	"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"akia", "aiza", "-----begin",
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
// deduplicated, sorted and capped, never nil.
func cleanIdentities(identities []string) []string {
	if len(identities) > maxIdentityIn {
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
		out = out[:maxIdentities]
	}
	return out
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
		if label == "" || len(label) > 63 || secretish(label, 0) ||
			strings.ContainsAny(label, " \t\r\n\"<>@/?#%") {
			labels[i] = "redacted"
		}
	}
	return strings.Join(labels, ".") + cleanPort(port)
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
	rawURL = strings.TrimSpace(preBound(rawURL, 8192))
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
	parsed, err := url.Parse(strings.TrimSpace(preBound(rawURL, 8192)))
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
	return out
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
	case int64:
		return v, true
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
	for i, p := range parts {
		switch p {
		case "password", "passwd", "pwd", "secret", "token",
			"authorization", "cookie", "session", "credential",
			"credentials", "auth", "apikey", "privatekey":
			return true
		case "api", "private":
			if i+1 < len(parts) && parts[i+1] == "key" {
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
	result.RuleID = cleanRuleID(result.RuleID)
	result.Level = cleanLevel(result.Level)
	message := cleanFreeText(result.Message.Text, maxMessageLen)
	if message == "" {
		message = "result recorded"
	}
	result.Message = Text{message}
	if len(result.Locations) == 0 {
		result.Locations = []Location{{
			PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: "/"}},
			LogicalLocations: []LogicalLocation{{Name: "UNKNOWN /", Kind: "function"}},
		}}
	}
	if len(result.Locations) > 4 {
		result.Locations = result.Locations[:4]
	}
	for i := range result.Locations {
		location := &result.Locations[i]
		uri := strings.TrimSpace(location.PhysicalLocation.ArtifactLocation.URI)
		switch {
		case uri == "":
			uri = "/"
		case strings.Contains(uri, "://") || strings.HasPrefix(uri, "/") ||
			strings.HasPrefix(uri, "//"):
			uri = artifactURI(uri)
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
		if len(location.LogicalLocations) == 0 {
			location.LogicalLocations = []LogicalLocation{{Name: "UNKNOWN /", Kind: "function"}}
		}
		if len(location.LogicalLocations) > 4 {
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
		if !hex64Re.MatchString(value) {
			sum := sha256.Sum256([]byte(value))
			value = hex.EncodeToString(sum[:])
		}
		fingerprints[cleanedKey] = value
	}
	if _, ok := fingerprints["b0la/v1"]; !ok {
		fingerprints["b0la/v1"] = fingerprint(result.RuleID, result.Message.Text,
			result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	result.Fingerprints = fingerprints
	result.Properties = sanitizeProperties(result.Properties, 0)
	return result
}

var pascalNameRe = regexp.MustCompile(`^[A-Z][a-z]+(?:[A-Z][a-z]+|[0-9]+)*$`)

func normalizeRule(rule Rule) Rule {
	rule.ID = cleanRuleID(rule.ID)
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
	if rule.FullDescription.Text == "" {
		rule.FullDescription = rule.ShortDescription
	}
	rule.DefaultConfiguration.Level = cleanLevel(rule.DefaultConfiguration.Level)
	return rule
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
	if len(runs) > 16 {
		runs = runs[:16]
	}
	for _, run := range runs {
		results := make([]Result, 0, len(run.Results))
		for _, result := range run.Results {
			results = append(results, normalizeResult(result))
		}
		results = sortAndDedupeResults(results)

		ruleByID := map[string]Rule{}
		for _, rule := range run.Tool.Driver.Rules {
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

		out.Runs = append(out.Runs, Run{
			Tool: Tool{Driver: Driver{
				Name:            "B0LA-HUNT3R",
				Version:         ToolVersion,
				InformationURI:  "https://github.com/juraijmughal378-png/b0la-hunt3r",
				Rules:           rules,
				FullDescription: Text{"The verification-first BOLA / access-control testing agent. No finding without proof."},
			}},
			Results: results,
		})
	}
	return out
}
