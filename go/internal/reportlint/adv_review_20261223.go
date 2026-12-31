package reportlint

// Adversarial review 2026-12-23 (second pass over the
// lane E detectors): benign-report false positives and
// missed encodings.
//
// False positives fixed here and in the vetting helpers:
// hyphenated prose after a colon ("password:
// reset-required", "api_key: X-Api-Key"), fetch/auth
// enum values ("credentials: \"include\"", "auth=oauth2"),
// benign cookies ("Cookie: theme=dark-mode-preference"),
// demo/example userinfo ("https://admin:admin@...",
// "https://user:secret123@example.com/"), package names
// ("sk-image-processing-pipeline-v2",
// "npm_packageconfigurationguide") and the canonical AWS
// documentation example key (…EXAMPLE).
//
// Missed forms fixed: a whole secret wrapped in base64 /
// base64url / hex / base32 (decoded and rescanned,
// bounded), \u{…} / \U… / octal / %u… escapes, numeric
// and named entities without the semicolon, mathematical
// / circled / Cyrillic / Greek lookalike spellings,
// combining-mark and invisible-operator splits, XML
// element/attribute credentials, Digest response hashes,
// ?key=/?code= parameters, token-only URL userinfo, any
// scheme://user:pass@ connection string (not just the
// whitelisted schemes), and "password is …" /
// "password -> …" prose assignments.
//
// Residual, accepted: ROT13/reversed/case-flipped
// provider prefixes and whitespace/markdown-split tokens
// are not decoded — no standard consumer renders them as
// the secret, and folding them would flag ordinary prose.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

// advHyphenProse reports whether value is hyphen/underscore
// joined alphabetic words ("reset-required",
// "dark-mode-preference", "X-Api-Key"): prose naming a
// state or a header, not a credential. A real token of
// this shape is already accepted as prose in its
// unhyphenated lowercase form ("token=expired").
func advHyphenProse(value string) bool {
	value = strings.TrimRight(value, ".,)]}>\"'")
	if len(value) < 5 || len(value) > 40 {
		return false
	}
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) < 2 {
		return false
	}
	single := 0
	for _, p := range parts {
		if len(p) < 2 {
			single++ // "X-Api-Key"
			if single > 1 {
				return false
			}
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return false
			}
		}
	}
	return true
}

// advSafeEnumValues are state/enum values that name how a
// credential is handled, never the credential itself:
// fetch credentials modes, auth schemes and config flags.
var advSafeEnumValues = map[string]bool{
	"include": true, "omit": true, "same-origin": true,
	"oauth": true, "oauth2": true, "oidc": true,
	"saml": true, "bearer": true, "basic": true,
	"digest": true, "enabled": true, "disabled": true,
	"configured": true, "present": true, "absent": true,
	"verified": true, "active": true, "inactive": true,
	"revoked": true, "rotated": true, "accepted": true,
	"granted": true, "denied": true, "header": true,
	"cookie": true, "query": true,
}

func advSafeEnum(value string) bool {
	return advSafeEnumValues[strings.ToLower(
		strings.TrimRight(value, ".,)]}>\"'"))]
}

// advBenignCookieNames are preference/consent cookies a
// report legitimately quotes as evidence.
var advBenignCookieNames = map[string]bool{
	"theme": true, "consent": true, "language": true,
	"locale": true, "lang": true, "ab_variant": true,
	"variant": true, "preferences": true, "preference": true,
	"timezone": true, "tz": true, "currency": true,
	"region": true, "country": true, "display": true,
	"ui_theme": true, "color_scheme": true,
}

// advCookieLike vets a Cookie: name=value pair. A
// preference cookie or a hyphenated-prose value is
// evidence, not a session credential.
func advCookieLike(name, value string) bool {
	if safeCredentialValue(value) || advSafeEnum(value) ||
		advHyphenProse(value) {
		return false
	}
	if advBenignCookieNames[strings.ToLower(name)] &&
		len(value) <= 40 {
		for _, r := range value {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
				(r < '0' || r > '9') &&
				!strings.ContainsRune("-_.", r) {
				return true
			}
		}
		return false
	}
	return true
}

// advUserinfoLike vets scheme://user:pass@host. Demo
// pairs (admin:admin, demo:demo, app:app on localhost)
// and the canonical example.com/org/net documentation
// hosts carry no live credential; a distinct password on
// a real host still counts.
func advUserinfoLike(user, pass, host string) bool {
	if safeCredentialValue(pass) || advSafeEnum(pass) {
		return false
	}
	switch strings.ToLower(host) {
	case "example.com", "example.org", "example.net":
		return false
	}
	if user != "" && strings.EqualFold(user, pass) {
		return false
	}
	switch strings.ToLower(pass) {
	case "admin", "demo", "guest", "test", "default":
		return false
	}
	return true
}

// advProviderBodyLike vets prefix tokens whose body is a
// single lowercase word ("npm_packageconfigurationguide",
// "whsec_configurationguide"): a generated token body is
// mixed alphanumeric, an identifier is not.
func advProviderBodyLike(prefix string) func([]string) bool {
	return func(m []string) bool {
		body := strings.TrimPrefix(m[0], prefix)
		for _, r := range body {
			if r < 'a' || r > 'z' {
				return true
			}
		}
		return false
	}
}

// advSKLike vets sk- keys: "sk-image-processing-pipeline"
// is a package name (hyphenated lowercase words), a real
// sk-/sk-proj-/sk-ant- key body is mixed alphanumeric.
func advSKLike(m []string) bool {
	body := strings.TrimPrefix(m[0], "sk-")
	if strings.HasPrefix(body, "proj-") ||
		strings.HasPrefix(body, "ant-") {
		return true
	}
	if advHyphenProse(body) {
		return false
	}
	// Hyphenated words with a version tail ("…-v2").
	if i := strings.LastIndexByte(body, '-'); i > 0 {
		tail := body[i+1:]
		if len(tail) >= 2 && tail[0] == 'v' &&
			advHyphenProse(body[:i]) {
			digits := true
			for _, r := range tail[1:] {
				if r < '0' || r > '9' {
					digits = false
				}
			}
			if digits {
				return false
			}
		}
	}
	return true
}

// advSignedLike vets sig=/signature= values: algorithm
// names are not signatures.
func advSignedLike(value string) bool {
	switch strings.ToLower(strings.TrimRight(value, ".,)]}>\"'")) {
	case "sha256", "sha384", "sha512", "md5", "hs256",
		"hs384", "hs512", "rs256", "rs384", "rs512",
		"es256", "es384", "es512", "ps256", "eddsa",
		"ecdsa-p256", "ecdsa-p384", "hmac-sha256":
		return false
	}
	return queryCredentialLike(value)
}

// advProseSecretValue vets a "password is …" value: a
// state word or hyphenated prose is a sentence, a
// digit/symbol/mixed-case value is the credential.
func advProseSecretValue(value string) bool {
	value = strings.TrimRight(value, ".,)]}>\"'")
	if len(value) < 6 || safeCredentialValue(value) ||
		advSafeEnum(value) || advHyphenProse(value) {
		return false
	}
	var digit, symbol, upper, lower bool
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lower && len(value) >= 12)
}

var advExtraSecretPatterns = []struct {
	kind    string
	re      *regexp.Regexp
	check   func(m []string) bool
	needles []string
	fold    bool
}{
	// XML element credentials: <password>…</password>.
	// RE2 has no backreferences, so the closing tag is
	// matched loosely; the value vetting does the work.
	{"xml_credential", regexp.MustCompile(
		`(?i)<(?:password|passwd|passphrase|api[_-]?key|secret|token|auth|session|credentials?|private[_-]?key|access[_-]?token)>([^<]{4,})</[A-Za-z0-9_-]+>`),
		func(m []string) bool {
			v := strings.TrimSpace(m[1])
			return !safeCredentialValue(v) && !advSafeEnum(v) &&
				!advHyphenProse(v)
		},
		[]string{"<"}, false},
	// XML attribute credentials: <password value="…"/>.
	{"xml_credential", regexp.MustCompile(
		`(?i)<(?:password|passwd|passphrase|api[_-]?key|secret|token|auth|session|credentials?|private[_-]?key|access[_-]?token)\b[^>]*\bvalue\s*=\s*["']([^"']{4,})["']`),
		func(m []string) bool {
			v := strings.TrimSpace(m[1])
			return !safeCredentialValue(v) && !advSafeEnum(v) &&
				!advHyphenProse(v)
		},
		[]string{"<"}, false},
	// Digest auth: the response hash is replayable
	// credential material.
	{"digest_auth_response", regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*digest\b[^\n]*?\bresponse\s*=\s*"?([0-9a-f]{16,})`),
		func(m []string) bool {
			for i := 1; i < len(m[1]); i++ {
				if m[1][i] != m[1][0] {
					return true
				}
			}
			return false
		},
		[]string{"digest"}, true},
	// ?key= / ?code= parameters (API keys and OAuth
	// authorization codes). Stricter floor than token=:
	// "code=oauth2" and "key=primary" are prose.
	{"query_credential", regexp.MustCompile(
		`(?i)[?&#](?:key|code)=([^\s&#"',;\]}]{12,})`),
		func(m []string) bool {
			return len(m[1]) >= 16 && queryCredentialLike(m[1])
		},
		[]string{"key=", "code="}, true},
	// Token-only URL userinfo: https://<token>@host.
	{"token_userinfo_url", regexp.MustCompile(
		`(?i)\b[a-z][a-z0-9+.-]{1,31}://([A-Za-z0-9._~+/=-]{20,})@`),
		func(m []string) bool {
			v := m[1]
			if safeCredentialValue(v) {
				return false
			}
			var digit, symbol, upper, lower bool
			for _, r := range v {
				switch {
				case r >= '0' && r <= '9':
					digit = true
				case r >= 'A' && r <= 'Z':
					upper = true
				case r >= 'a' && r <= 'z':
					lower = true
				default:
					symbol = true
				}
			}
			return digit && ((upper && lower) || symbol)
		},
		[]string{"://"}, true},
	// Prose assignments: "the password is …",
	// "token -> …".
	{"credential_assignment", regexp.MustCompile(
		`(?i)\b(?:password|passwd|passphrase|token|secret|api[_-]?key)\s+(?:is|was)\s+["']?([^\s"',;\]}]{6,})` +
			`|\b(?:password|passwd|passphrase|token|secret|api[_-]?key)\s*->\s*["']?([^\s"',;\]}]{4,})`),
		func(m []string) bool {
			v := m[1]
			if v == "" {
				v = m[2]
			}
			return advProseSecretValue(v)
		},
		[]string{"password", "passwd", "passphrase",
			"token", "secret", "api"}, true},
}

func init() {
	secretPatterns = append(secretPatterns, advExtraSecretPatterns...)
}

// --- encoded whole-secret decoding ---

var (
	advB64CandidateRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
	advHexCandidateRe = regexp.MustCompile(`\b[0-9a-fA-F]{48,}\b`)
	advB32CandidateRe = regexp.MustCompile(`\b[A-Z2-7]{32,}={0,6}\b`)
)

// advEncodedKinds decodes base64/base64url/hex/base32
// blobs in text and rescans the decoded form: a wrapped
// provider token or credential assignment is the secret
// to any consumer that decodes it. Benign blobs (hashes,
// images, encoded prose) decode to non-printable or
// secret-free text and stay clean. Bounded: candidate
// count/size caps and a recursion depth cap in the
// caller.
func advEncodedKinds(text string, scan func(string) []string) []string {
	var kinds []string
	seen := map[string]bool{}
	add := func(decoded []byte) {
		if len(decoded) == 0 || !advMostlyPrintable(decoded) ||
			!advDecodedHasNeedle(decoded) {
			return
		}
		for _, k := range scan(string(decoded)) {
			if !seen[k] {
				seen[k] = true
				kinds = append(kinds, k)
			}
		}
	}
	for i, cand := range advB64CandidateRe.FindAllString(text, 8) {
		_ = i
		if len(cand) > 16384 {
			cand = cand[:16384]
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			if decoded, err := enc.DecodeString(
				advPadB64(cand, enc)); err == nil {
				add(decoded)
				break
			}
		}
	}
	for _, cand := range advHexCandidateRe.FindAllString(text, 8) {
		if len(cand) > 16384 {
			cand = cand[:16384]
		}
		if len(cand)%2 == 1 {
			cand = cand[:len(cand)-1]
		}
		if decoded, err := hex.DecodeString(cand); err == nil {
			add(decoded)
		}
	}
	for _, cand := range advB32CandidateRe.FindAllString(text, 8) {
		if len(cand) > 16384 {
			cand = cand[:16384]
		}
		trimmed := strings.TrimRight(cand, "=")
		if pad := len(trimmed) % 8; pad != 0 {
			trimmed += strings.Repeat("=", 8-pad)
		}
		if decoded, err := base32.StdEncoding.DecodeString(
			trimmed); err == nil {
			add(decoded)
		}
	}
	return kinds
}

func advPadB64(cand string, enc *base64.Encoding) string {
	if enc == base64.RawStdEncoding ||
		enc == base64.RawURLEncoding {
		return strings.TrimRight(cand, "=")
	}
	trimmed := strings.TrimRight(cand, "=")
	if pad := len(trimmed) % 4; pad != 0 {
		trimmed += strings.Repeat("=", 4-pad)
	}
	return trimmed
}

func advMostlyPrintable(b []byte) bool {
	printable := 0
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' ||
			(c >= 0x20 && c <= 0x7e) {
			printable++
		}
	}
	return printable*20 >= len(b)*19 // >= 95%
}

// --- lookalike folding ---

// advFoldLookalikes folds mathematical, circled,
// Cyrillic/Greek homoglyph and accented spellings to
// ASCII and drops combining marks, for detection only:
// "𝐠𝐡𝐩_…", "ⓖⓗⓟ_…" and "pаssword=" (Cyrillic а)
// render as the secret to a reader.
func advFoldLookalikes(s string) string {
	if !hasNonASCII(s) {
		return leetFoldTokens(s)
	}
	return leetFoldTokens(strings.Map(func(r rune) rune {
		switch {
		case r == '\u00a0' || r == '\u3000' ||
			(r >= '\u2000' && r <= '\u200a') ||
			r == '\u202f' || r == '\u205f':
			// Lane J 2026-12-31: a Unicode space is the
			// separator a reader sees; "password\u00a0is\u00a0…"
			// matched no secret pattern while it stood.
			return ' '
		case r >= 0x0300 && r <= 0x036f:
			return -1 // combining mark split
		case r >= 0x24b6 && r <= 0x24cf:
			return 'A' + (r - 0x24b6) // circled capitals
		case r >= 0x24d0 && r <= 0x24e9:
			return 'a' + (r - 0x24d0) // circled small
		case r >= 0x1d400 && r <= 0x1d6a5:
			return advMathFold(r)
		}
		if folded, ok := advHomoglyphs[r]; ok {
			return folded
		}
		return r
	}, s))
}

// advMathFold maps mathematical alphanumeric ranges
// (bold, italic, script, fraktur, double-struck, sans,
// monospace, …) to ASCII. A few script/fraktur capitals
// are holes in the block; folding them as if present is
// harmless for detection.
func advMathFold(r rune) rune {
	// Each style block is A-Z, a-z, then (some) digits.
	blocks := []struct{ start, length rune }{
		{0x1d400, 52}, {0x1d434, 52}, {0x1d468, 52},
		{0x1d49c, 52}, {0x1d4d0, 52}, {0x1d504, 52},
		{0x1d538, 52}, {0x1d56c, 52}, {0x1d5a0, 52},
		{0x1d5d4, 52}, {0x1d608, 52}, {0x1d63c, 52},
		{0x1d670, 52},
	}
	for _, b := range blocks {
		if r >= b.start && r < b.start+b.length {
			off := r - b.start
			if off < 26 {
				return 'A' + off
			}
			return 'a' + (off - 26)
		}
	}
	digitBlocks := []rune{0x1d7ce, 0x1d7d8, 0x1d7e2,
		0x1d7ec, 0x1d7f6}
	for _, start := range digitBlocks {
		if r >= start && r < start+10 {
			return '0' + (r - start)
		}
	}
	return r
}

var advHomoglyphs = map[rune]rune{
	// Cyrillic lookalikes.
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
	// Greek lookalikes.
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'ω': 'w', 'η': 'n', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
	'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	// Accented Latin-1 to base letter.
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a',
	'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ò': 'o',
	'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ù': 'u',
	'ú': 'u', 'û': 'u', 'ü': 'u', 'ý': 'y', 'ÿ': 'y',
	'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A',
	'Å': 'A', 'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I', 'Ò': 'O',
	'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ù': 'U',
	'Ú': 'U', 'Û': 'U', 'Ü': 'U', 'Ý': 'Y', 'Ñ': 'N',
	'Ç': 'C',
}

// advQPDecode undoes quoted-printable encoding
// ("=67hp=5F…", soft break "=\n") for an extra
// detection view.
func advQPDecode(s string) string {
	// Pre-scan without allocating: most fields carry
	// no quoted-printable sequence at all.
	found := false
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '=' {
			if v, ok := laneEHex(s[i+1 : i+3]); ok &&
				v >= 0x20 && v <= 0x7e {
				found = true
				break
			}
		}
	}
	if !found {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '=' && i+1 < len(s) && s[i+1] == '\n' {
			i += 2
			continue
		}
		if s[i] == '=' && i+2 < len(s) {
			if v, ok := laneEHex(s[i+1 : i+3]); ok &&
				v >= 0x20 && v <= 0x7e {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// advDecodedHasNeedle is the cheap necessary condition
// for a decoded blob to contain a secret shape: a
// provider prefix, a credential keyword or an assignment
// separator. It stops benign blobs (and recursion into
// them) costing a full rescan.
func advDecodedHasNeedle(b []byte) bool {
	s := string(b)
	for _, needle := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"AKIA", "ASIA", "sk-", "xox", "AIza", "glpat-",
		"npm_", "whsec_", "hf_", "Bearer", "bearer",
		"password", "passwd", "api_key", "apikey", "secret",
		"token", "session", "PRIVATE KEY", "://", "SG.",
		"hooks.slack", "webhooks/", "eyJ",
	} {
		if strings.Contains(s, needle) {
			return true
		}
	}
	// A nested encoded blob (double base64) carries no
	// needle until the next decode layer.
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' ||
			c == '-' || c == '_' || c == '=' {
			run++
			if run >= 32 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// leetFoldTokens folds leetspeak spellings of sensitive
// labels (lane J 2026-12-31: "passw0rd=", "p@ssword=",
// "$ecret=", "t0ken=" read as the label but matched no
// pattern; SARIF already folded these). Only a token
// whose folded form carries a sensitive stem folds, so
// ordinary digit-bearing text is untouched — and
// unallocated: the scan is byte-wise and the input is
// returned as-is when no token qualifies.
func leetFoldTokens(s string) string {
	isToken := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '$' ||
			c == '_' || c == '-'
	}
	leetByte := func(c byte) (byte, bool) {
		switch c {
		case '0':
			return 'o', true
		case '1':
			return 'i', true
		case '3':
			return 'e', true
		case '4':
			return 'a', true
		case '5':
			return 's', true
		case '7':
			return 't', true
		case '@':
			return 'a', true
		case '$':
			return 's', true
		}
		return c, false
	}
	var out []byte
	for i := 0; i < len(s); {
		if !isToken(s[i]) {
			i++
			continue
		}
		j := i
		hasLeet, hasLetter := false, false
		for j < len(s) && isToken(s[j]) {
			if _, ok := leetByte(s[j]); ok {
				hasLeet = true
			}
			if (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') {
				hasLetter = true
			}
			j++
		}
		if hasLeet && hasLetter {
			folded := make([]byte, j-i)
			for k := i; k < j; k++ {
				folded[k-i], _ = leetByte(s[k])
			}
			stemCheck := strings.ToLower(strings.NewReplacer(
				"_", "", "-", "").Replace(string(folded)))
			for _, stem := range leetSensitiveStems {
				if strings.Contains(stemCheck, stem) {
					if out == nil {
						out = []byte(s)
					}
					copy(out[i:j], folded)
					break
				}
			}
		}
		i = j
	}
	if out == nil {
		return s
	}
	return string(out)
}

var leetSensitiveStems = []string{"password", "passwd", "passphrase",
	"secret", "token", "apikey", "session", "authorization", "cookie",
	"credential", "bearer", "privatekey", "clientsecret",
	"accesstoken", "authtoken"}
