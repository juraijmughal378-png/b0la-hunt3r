package negtest

// Adversarial review 2026-12-23 (second pass over the
// lane E descriptor guard), mirroring reportlint:
// benign dummy data that was refused (hyphenated prose,
// fetch/auth enums, preference cookies, demo/example
// userinfo, sk-/npm_ package names, the canonical AWS
// documentation example) and missed forms (base64/hex/
// base32-wrapped secrets, \u{…}/\U…/octal/%u… escapes,
// semicolon-less entities, lookalike spellings, XML and
// Digest credentials, ?key=/?code=, token-only userinfo,
// any scheme://user:pass@, "password is …", plus parity
// shapes reportlint already had: Slack/Discord webhooks,
// SendGrid, Twilio, xapp/xoxe, age, Bearer: / Bearer "…"
// and vetted basic-auth URLs).
//
// Residual, accepted: ROT13/reversed/case-flipped
// prefixes and whitespace/markdown-split tokens.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

func advHasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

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
	if laneESafeCredentialValue(value) || advSafeEnum(value) ||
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
	if laneESafeCredentialValue(pass) || advSafeEnum(pass) {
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
	return laneEQueryCredentialLike(value)
}

// advProseSecretValue vets a "password is …" value: a
// state word or hyphenated prose is a sentence, a
// digit/symbol/mixed-case value is the credential.
func advProseSecretValue(value string) bool {
	value = strings.TrimRight(value, ".,)]}>\"'")
	if len(value) < 6 || laneESafeCredentialValue(value) ||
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
func advEncodedKind(text string, scan func(string) string) string {
	kind := ""
	add := func(decoded []byte) {
		if kind != "" || len(decoded) == 0 ||
			!advMostlyPrintable(decoded) ||
			!advDecodedHasNeedle(decoded) {
			return
		}
		kind = scan(string(decoded))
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
	return kind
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
	if !advHasNonASCII(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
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
	}, s)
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
	'ω': 'w', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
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

func laneEHex(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		d := laneEDigitVal(s[i], 16)
		if d < 0 {
			return 0, false
		}
		v = v*16 + d
	}
	return v, true
}

// advExtraDescriptorPatterns are appended to the lane E
// table by init.
var advExtraDescriptorPatterns = []struct {
	kind  string
	re    *regexp.Regexp
	check func(m []string) bool
}{
	{"xml_credential", regexp.MustCompile(
		`(?i)<(?:password|passwd|passphrase|api[_-]?key|secret|token|auth|session|credentials?|private[_-]?key|access[_-]?token)>([^<]{4,})</[A-Za-z0-9_-]+>`),
		func(m []string) bool {
			v := strings.TrimSpace(m[1])
			return !laneESafeCredentialValue(v) &&
				!advSafeEnum(v) && !advHyphenProse(v)
		}},
	{"xml_credential", regexp.MustCompile(
		`(?i)<(?:password|passwd|passphrase|api[_-]?key|secret|token|auth|session|credentials?|private[_-]?key|access[_-]?token)\b[^>]*\bvalue\s*=\s*["']([^"']{4,})["']`),
		func(m []string) bool {
			v := strings.TrimSpace(m[1])
			return !laneESafeCredentialValue(v) &&
				!advSafeEnum(v) && !advHyphenProse(v)
		}},
	{"digest_auth_response", regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*digest\b[^\n]*?\bresponse\s*=\s*"?([0-9a-f]{16,})`),
		func(m []string) bool {
			for i := 1; i < len(m[1]); i++ {
				if m[1][i] != m[1][0] {
					return true
				}
			}
			return false
		}},
	{"query_credential", regexp.MustCompile(
		`(?i)[?&#](?:key|code)=([^\s&#"',;\]}]{12,})`),
		func(m []string) bool {
			return len(m[1]) >= 16 &&
				laneEQueryCredentialLike(m[1])
		}},
	{"token_userinfo_url", regexp.MustCompile(
		`(?i)\b[a-z][a-z0-9+.-]{1,31}://([A-Za-z0-9._~+/=-]{20,})@`),
		func(m []string) bool {
			v := m[1]
			if laneESafeCredentialValue(v) {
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
		}},
	{"credential_assignment", regexp.MustCompile(
		`(?i)\b(?:password|passwd|passphrase|token|secret|api[_-]?key)\s+(?:is|was)\s+["']?([^\s"',;\]}]{6,})` +
			`|\b(?:password|passwd|passphrase|token|secret|api[_-]?key)\s*->\s*["']?([^\s"',;\]}]{4,})`),
		func(m []string) bool {
			v := m[1]
			if v == "" {
				v = m[2]
			}
			return advProseSecretValue(v)
		}},
}

func init() {
	laneEExtraDescriptorPatterns = append(
		laneEExtraDescriptorPatterns,
		advExtraDescriptorPatterns...)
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
