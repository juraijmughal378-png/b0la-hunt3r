package signals

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave4 Lane W (2026-12-25): the roll-up boundary
// (cleanSignalField) only judged credential *shapes* and
// a 12+ char value after Bearer or a sensitive key=.
// A module detail quoting a labelled short secret
// therefore reached text/JSON verbatim:
//
//	password: hunter2x9   token: abc12345
//	secret is hunter2x9   passwd hunter2x9
//	session=abc12345xyz   private_key=abc12345XYZ
//	Basic dXNlcjpwYXNz    otp: 847291   pin 4829
//	{"password":"hunter2x9"}  <password>hunter2x9</password>
//	sk-abc123456789       v2.local.<paseto>
//	b0la-canary-01234567  (short canary spelling)
//	Ab3-xY9-pQ7-mN2-kL5-jH8-gF6 (3-char split token)
//	double percent-encoded token, card/SSN shapes,
//	Bearer<NBSP>token (unicode spaces were not folded)
//
// and a hostile identity/detail could carry a disguised
// verdict ("CONFIRMED", "isFinding=true", "[loud]") into
// a roll-up whose whole contract is signals, not
// findings. The helpers below close those spellings at
// the same boundary; ordinary prose ("token in URL",
// "bearer auth required", "password-reset-confirmation",
// "signature verification failed") stays byte-identical.

// signalLabelStoplist values are prose after a label,
// never the secret itself.
var signalLabelStoplist = map[string]bool{
	"missing": true, "absent": true, "none": true,
	"null": true, "nil": true, "true": true, "false": true,
	"present": true, "observed": true, "required": true,
	"invalid": true, "expired": true, "redacted": true,
	"unknown": true, "empty": true, "unset": true,
	"yes": true, "no": true, "verified": true,
	"valid": true, "checked": true, "ok": true,
	"auth": true, "header": true, "field": true,
	"policy": true, "question": true, "reset": true,
	"in": true, "is": true, "the": true, "a": true,
	"{redacted}": true, "[redacted]": true,
}

// signalSensitiveLabel reports whether a normalised
// label word names a credential. Compound labels match
// on any separator/camel segment, so x-api-key,
// client_secret and userPassword are labels while
// secretary/tokenizer/author are not.
func signalSensitiveLabel(label string) bool {
	label = strings.ToLower(strings.Trim(label, "\"'([{<)]}>.,;"))
	if label == "" || len(label) > 48 {
		return false
	}
	segments := strings.FieldsFunc(label, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/'
	})
	for _, seg := range segments {
		switch seg {
		case "password", "passwd", "passphrase", "secret",
			"token", "apikey", "session", "cookie", "auth",
			"credential", "credentials", "otp", "totp",
			"hotp", "pin", "cvv", "cvc", "signature",
			"authorization", "bearer", "basic", "private",
			"csrf", "nonce", "sid", "jsessionid", "phpsessid":
			return true
		}
	}
	if strings.Contains(label, "api-key") ||
		strings.Contains(label, "api_key") ||
		strings.Contains(label, "apikey") {
		return true
	}
	// Glued compounds with no separator left to split.
	for _, marker := range []string{
		"password", "passwd", "passphrase", "apikey",
		"accesstoken", "refreshtoken", "clientsecret",
		"privatekey", "sessionid", "secretkey",
	} {
		if strings.Contains(label, marker) {
			return true
		}
	}
	return false
}

// signalLabelledValue judges a value named by a label.
// strong (label ended in ':' or '=') redacts any
// non-stoplist value of 4+ chars; the bare space form
// needs a secretish shape or a numeric code, so prose
// after a label survives.
func signalLabelledValue(label, value string, strong bool) bool {
	value = strings.Trim(value, "\"')]}>.,;")
	if len(value) < 4 || signalLabelStoplist[strings.ToLower(value)] {
		return false
	}
	if signalSensitiveLabel(value) {
		return false // "session cookie …" names fields
	}
	if isSignalPathValue(value) {
		return false // "password-reset /quay/reset" names a route
	}
	if strong {
		return true
	}
	lower := strings.ToLower(label)
	for _, code := range []string{"otp", "totp", "hotp", "pin", "cvv", "cvc"} {
		if strings.Contains(lower, code) && len(value) <= 8 &&
			isAllSignalDigits(value) {
			return true
		}
	}
	if len(value) >= 16 {
		return true
	}
	if len(value) < 8 {
		return false
	}
	var digit, upper, lowerC, symbol bool
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lowerC = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lowerC)
}

func isAllSignalDigits(v string) bool {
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

// labelledPrevWord catches the space/colon forms the
// shape rules cannot judge: "password: hunter2x9",
// "passwd hunter2x9", "secret is hunter2x9",
// "Bearer abc12345XYZ9", "Basic dXNlcjpwYXNz".
func labelledPrevWord(prev2, prev, word string) bool {
	label := strings.Trim(prev, "\"'([{<")
	strong := strings.HasSuffix(label, ":") || strings.HasSuffix(label, "=")
	switch strings.ToLower(strings.TrimRight(label, ":=")) {
	case "bearer", "basic", "digest", "negotiate", "ntlm":
		strong = true // an auth scheme names its value
	}
	label = strings.TrimRight(label, ":=")
	if signalSensitiveLabel(label) &&
		signalLabelledValue(label, word, strong) {
		return true
	}
	// "secret is <value>": the copula sits between the
	// label and the value; judge it as the strong form.
	if strings.EqualFold(strings.Trim(prev, "\"'([{<.,;"), "is") {
		label2 := strings.TrimRight(strings.Trim(prev2, "\"'([{<"), ":=")
		if signalSensitiveLabel(label2) &&
			signalLabelledValue(label2, word, true) {
			return true
		}
	}
	return false
}

// gluedLabelWord catches one-word labelled spellings:
// {"password":"hunter2x9"}, <password>hunter2x9</…>,
// password=hunter2x9 (short value), session=abc12345xyz.
// A sensitive label must be followed by a separator and
// a non-stoplist value; verdict/slug spellings such as
// password-reset-confirmation have no such separator.
func gluedLabelWord(word string) bool {
	if !strings.ContainsAny(word, ":=>") {
		return false
	}
	lower := strings.ToLower(word)
	for _, marker := range []string{
		"password", "passwd", "passphrase", "secret",
		"token", "api-key", "apikey", "api_key", "session",
		"cookie", "credential", "private-key", "private_key",
		"client-secret", "client_secret", "authorization",
		"signature", "csrf", "otp", "pin", "cvv",
	} {
		idx := strings.Index(lower, marker)
		if idx < 0 {
			continue
		}
		rest := word[idx+len(marker):]
		// Optional compound tail (passwordHash, tokenValue)
		// then the separator that makes it a labelled value.
		rest = strings.TrimLeft(rest, "\"'")
		if rest == "" {
			continue
		}
		switch rest[0] {
		case ':', '=', '>':
			value := strings.Trim(rest[1:], "\"'<>{}[](),;")
			if i := strings.IndexAny(value, "<\"'"); i >= 0 {
				value = value[:i]
			}
			if signalLabelledValue(marker, value, true) {
				return true
			}
		}
	}
	return false
}

var signalKeyPrefixes = []string{
	"sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"xapp-", "hf_", "npm_", "pypi-", "dop_v1_", "gsk_",
	"ya29.", "gocspx-", "shpat_", "sq0atp-", "xai-",
	"lin_api_", "pplx-", "tvly-", "age-secret-key-",
}

// prefixedSecretWord catches known key prefixes, PASETO
// tokens and canary-shaped markers below the generic
// shape thresholds, plus validated card/SSN shapes.
// It runs before the candidate pre-filter, whose
// two-class rule digit-only and short words never pass.
func prefixedSecretWord(word string) bool {
	trimmed := strings.Trim(word, "\"'([{<)]}>.,;")
	lower := strings.ToLower(trimmed)
	for _, prefix := range signalKeyPrefixes {
		if strings.HasPrefix(lower, prefix) &&
			len(trimmed)-len(prefix) >= 8 {
			return true
		}
	}
	// PASETO: v1-v4.local/public.<payload>
	if len(lower) > 12 && lower[0] == 'v' &&
		lower[1] >= '1' && lower[1] <= '4' && lower[2] == '.' &&
		(strings.HasPrefix(lower[3:], "local.") ||
			strings.HasPrefix(lower[3:], "public.")) {
		return true
	}
	// Canary-shaped: the word "canary" (any separator
	// spelling) followed by 8+ hex. The bare word and
	// "canary token" prose carry no hex run and stay.
	if idx := strings.Index(lower, "canary"); idx >= 0 {
		hex := 0
		for i := idx + len("canary"); i < len(lower); i++ {
			c := lower[i]
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
				hex++
			} else if hex > 0 {
				break
			}
		}
		if hex >= 8 {
			return true
		}
	}
	return signalCardOrSSN(trimmed)
}

// signalCardOrSSN validates grouped card (Luhn) and SSN
// (SSA ranges) shapes so order numbers survive.
func signalCardOrSSN(word string) bool {
	parts := strings.FieldsFunc(word, func(r rune) bool {
		return r == '-' || r == '.' || r == ' '
	})
	if len(parts) == 3 && len(parts[0]) == 3 &&
		len(parts[1]) == 2 && len(parts[2]) == 4 &&
		isAllSignalDigits(parts[0]+parts[1]+parts[2]) {
		area := atoiSignal(parts[0])
		return area != 0 && area != 666 && area < 900 &&
			atoiSignal(parts[1]) != 0 && atoiSignal(parts[2]) != 0
	}
	digits := ""
	for _, p := range parts {
		if !isAllSignalDigits(p) {
			return false
		}
		digits += p
	}
	if len(parts) < 2 || len(digits) < 13 || len(digits) > 19 ||
		digits[0] < '2' || digits[0] > '6' {
		return false
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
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

func atoiSignal(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// neutraliseSignalClaims strips disguised verdicts from
// a cleaned subject/detail: a signal may not present
// itself as a loud/confirmed/authenticated finding.
// Claim assignments are forced false (as SARIF does),
// a forged [loud] marker is defused, and a standalone
// all-caps CONFIRMED reads UNVERIFIED. Lower-case prose
// ("fix if confirmed", "not confirmed") is untouched.
func neutraliseSignalClaims(s string) string {
	if !strings.ContainsAny(s, "[=cC") {
		return s
	}
	words, seps := splitSignalWords(s)
	changed := false
	for i, w := range words {
		lower := strings.ToLower(w)
		switch {
		case lower == "[loud]" || lower == "**[loud]**":
			words[i] = "[loud ]"
			changed = true
		case w == "CONFIRMED" || w == "CONFIRMED." ||
			w == "CONFIRMED," || w == "CONFIRMED:":
			words[i] = "UNVERIFIED" + w[len("CONFIRMED"):]
			changed = true
		default:
			if key, value, ok := strings.Cut(w, "="); ok {
				folded := strings.NewReplacer(
					"-", "", "_", "", ".", "").Replace(
					strings.ToLower(strings.Trim(key, "\"'([{<")))
				switch folded {
				case "isfinding", "authenticatedfinding",
					"confirmed", "isconfirmed", "authenticated",
					"isauthenticated", "verified", "isverified":
					if strings.HasPrefix(strings.ToLower(value), "true") {
						words[i] = key + "=false" +
							value[len("true"):]
						changed = true
					}
				}
			}
		}
	}
	// Colon form spans two words: "isFinding: true".
	for i := 0; i+1 < len(words); i++ {
		key := strings.TrimSuffix(strings.ToLower(
			strings.Trim(words[i], "\"'([{<")), ":")
		folded := strings.NewReplacer(
			"-", "", "_", "", ".", "").Replace(key)
		switch folded {
		case "isfinding", "authenticatedfinding", "confirmed",
			"isconfirmed", "authenticated", "isauthenticated",
			"verified", "isverified":
			if strings.HasSuffix(words[i], ":") &&
				strings.HasPrefix(strings.ToLower(words[i+1]), "true") {
				words[i+1] = "false" + words[i+1][len("true"):]
				changed = true
			}
		}
	}
	if !changed {
		return s
	}
	return joinSignalWords(words, seps)
}

// isSignalSpace reports whether r separates words for
// judging: ASCII space or a unicode space (NBSP, em
// space, ideographic space, …). Unicode spaces stay in
// the output byte-identical when nothing is redacted.
func isSignalSpace(r rune) bool {
	return r == ' ' || r == '\u00a0' || r == '\u1680' ||
		(r >= '\u2000' && r <= '\u200a') ||
		r == '\u202f' || r == '\u205f' || r == '\u3000'
}

// splitSignalWords splits s into words and the single
// separator rune before each word after the first.
func splitSignalWords(s string) (words []string, seps []rune) {
	start := 0
	for i, r := range s {
		if isSignalSpace(r) {
			words = append(words, s[start:i])
			seps = append(seps, r)
			start = i + len(string(r))
		}
	}
	words = append(words, s[start:])
	return words, seps
}

func joinSignalWords(words []string, seps []rune) string {
	var b strings.Builder
	for i, w := range words {
		if i > 0 {
			b.WriteRune(seps[i-1])
		}
		b.WriteString(w)
	}
	return b.String()
}

// redactUnicodeSpaceWords is redactTokenWords for a
// field containing unicode spaces: same judging, with
// separators preserved. A flagged word glued to a
// short non-label word by a unicode space redacts the
// glue word too ("id<NBSP>token" was one glued word
// before Lane W and folded whole).
func redactUnicodeSpaceWords(s string) string {
	words, seps := splitSignalWords(s)
	changed := false
	for i, word := range words {
		prev, prev2 := "", ""
		if i > 0 {
			prev = words[i-1]
		}
		if i > 1 {
			prev2 = words[i-2]
		}
		if !(signalTokenWord(word) || contextTokenWord(prev, word) ||
			labelledPrevWord(prev2, prev, word)) {
			continue
		}
		replacement := "{redacted}"
		if strings.Contains(word, "/") &&
			!strings.ContainsAny(word, "<>") {
			if r := models.RedactPath(word); r != word {
				replacement = r
			}
		}
		words[i] = replacement
		changed = true
		if i > 0 && seps[i-1] != ' ' && len(prev) <= 4 &&
			!signalSensitiveLabel(prev) {
			words[i-1] = "{redacted}"
		}
	}
	if !changed {
		return s
	}
	return joinSignalWords(words, seps)
}

// isSignalPathValue reports a plain route path (alpha-led
// segments, no digits or token-shaped segment), which a
// sensitive label may legitimately name: a reset route is
// evidence, not a credential. A path carrying a digit or
// long segment still judges as a value.
func isSignalPathValue(value string) bool {
	if !strings.HasPrefix(value, "/") || len(value) < 2 {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(value, "/"), "/") {
		if seg == "" || len(seg) > 32 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
