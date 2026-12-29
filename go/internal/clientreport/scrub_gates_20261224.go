package clientreport

import (
	"strings"
	"unicode/utf8"
)

// Lane BS 2026-12-24: tighter exact gates for scrub's
// regex chain, in the style of evidence lane BM. The
// wave-4C gates opened a regex whenever a label word
// appeared anywhere ("private object" opened labelledRe,
// any "://" opened urlCredRe, "sk" inside a word opened
// tokenShapeRe); regexp replaceAll allocates even on a
// no-match, and those three regexes were ~65% of scrub's
// allocation objects in the 100-finding render profile.
//
// Every gate below is evaluated on the string as it
// stands at that point in the chain and is a necessary
// condition for that regex to change the string, so
// skipping is exact, not heuristic. The (?i) regexes
// fold Unicode simple case: the only non-ASCII runes
// folding to an ASCII letter are ſ (to s) and K (to k),
// so their presence opens the fold gates; other
// non-ASCII text (em dashes, curly quotes in generated
// prose) no longer disables every gate the way
// containsFoldAny's any-non-ASCII rule did.

func foldEquivalentPresent(s string) bool {
	return strings.Contains(s, "ſ") || strings.Contains(s, "K")
}

func isRegexSpace(c byte) bool {
	// Go regexp \s is [\t\n\f\r ].
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || c == '_'
}

// foldAt reports whether lowercase ASCII needle matches
// s[i:] under ASCII case folding.
func foldAt(s string, i int, needle string) bool {
	if i+len(needle) > len(s) {
		return false
	}
	for j := 0; j < len(needle); j++ {
		c := s[i+j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != needle[j] {
			return false
		}
	}
	return true
}

func foldIndexFrom(s, needle string, from int) int {
	for i := from; i+len(needle) <= len(s); i++ {
		if foldAt(s, i, needle) {
			return i
		}
	}
	return -1
}

// needsStrip reports whether strings.Map in scrub would
// change s: a stripped control/format rune, or invalid
// UTF-8 (Map rewrites it to U+FFFD). No strip rune and
// valid UTF-8 means Map is the identity.
func needsStrip(s string) bool {
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
				return true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			return true
		}
		if r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f || r == 0x2028 || r == 0x2029 ||
			r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			return true
		}
		i += size
	}
	return false
}

// headerGate: headerRe needs \b(authorization|cookie)
// \s*[:=] and a value character after the separator.
func headerGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	for _, word := range []string{"authorization", "cookie"} {
		for from := 0; ; {
			i := foldIndexFrom(s, word, from)
			if i < 0 {
				break
			}
			from = i + 1
			if i > 0 && isWordByte(s[i-1]) {
				continue
			}
			j := i + len(word)
			for j < len(s) && isRegexSpace(s[j]) {
				j++
			}
			if j+1 < len(s) && (s[j] == ':' || s[j] == '=') {
				return true
			}
		}
	}
	return false
}

// bearerGate: bearerRe/bearerShortRe need \bbearer\s+
// and at least 4 token characters.
func bearerGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	for from := 0; ; {
		i := foldIndexFrom(s, "bearer", from)
		if i < 0 {
			return false
		}
		from = i + 1
		if i > 0 && isWordByte(s[i-1]) {
			continue
		}
		j := i + len("bearer")
		if j >= len(s) || !isRegexSpace(s[j]) {
			continue
		}
		for j < len(s) && isRegexSpace(s[j]) {
			j++
		}
		n := 0
		for j+n < len(s) && isBearerTokenByte(s[j+n]) {
			n++
		}
		if n >= 4 {
			return true
		}
	}
}

func isBearerTokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
		c >= 'A' && c <= 'Z' || strings.IndexByte("._~+/=-", c) >= 0
}

// basicGate: basicRe needs \bbasic\s+ and at least 8
// base64 characters.
func basicGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	for from := 0; ; {
		i := foldIndexFrom(s, "basic", from)
		if i < 0 {
			return false
		}
		from = i + 1
		if i > 0 && isWordByte(s[i-1]) {
			continue
		}
		j := i + len("basic")
		if j >= len(s) || !isRegexSpace(s[j]) {
			continue
		}
		for j < len(s) && isRegexSpace(s[j]) {
			j++
		}
		n := 0
		for j+n < len(s) && (s[j+n] >= '0' && s[j+n] <= '9' ||
			s[j+n] >= 'a' && s[j+n] <= 'z' ||
			s[j+n] >= 'A' && s[j+n] <= 'Z' ||
			s[j+n] == '+' || s[j+n] == '/') {
			n++
		}
		if n >= 8 {
			return true
		}
	}
}

// markerVariantGate: markerVariantRe needs the literal
// b0la-canary- prefix (fold) and 32 hex digits. No
// non-ASCII rune folds to a letter in the prefix or to
// a hex digit, so the ASCII scan is exact.
func markerVariantGate(s string) bool {
	const prefix = "b0la-canary-"
	for from := 0; ; {
		i := foldIndexFrom(s, prefix, from)
		if i < 0 {
			return false
		}
		from = i + 1
		j := i + len(prefix)
		if j+32 > len(s) {
			continue
		}
		ok := true
		for k := 0; k < 32; k++ {
			c := s[j+k]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
}

// tokenShapeGate: tokenShapeRe is case-sensitive except
// the slack/discord webhook alternatives, so the gate
// uses exact-case prefixes (the old fold gate opened on
// "sk" inside any word and on prose "asia").
func tokenShapeGate(s string) bool {
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "npm_", "sk-", "k_live_", "k_test_",
		"AKIA", "ASIA", "AIza", "xox", "xapp-", "SG.", "SK",
		"whsec_", "GOCSPX-", "ya29.", "hf_",
	} {
		if strings.Contains(s, prefix) {
			return true
		}
	}
	if foldEquivalentPresent(s) {
		return true
	}
	return foldIndexFrom(s, "hooks.slack.com", 0) >= 0 ||
		foldIndexFrom(s, "api/webhooks/", 0) >= 0
}

// labelShapes are the labelledRe/jsonLabelRe label
// alternatives as word sequences joined by an optional
// [-_ ] separator. Standalone token/secret also cover
// the compound labels that end in them, but the full
// shapes are listed because the separator after the
// full label is what the regex consumes
// (aws_secret_access_key, secret_key).
var labelShapes = [][]string{
	{"authorization"}, {"cookie"}, {"token"},
	{"password"}, {"passwd"}, {"pwd"}, {"secret"},
	{"api", "key"}, {"private", "key"}, {"session", "id"},
	{"access", "token"}, {"refresh", "token"},
	{"auth", "token"}, {"client", "secret"},
	{"secret", "key"}, {"aws", "secret", "access", "key"},
	// 2026-12-29d: code/phrase/cookie/key labels scrub
	// learned beside reportlint/signals/differ.
	{"reset", "code"}, {"two", "factor", "code"},
	{"security", "code"}, {"mnemonic"}, {"mnemonic", "phrase"},
	{"private", "exponent"}, {"pin", "code"}, {"set", "cookie"},
	{"passphrase"}, {"passcode"}, {"recovery", "code"},
	{"recovery", "codes"}, {"backup", "code"}, {"backup", "codes"},
	{"confirmation", "code"}, {"verification", "code"},
	{"otp", "code"}, {"seed", "phrase"}, {"access", "code"},
	{"activation", "code"}, {"unlock", "code"}, {"invite", "code"},
	{"pairing", "code"}, {"totp", "code"},
	{"authenticator", "code"}, {"derived", "key"}, {"root", "key"},
	{"backup", "key"}, {"vault", "key"}, {"connection", "string"},
}

// labelEndsAt returns every end offset of a label shape
// starting at i, and whether any is a password-family
// label (which redacts on a bare whitespace separator).
func labelEndsAt(s string, i int) (ends [4]int, n int, password bool) {
	for _, shape := range labelShapes {
		j := i
		ok := true
		for w, word := range shape {
			if w > 0 && j < len(s) &&
				(s[j] == '-' || s[j] == '_' || s[j] == ' ') {
				j++
			}
			if !foldAt(s, j, word) {
				ok = false
				break
			}
			j += len(word)
		}
		if !ok {
			continue
		}
		if len(shape) == 1 && (shape[0] == "password" ||
			shape[0] == "passwd" || shape[0] == "pwd") {
			password = true
		}
		dup := false
		for k := 0; k < n; k++ {
			if ends[k] == j {
				dup = true
			}
		}
		if !dup && n < len(ends) {
			ends[n] = j
			n++
		}
	}
	return ends, n, password
}

// labelValueAt extracts the value token labelledRe
// would capture at k (quoted or bare), or "" if none.
func labelValueAt(s string, k int) string {
	if k >= len(s) {
		return ""
	}
	if s[k] == '"' || s[k] == '\'' {
		if close := strings.IndexByte(s[k+1:], s[k]); close >= 0 {
			return s[k : k+1+close+1]
		}
	}
	j := k
	for j < len(s) && !isRegexSpace(s[j]) &&
		s[j] != ',' && s[j] != ';' && s[j] != '|' {
		j++
	}
	return s[k:j]
}

// labelledGate: labelledRe changes the string only on a
// label occurrence (preceded by start or a non-word
// byte) whose separator is explicit [:=], or whose
// label is password-family, or whose whitespace-
// separated value is credential-shaped. The scan checks
// every occurrence, so it is a superset of the matches
// the regex's left-to-right consumption would redact.
func labelledGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	for i := 0; i < len(s); i++ {
		// labelledRe's prefix is (^|[^A-Za-z0-9]): an
		// underscore before the label still matches
		// (_secret=...), unlike a \b boundary.
		if i > 0 && isAlnumByte(s[i-1]) {
			continue
		}
		ends, n, password := labelEndsAt(s, i)
		for e := 0; e < n; e++ {
			j := ends[e]
			k := j
			for k < len(s) && isRegexSpace(s[k]) {
				k++
			}
			if k < len(s) && (s[k] == ':' || s[k] == '=') {
				k++
				for k < len(s) && isRegexSpace(s[k]) {
					k++
				}
				if labelValueAt(s, k) != "" {
					return true
				}
				continue
			}
			if j < len(s) && isRegexSpace(s[j]) && k < len(s) {
				if v := labelValueAt(s, k); v != "" &&
					(password || credentialShaped(v)) {
					return true
				}
			}
		}
	}
	return false
}

// jsonLabelGate: jsonLabelRe needs a quote, a label, a
// quote, \s*:\s* and a value.
func jsonLabelGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '"' && s[i] != '\'' {
			continue
		}
		ends, n, _ := labelEndsAt(s, i+1)
		for e := 0; e < n; e++ {
			j := ends[e]
			if j >= len(s) || s[j] != '"' && s[j] != '\'' {
				continue
			}
			j++
			for j < len(s) && isRegexSpace(s[j]) {
				j++
			}
			if j >= len(s) || s[j] != ':' {
				continue
			}
			j++
			for j < len(s) && isRegexSpace(s[j]) {
				j++
			}
			if j < len(s) && !isRegexSpace(s[j]) &&
				s[j] != '}' && s[j] != ',' {
				return true
			}
		}
	}
	return false
}

// urlCredGate: urlCredRe needs ://, a non-empty
// [^/\s@]+ run, then @.
func urlCredGate(s string) bool {
	if foldEquivalentPresent(s) {
		// The scheme class is (?i)[a-z]; ſ/K can be a
		// scheme letter.
		return true
	}
	for from := 0; ; {
		i := strings.Index(s[from:], "://")
		if i < 0 {
			return false
		}
		j := from + i + 3
		from = j
		k := j
		for k < len(s) && s[k] != '/' && s[k] != '@' &&
			!isRegexSpace(s[k]) {
			k++
		}
		if k > j && k < len(s) && s[k] == '@' {
			return true
		}
	}
}

// querySecretGate: querySecretRe needs [?&]name= and a
// value character.
func querySecretGate(s string) bool {
	if foldEquivalentPresent(s) {
		return true
	}
	names := []string{"session", "auth", "key", "sig",
		"signature", "access_token", "token", "api_key",
		"password", "secret"}
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '?' && s[i] != '&' {
			continue
		}
		for _, name := range names {
			if foldAt(s, i+1, name) {
				j := i + 1 + len(name)
				if j+1 < len(s) && s[j] == '=' &&
					!isRegexSpace(s[j+1]) && s[j+1] != '&' {
					return true
				}
			}
		}
	}
	return false
}

// emailGate: emailRe needs a local-part character, @,
// and a dot with at least two letters after it in the
// domain run.
func emailGate(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != '@' {
			continue
		}
		c := s[i-1]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
			c >= 'A' && c <= 'Z' ||
			strings.IndexByte("._%+-", c) >= 0) {
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] >= '0' && s[j] <= '9' ||
			s[j] >= 'a' && s[j] <= 'z' ||
			s[j] >= 'A' && s[j] <= 'Z' ||
			s[j] == '.' || s[j] == '-') {
			j++
		}
		// A dot inside the run with 2+ letters after it.
		for d := i + 2; d+2 < j; d++ {
			if s[d] == '.' &&
				isLetterByte(s[d+1]) && isLetterByte(s[d+2]) {
				return true
			}
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || isLetterByte(c)
}

func isLetterByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// jwtGate: jwtRe needs eyJ and two dots after it.
func jwtGate(s string) bool {
	i := strings.Index(s, "eyJ")
	if i < 0 {
		return false
	}
	return strings.Count(s[i:], ".") >= 2
}
