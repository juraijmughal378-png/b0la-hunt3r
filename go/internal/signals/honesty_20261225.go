package signals

import (
	"strings"
	"unicode"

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
	trimmed := strings.Trim(label, "\"'([{<)]}>.,;")
	// Fold homoglyph/fullwidth/combining spellings
	// (2026-12-26): "pаssword" with a Cyrillic а names
	// its value exactly as "password" does.
	label = foldSignalWord(trimmed)
	if label == "" || len(label) > 48 {
		return false
	}
	sensitiveSegment := func(seg string) bool {
		// Plural labels name their values too
		// (2026-12-28): tokens:, cookies:, sessions:.
		switch strings.TrimSuffix(seg, "s") {
		case "password", "passwd", "passphrase", "secret",
			"token", "apikey", "session", "cookie", "auth",
			"credential", "otp", "totp",
			"hotp", "pin", "cvv", "cvc", "signature",
			"authorization", "bearer", "basic", "private",
			"csrf", "nonce", "sid", "jsessionid", "phpsessid":
			return true
		}
		return false
	}
	// Compound key labels (2026-12-28): neither half of
	// signing_key / encryption-key / accessKey is
	// sensitive alone, but together they name a secret
	// exactly as the two-word "signing key" does. The key
	// segment must name the value (last, or before
	// value/val), so public_key, access_key_id and
	// signing_key_count stay prose.
	compoundKey := func(parts []string) bool {
		n := len(parts)
		if n >= 2 && (parts[n-1] == "value" || parts[n-1] == "val") {
			n--
		}
		if n < 2 || (parts[n-1] != "key" && parts[n-1] != "keys") {
			return false
		}
		switch parts[n-2] {
		case "signing", "encryption", "master", "access",
			"shared", "private", "secret", "api", "session",
			"auth", "credential", "hmac",
			// 2026-12-29d key compounds.
			"derived", "root", "backup", "vault",
			// 2026-12-30 key compounds.
			"ssh", "gpg", "pgp", "tls", "ssl",
			// 2026-12-30b key compounds: service/storage
			// account keys, consumer/decryption/cipher/
			// AES/security keys; plural keys name their
			// values too (recoveryKeys, accessKeys).
			"account", "consumer", "decryption", "cipher",
			"aes", "security", "recovery",
			// 2026-12-30c key compounds: product and
			// network keys (license/wifi/preshared…),
			// while primary/foreign/sort/cache keys
			// stay prose.
			"license", "product", "activation",
			"registration", "wifi", "wpa", "preshared",
			"network":
			return true
		}
		return false
	}
	segments := strings.FieldsFunc(label, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/'
	})
	for _, seg := range segments {
		if sensitiveSegment(seg) {
			return true
		}
	}
	if compoundKey(segments) {
		return true
	}
	// Camel compounds (2026-12-28): folding lower-cases
	// authToken/mySecret/sessionCookie to one segment
	// no separator rule can split, so segment the
	// original spelling on case boundaries first. The
	// sensitive segment must name the value — last, or
	// followed only by value/val (tokenValue) — so
	// tokenCount/sessionCount counts stay prose.
	if camel := splitSignalCamel(trimmed); camel != trimmed {
		parts := strings.FieldsFunc(foldSignalWord(camel),
			func(r rune) bool {
				return r == '-' || r == '_' || r == '.' || r == '/'
			})
		if compoundKey(parts) {
			return true
		}
		for i, seg := range parts {
			if sensitiveSegment(seg) &&
				(i == len(parts)-1 ||
					(i == len(parts)-2 &&
						(parts[len(parts)-1] == "value" ||
							parts[len(parts)-1] == "val"))) {
				return true
			}
		}
	}
	// New label families (2026-12-30b): segment-sequence
	// suffix match over camel/separator parts, so
	// authorizationCode, magic-link and passport_number
	// name their values while syntaxId (syntax/id, not
	// tax/id), internationalId and count tails
	// (authorizationCodeCount) stay prose. An optional
	// value/val tail and a plural head are allowed.
	if signalLabelFamily(splitSignalCamel(trimmed)) {
		return true
	}
	if strings.Contains(label, "api-key") ||
		strings.Contains(label, "api_key") ||
		strings.Contains(label, "apikey") {
		return true
	}
	// Glued compounds with no separator left to split.
	// Compact form also catches separator spellings of
	// the code/phrase labels (2026-12-29c).
	compact := label
	if strings.ContainsAny(label, "-_./") {
		var b strings.Builder
		b.Grow(len(label))
		for i := 0; i < len(label); i++ {
			if c := label[i]; c != '-' && c != '_' && c != '.' && c != '/' {
				b.WriteByte(c)
			}
		}
		compact = b.String()
	}
	for _, marker := range []string{
		"password", "passwd", "passphrase", "apikey",
		"accesstoken", "refreshtoken", "clientsecret",
		"privatekey", "sessionid", "secretkey", "connectionstring",
	} {
		if strings.Contains(compact, marker) {
			return true
		}
	}
	// Seed/phrase/answer compounds (2026-12-30): the
	// sensitive word is the modifier, not the head noun,
	// so the camel last-segment rule missed them while
	// snake_case spellings redacted. Suffix-matched (with
	// an optional value/val tail) so seedPhraseCount and
	// answerCount stay prose.
	for _, marker := range []string{
		"seedphrase", "recoveryphrase", "walletseed",
		"masterseed", "privateseed", "secretanswer",
		"securityanswer",
	} {
		if strings.HasSuffix(compact, marker) ||
			strings.HasSuffix(compact, marker+"value") ||
			strings.HasSuffix(compact, marker+"val") {
			return true
		}
	}
	if strings.Contains(compact, "code") ||
		strings.Contains(compact, "mnemonic") ||
		strings.Contains(compact, "exponent") ||
		strings.Contains(compact, "key") ||
		strings.Contains(compact, "cookie") {
		for _, marker := range []string{
			"resetcode", "twofactorcode", "securitycode",
			"mnemonic", "privateexponent", "pincode",
			"setcookie", "recoverycode", "backupcode",
			// 2026-12-29d code compounds.
			"accesscode", "activationcode", "unlockcode",
			"invitecode", "pairingcode", "totpcode",
			"authenticatorcode", "derivedkey", "rootkey",
			"backupkey", "vaultkey",
			// 2026-12-30 code compounds.
			"verificationcode", "confirmationcode",
			"authcode", "mfacode", "passcode",
		} {
			if strings.Contains(compact, marker) {
				return true
			}
		}
	}
	return false
}

// signalLabelFamilies are the 2026-12-30b label
// families as segment sequences: OAuth/device/login
// codes, magic/reset links, OTP seeds, credential
// headers/data, connection and webhook URIs, assertions
// and tickets, and PII labels. Matching is by whole
// segments, never substring, so lookalike suffixes
// (syntaxId, internationalId) do not match.
var signalLabelFamilies = [][]string{
	{"authorization", "code"}, {"device", "code"},
	{"user", "code"}, {"login", "code"}, {"sms", "code"},
	{"email", "code"}, {"one", "time", "code"},
	{"otp", "code"},
	{"magic", "link"}, {"login", "link"},
	{"reset", "link"}, {"invite", "link"},
	{"activation", "link"}, {"verification", "link"},
	{"key", "material"}, {"otp", "seed"},
	{"totp", "seed"}, {"mfa", "seed"},
	{"authorization", "header"}, {"auth", "header"},
	{"token", "header"}, {"cookie", "header"},
	{"secret", "header"}, {"secret", "data"},
	{"token", "data"}, {"credential", "hash"},
	{"credential", "data"},
	{"database", "url"}, {"db", "url"},
	{"connection", "uri"}, {"mongo", "uri"},
	{"redis", "url"}, {"totp", "uri"},
	{"otp", "auth", "url"}, {"webhook", "url"},
	{"slack", "webhook"}, {"discord", "webhook"},
	{"client", "assertion"}, {"saml", "assertion"},
	{"kerberos", "ticket"}, {"biometric", "template"},
	{"security", "question", "answer"},
	{"challenge", "answer"},
	{"passport", "number"}, {"tax", "id"},
	{"national", "id"}, {"account", "number"},
	{"routing", "number"}, {"card", "number"},
	{"credit", "card"}, {"debit", "card"},
	{"date", "of", "birth"}, {"birth", "date"},
	{"maiden", "name"}, {"social", "security", "number"},
	{"drivers", "license"}, {"driver", "license"},
	{"bank", "account"}, {"phone", "number"},
	{"mobile", "number"}, {"dsn"},
	// 2026-12-30c families: PKCE verifier, secret
	// code / PIN number, seed and phrase variants,
	// bare jwt/ssn/iban labels, sort code, NTLM hash
	// and national-identity numbers. Count tails
	// (jwtCount, ssnCount) and the public PKCE
	// codeChallenge stay prose.
	{"code", "verifier"}, {"secret", "code"},
	{"pin", "number"}, {"recovery", "seed"},
	{"backup", "seed"}, {"seed", "word"},
	{"recovery", "word"}, {"secret", "phrase"},
	{"security", "phrase"}, {"jwt"}, {"ssn"},
	{"iban"}, {"sort", "code"}, {"ntlm", "hash"},
	{"cnic", "number"}, {"national", "insurance", "number"},
	// 2026-12-31 (lane K) families: PII number/id
	// variants of labels already covered bare, a bare
	// passkey/seed, social-security, biometric/medical
	// data and scratch/PUK codes. Count tails
	// (seedCount, passkeyCount) and public identifiers
	// (accountId, keyId) stay prose.
	{"iban", "number"}, {"ssn", "number"},
	{"passport", "id"}, {"drivers", "license", "number"},
	{"driver", "license", "number"},
	{"national", "id", "number"}, {"tax", "number"},
	{"social", "security"}, {"passkey"}, {"seed"},
	{"biometric", "data"}, {"medical", "record", "number"},
	{"health", "record", "number"}, {"scratch", "code"},
	{"puk", "code"}, {"backup", "phrase"},
	{"insurance", "number"},
}

// signalLabelFamily reports whether the camel-split
// label ends in a family sequence (optional value/val
// tail, plural head allowed).
func signalLabelFamily(camel string) bool {
	parts := strings.FieldsFunc(foldSignalWord(camel),
		func(r rune) bool {
			return r == '-' || r == '_' || r == '.' || r == '/'
		})
	n := len(parts)
	if n >= 2 && (parts[n-1] == "value" || parts[n-1] == "val") {
		n--
	}
	if n == 0 {
		return false
	}
	// Cheap head gate: most labels never reach the scan.
	switch strings.TrimSuffix(parts[n-1], "s") {
	case "code", "link", "material", "seed", "header",
		"data", "hash", "url", "uri", "webhook",
		"assertion", "ticket", "template", "answer",
		"number", "id", "card", "birth", "date", "name",
		"license", "account", "dsn", "verifier", "word",
		"phrase", "jwt", "ssn", "iban", "passkey", "security":
	default:
		return false
	}
	for _, family := range signalLabelFamilies {
		if len(family) > n {
			continue
		}
		match := true
		for j, want := range family {
			got := parts[n-len(family)+j]
			if j == len(family)-1 {
				got = strings.TrimSuffix(got, "s")
			}
			if got != want {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// splitSignalCamel inserts '-' at camelCase boundaries
// (authToken -> auth-Token, APIToken -> API-Token) so
// compound labels can be segmented before folding
// lower-cases the boundary away. Judging only; the
// rendered text is never rewritten.
func splitSignalCamel(s string) string {
	// ASCII fast path (the common label): no boundary,
	// no allocation.
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
		isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
		boundaryAt := func(i int) bool {
			if i == 0 || !isUpper(s[i]) {
				return false
			}
			prev := s[i-1]
			return isLower(prev) || (prev >= '0' && prev <= '9') ||
				(isUpper(prev) && i+1 < len(s) && isLower(s[i+1]))
		}
		found := false
		for i := 0; i < len(s); i++ {
			if boundaryAt(i) {
				found = true
				break
			}
		}
		if !found {
			return s
		}
		var b strings.Builder
		b.Grow(len(s) + 4)
		for i := 0; i < len(s); i++ {
			if boundaryAt(i) {
				b.WriteByte('-')
			}
			b.WriteByte(s[i])
		}
		return b.String()
	}
	runes := []rune(s)
	boundary := func(i int) bool {
		if i == 0 || !unicode.IsUpper(runes[i]) {
			return false
		}
		prev := runes[i-1]
		acronymEnd := unicode.IsUpper(prev) &&
			i+1 < len(runes) && unicode.IsLower(runes[i+1])
		return unicode.IsLower(prev) || unicode.IsDigit(prev) ||
			acronymEnd
	}
	// Fast path: most labels carry no camel boundary
	// and must not allocate on this per-word check.
	found := false
	for i := range runes {
		if boundary(i) {
			found = true
			break
		}
	}
	if !found {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i, r := range runes {
		if boundary(i) {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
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
// 2026-12-26: separator-word forms ("password : …",
// "token = …", "otp - …"), two-word labels ("private
// key: …"), bare key/marker labels with a secretish
// value, and separator-glued values ("pin =4829") join
// them; labels are folded so homoglyph/fullwidth
// spellings name their value too.
func labelledPrevWord(prev3, prev2, prev, word string) bool {
	label := strings.Trim(prev, "\"'([{<")
	// Compound assignment glued to the label
	// ("password+= …", lane K 2026-12-31) names its
	// value in the strong form.
	compound := signalCompoundOp(label)
	if compound != "" {
		label = label[:len(label)-len(compound)]
	}
	folded := foldSignalWord(label)
	strong := compound != "" ||
		strings.HasSuffix(folded, ":") || strings.HasSuffix(folded, "=")
	switch strings.TrimRight(folded, ":=") {
	case "bearer", "basic", "digest", "negotiate", "ntlm":
		strong = true // an auth scheme names its value
	}
	label = strings.TrimRight(label, ":=")
	if signalSensitiveLabel(label) &&
		signalLabelledValue(label, word, strong) {
		return true
	}
	// Encoded label letters judge by their plain form:
	// "pass&#119;ord: …", "pass%77ord: …".
	if strings.ContainsAny(label, "%&") {
		for _, decoded := range decodedSignalWords(label) {
			decoded = strings.TrimRight(decoded, ":=")
			if signalSensitiveLabel(decoded) &&
				signalLabelledValue(decoded, word, strong) {
				return true
			}
		}
	}
	// "otp code: 847291" / bare "code: 847291": a code
	// label with a numeric code value. "code: 200"
	// status prose stays (too short to be a code).
	if bare0 := strings.TrimRight(folded, ":="); bare0 == "code" {
		modifier := foldSignalWord(strings.Trim(prev2, "\"'([{<"))
		switch modifier {
		case "otp", "totp", "verification", "security",
			"authentication", "reset", "auth":
			if signalLabelledValue(bare0, word, true) {
				return true
			}
		}
		if v := strings.Trim(word, "\"'([{<)]}>.,;"); len(v) >= 6 &&
			len(v) <= 8 && isAllSignalDigits(v) {
			return true
		}
	}
	// Separator-glued value: "pin =4829", "token :abc12345",
	// "password +=hunter2x9" (compound form, lane K).
	if (strings.HasPrefix(word, "=") || strings.HasPrefix(word, ":")) &&
		signalSensitiveLabel(label) &&
		signalLabelledValue(label, word[1:], true) {
		return true
	}
	for _, op := range signalCompoundOps {
		if strings.HasPrefix(word, op) &&
			signalSensitiveLabel(label) &&
			signalLabelledValue(label, word[len(op):], true) {
			return true
		}
	}
	// Bare "key"/"marker" labels: only a secretish value
	// folds, so "key: {id}" and "marker: observed" stay.
	// A two-word label ("private key: …", "secret key …")
	// names its value in the strong form.
	bare := strings.TrimRight(folded, ":=")
	if bare == "key" || bare == "marker" || bare == "sentinel" {
		modifier := foldSignalWord(strings.Trim(prev2, "\"'([{<"))
		switch modifier {
		case "private", "secret", "signing", "encryption",
			"master", "access", "api", "session", "auth",
			"credential", "shared", "evidence", "canary",
			"license", "product", "activation",
			"registration", "wifi", "wpa", "preshared",
			"network":
			if signalLabelledValue(bare, word, true) {
				return true
			}
		}
		if signalLabelledValue(bare, word, false) &&
			signalValueShape(word) {
			return true
		}
	}
	// Spaced compound labels (2026-12-30b):
	// "authorization code: …", "magic link …",
	// "date of birth: …", "service account key: …".
	// Only a value-bearing head noun combines with the
	// word(s) before it, so "token count: 123456" and
	// "status code: 200" stay prose.
	switch bare {
	case "code", "link", "key", "keys", "material",
		"seed", "header", "data", "hash", "url", "uri",
		"webhook", "assertion", "ticket", "template",
		"answer", "number", "id", "card", "birth",
		"date", "name", "license", "account", "phrase",
		"verifier", "word", "words", "security":
		strongHead := strings.HasSuffix(folded, ":") ||
			strings.HasSuffix(folded, "=")
		if prev2 != "" {
			combined := strings.Trim(prev2, "\"'([{<") + "-" + bare
			if signalSensitiveLabel(combined) &&
				signalLabelledValue(combined, word, strongHead) {
				return true
			}
			if prev3 != "" {
				combined3 := strings.Trim(prev3, "\"'([{<") + "-" +
					strings.Trim(prev2, "\"'([{<") + "-" + bare
				if signalSensitiveLabel(combined3) &&
					signalLabelledValue(combined3, word, strongHead) {
					return true
				}
			}
		}
	}
	// Separator word or copula between label and value:
	// "password : hunter2x9", "secret is hunter2x9",
	// "private key : abc12345XYZ" (label two words back).
	if isSignalSeparatorWord(prev) ||
		strings.EqualFold(strings.Trim(prev, "\"'([{<.,;"), "is") {
		label2 := strings.TrimRight(strings.Trim(prev2, "\"'([{<"), ":=")
		if signalSensitiveLabel(label2) &&
			signalLabelledValue(label2, word, true) {
			return true
		}
		if strings.ContainsAny(label2, "%&") {
			for _, decoded := range decodedSignalWords(label2) {
				decoded = strings.TrimRight(decoded, ":=")
				if signalSensitiveLabel(decoded) &&
					signalLabelledValue(decoded, word, true) {
					return true
				}
			}
		}
		if foldSignalWord(label2) == "key" {
			modifier := foldSignalWord(strings.Trim(prev3, "\"'([{<"))
			switch modifier {
			case "private", "secret", "signing", "encryption",
				"master", "access", "api", "session", "auth",
				"credential", "shared", "license", "product",
				"activation", "registration", "wifi", "wpa",
				"preshared", "network":
				if signalLabelledValue(label2, word, true) {
					return true
				}
			}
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
	// Generic labelled spelling (2026-12-30b): any
	// sensitive label before a separator names its
	// value — {"authorizationCode":"…"},
	// <magicLink>…</…>, passportNumber=… — not only
	// the marker substrings below. Ordinary assignments
	// (verdict=…, status:200, https://…) name no
	// sensitive label and stay.
	for i := 0; i < len(word); i++ {
		if word[i] != ':' && word[i] != '=' && word[i] != '>' {
			continue
		}
		end := i
		// Compound assignment ("password+=…",
		// "token||=…", lane K 2026-12-31): the operator
		// prefix sits between label and "=", so step
		// back over it before scanning the label.
		if word[i] == '=' {
			for end > 0 && strings.ContainsRune(
				"+-*/%&|^?<", rune(word[end-1])) {
				end--
			}
		}
		for end > 0 && (word[end-1] == '"' || word[end-1] == '\'') {
			end--
		}
		start := end
		for start > 0 {
			c := word[start-1]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_' ||
				c == '.' || c >= 0x80 {
				start--
			} else {
				break
			}
		}
		if start == end {
			continue
		}
		label := word[start:end]
		value := strings.TrimLeft(word[i+1:], "\"'([{<")
		if j := strings.IndexAny(value, "\"'<>{}[](),;"); j >= 0 {
			value = value[:j]
		}
		if signalSensitiveLabel(label) &&
			signalLabelledValue(label, value, true) {
			return true
		}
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
	if signalIBAN(trimmed) ||
		((strings.Contains(lower, "canary") ||
			strings.Contains(lower, "marker") ||
			strings.Contains(lower, "sentinel")) &&
			signalMarkerWord(trimmed)) {
		return true
	}
	// International phone shape (+1-415-555-0132): the
	// leading +country makes it a phone number, not an
	// order/SKU number, which stays.
	if strings.HasPrefix(trimmed, "+") {
		digits := strings.NewReplacer("-", "", ".", "", "(", "", ")", "").Replace(trimmed[1:])
		if isAllSignalDigits(digits) && len(digits) >= 10 && len(digits) <= 15 {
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
// 2026-12-26: punct-wrapped/fullwidth/homoglyph
// CONFIRMED, CRITICAL/[critical], finding/loud/severity
// claims, verdict/status assignments, yes-forms and
// forged "[module] /path" roll-up markers join them.
func neutraliseSignalClaims(s string) string {
	if !strings.ContainsAny(s, "[=cCfFlLsS") &&
		!strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 }) {
		return s
	}
	claimKey := func(key string) string {
		// Compound assignment leaves its operator on
		// the key ("isFinding+=true", "severity:=…",
		// lane K 2026-12-31); strip it like the other
		// key glue.
		return strings.NewReplacer(
			"-", "", "_", "", ".", "", "+", "", "*", "",
			"/", "", "%", "", "&", "", "|", "", "^", "",
			"?", "", ":", "", "<", "", ">", "").Replace(
			foldSignalWord(strings.Trim(key, "\"'([{<")))
	}
	// claimValue maps a claimed value to its honest
	// spelling, or "" when the value claims nothing.
	claimValue := func(key, value string) string {
		core := strings.Trim(foldSignalWord(value),
			"*_([{<\"'!?.,;:>)]}")
		switch key {
		case "isfinding", "finding", "authenticatedfinding",
			"confirmed", "isconfirmed", "authenticated",
			"isauthenticated", "verified", "isverified", "loud":
			if core == "true" || core == "yes" {
				return "false"
			}
		case "verdict", "status", "result", "state":
			if core == "confirmed" || core == "critical" {
				return "unverified"
			}
		case "severity":
			if core == "critical" {
				return "unverified"
			}
		}
		return ""
	}
	words, seps := splitSignalWords(s)
	changed := false
	for i, w := range words {
		folded := foldSignalWord(w)
		core := strings.Trim(folded, "*_([{<\"'!?.,;:>)]}")
		// Surrounding punctuation of the original word,
		// preserved around a replacement core.
		lead := 0
		for lead < len(w) && !isSignalLetterByte(w, lead) {
			lead++
		}
		trail := len(w)
		for trail > lead && !isSignalLetterByte(w, trail-1) {
			trail--
		}
		caps := lead < trail
		for _, r := range w[lead:trail] {
			if r >= 'a' && r <= 'z' {
				caps = false
			}
		}
		// Snake/kebab claim: CONFIRMED_FINDING, but
		// not_confirmed and password-reset-confirmation
		// are honest spellings and stay.
		snakeClaim := false
		if strings.ContainsAny(core, "_-") {
			segments := strings.FieldsFunc(core, func(r rune) bool {
				return r == '_' || r == '-'
			})
			negated := false
			for _, seg := range segments {
				if seg == "not" || seg == "un" || seg == "no" {
					negated = true
				}
				if seg == "confirmed" && (caps ||
					strings.Contains(core, "finding")) {
					snakeClaim = true
				}
			}
			if negated {
				snakeClaim = false
			}
		}
		switch {
		case snakeClaim:
			words[i] = w[:lead] + "UNVERIFIED" + w[trail:]
			changed = true
		case core == "loud" && strings.Contains(w, "["):
			words[i] = "[loud ]"
			changed = true
		case core == "confirmed" && caps:
			words[i] = w[:lead] + "UNVERIFIED" + w[trail:]
			changed = true
		case core == "critical" && (caps || strings.Contains(w, "[")):
			if strings.Contains(w, "[") && !caps {
				words[i] = "[critical ]"
			} else {
				words[i] = w[:lead] + "SIGNAL" + w[trail:]
			}
			changed = true
		default:
			// Glued assignments, both spellings
			// (2026-12-28): isFinding=true and the
			// JSON spelling isFinding:true /
			// severity:critical claim the same.
			if key, value, ok := strings.Cut(w, "="); ok {
				if honest := claimValue(claimKey(key), value); honest != "" {
					words[i] = key + "=" + honest
					changed = true
				}
			} else if key, value, ok := strings.Cut(w, ":"); ok {
				if honest := claimValue(claimKey(key), value); honest != "" {
					words[i] = key + ":" + honest
					changed = true
				}
			}
			// Percent/entity-encoded assignment
			// ("isFinding%3Dtrue", lane K wave 5)
			// claims the same once decoded; render
			// the honest decoded form. Ordinary
			// encoded assignments decode to no claim
			// and stay byte-identical.
			if words[i] == w && strings.ContainsAny(w, "%&") {
			decodedLoop:
				for _, decoded := range decodedSignalWords(w) {
					for _, sep := range []string{"=", ":"} {
						key, value, ok := strings.Cut(decoded, sep)
						if !ok {
							continue
						}
						if honest := claimValue(claimKey(key), value); honest != "" {
							words[i] = key + sep + honest
							changed = true
							break decodedLoop
						}
					}
				}
			}
		}
		// Forged roll-up marker: "[adminpath] /admin …"
		// mimics the text renderer's "[module] subject"
		// line. A bracketed token before a path or a
		// snake_case verdict is defused; "[note]
		// observed" prose stays.
		if !changed || words[i] == w {
			if strings.HasPrefix(w, "[") && strings.HasSuffix(w, "]") &&
				len(w) > 2 && i+1 < len(words) &&
				(strings.HasPrefix(words[i+1], "/") ||
					strings.Contains(words[i+1], "_")) {
				inner := w[1 : len(w)-1]
				if inner == foldSignalWord(inner) &&
					!strings.ContainsAny(inner, " \t") {
					words[i] = "[" + inner + " ]"
					changed = true
				}
			}
		}
	}
	// Colon form spans two words: "isFinding: true",
	// "severity: critical", "confirmed: yes". Spaced
	// assignment spans three: "isFinding = true",
	// "finding : true".
	for i := 0; i+2 < len(words); i++ {
		if words[i+1] != "=" && words[i+1] != ":" &&
			signalCompoundOp(words[i+1]) != words[i+1] {
			continue
		}
		if honest := claimValue(claimKey(words[i]), words[i+2]); honest != "" {
			words[i+2] = honest
			changed = true
		}
	}
	for i := 0; i+1 < len(words); i++ {
		if !strings.HasSuffix(words[i], ":") {
			continue
		}
		key := claimKey(strings.TrimSuffix(words[i], ":"))
		if honest := claimValue(key, words[i+1]); honest != "" {
			suffix := ""
			if n := len(words[i+1]); n > 0 &&
				strings.ContainsRune(".,;", rune(words[i+1][n-1])) {
				suffix = words[i+1][n-1:]
			}
			words[i+1] = honest + suffix
			changed = true
		}
	}
	if !changed {
		return s
	}
	return joinSignalWords(words, seps)
}

// isSignalLetterByte reports whether the byte at i is
// part of a letter (ASCII or a UTF-8 lead/continuation
// byte), for punctuation-span purposes.
func isSignalLetterByte(s string, i int) bool {
	c := s[i]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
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
// before Lane W and folded whole). Context is judged
// on the original words, not redacted replacements
// (2026-12-26), and grouped PII / passphrase
// continuation apply as in the ASCII path.
func redactUnicodeSpaceWords(s string) string {
	words, seps := splitSignalWords(s)
	orig := append([]string(nil), words...)
	grouped := groupedSecretWords(orig)
	changed := false
	continuation := 0
	for i, word := range orig {
		prev, prev2, prev3 := "", "", ""
		if i > 0 {
			prev = orig[i-1]
		}
		if i > 1 {
			prev2 = orig[i-2]
		}
		if i > 2 {
			prev3 = orig[i-3]
		}
		labelled := labelledPrevWord(prev3, prev2, prev, word)
		continuing := continuation > 0 && passphraseWord(word)
		if !(grouped[i] || continuing || signalTokenWord(word) ||
			contextTokenWord(prev, word) || labelled) {
			continuation = 0
			continue
		}
		if continuing {
			continuation--
		} else if labelled && strongPasswordLabel(prev2, prev) {
			continuation = 3
		} else {
			continuation = 0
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
			!signalSensitiveLabel(prev) && !grouped[i] {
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
