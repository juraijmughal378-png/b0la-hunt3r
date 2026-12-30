package negtest

// Lane E 2026-12-23 descriptor secret hardening.
//
// The wave3A guard refused strong provider shapes, but
// the request body is embedded verbatim in all three
// committed artefacts and could still carry a plain
// credential assignment ({"password":"..."},
// {"api_key":"..."}, session=...), a Cookie/Authorization
// header, a database connection string, an Azure
// AccountKey, a signed-URL sig= parameter or a newer
// provider token. Encoded spellings (%67hp_...,
// \u0067hp_..., fullwidth, zero-width-split) also
// rendered as the secret to a decoding consumer while
// matching no shape. Both are refused here, naming only
// the field and shape kind, never the value. Dummy test
// data stays legal: changeme/example/redacted/expired
// values and unquoted all-letter prose after a colon
// ("token: expired") generate normally.

import (
	"regexp"
	"strings"
)

var laneEExtraDescriptorPatterns = []struct {
	kind  string
	re    *regexp.Regexp
	check func(m []string) bool
}{
	// Adversarial review: any scheme (nats://,
	// cassandra://, …), demo/example userinfo vetted;
	// http(s) is the basic_auth_url pattern.
	{"connection_string_url", regexp.MustCompile(
		`(?i)\b[a-z][a-z0-9+.-]{1,31}://([^\s/@:]*):([^\s/@]+)@([^\s/@:]+)?`),
		func(m []string) bool {
			lower := strings.ToLower(m[0])
			if strings.HasPrefix(lower, "http://") ||
				strings.HasPrefix(lower, "https://") {
				return false
			}
			return advUserinfoLike(m[1], m[2], m[3])
		}},
	{"azure_connection_string", regexp.MustCompile(
		`(?i)\b(?:accountkey|sharedaccesskey|sharedaccesssignature)\s*=\s*([^\s;]{8,})`),
		func(m []string) bool { return !laneESafeCredentialValue(m[1]) }},
	{"stripe_webhook_secret", regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{16,}\b`),
		advProviderBodyLike("whsec_")},
	{"docker_pat", regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{16,}\b`), nil},
	{"huggingface_token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("hf_")},
	{"google_oauth_token", regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{20,}\b`), nil},
	{"google_oauth_client_secret", regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{16,}\b`), nil},
	{"groq_key", regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("gsk_")},
	{"supabase_key", regexp.MustCompile(`\bsbp_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("sbp_")},
	{"shopify_token", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}\b`), nil},
	{"digitalocean_token", regexp.MustCompile(`\bdop_v1_[A-Za-z0-9]{32,}\b`), nil},
	{"telegram_bot_token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b`), nil},
	{"authorization_scheme_token", regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*(?:basic|token|apikey|api[-_ ]?key)\s+([A-Za-z0-9._~+/=-]{8,})`),
		func(m []string) bool { return bearerTokenLike(m[1]) }},
	{"cookie_header", regexp.MustCompile(
		`(?i)\b(?:set-)?cookie\s*:\s*([A-Za-z0-9_-]+)=([^\s;]{8,})`),
		func(m []string) bool { return advCookieLike(m[1], m[2]) }},
	{"signed_url_parameter", regexp.MustCompile(
		`(?i)(?:^|[?&;\s"'])(?:sig|signature|x-amz-signature|x-goog-signature)\s*=\s*([^\s&#"',;\]}]{8,})`),
		func(m []string) bool { return advSignedLike(m[1]) }},
	// Credential assignments. Capture groups: key,
	// separator, quote, value.
	{"credential_assignment", regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]*` +
			`(password|passwd|passphrase|pwd|api[_-]?key|secret[_-]?access[_-]?key|secret[_-]?key|` +
			`access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|csrf[_-]?token|` +
			`private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|` +
			`client[_-]?secret|api[_-]?secret|app[_-]?secret|` +
			// Lane R 2026-12-30: label parity with
			// reportlint (2026-12-29c/d) — code/phrase/
			// exponent/cookie labels and the derived/
			// root/backup/vault key family shipped in
			// committed artefacts here.
			`reset[_-]?code|two[_-]?factor[_-]?code|security[_-]?code|` +
			`recovery[_-]?codes?|backup[_-]?codes?|confirmation[_-]?code|` +
			`verification[_-]?code|otp[_-]?code|mnemonic(?:[_-]?phrase)?|` +
			`seed[_-]?phrase|private[_-]?exponent|pin[_-]?code|` +
			`set[_]?cookie|passcode|access[_-]?code|activation[_-]?code|` +
			`unlock[_-]?code|invite[_-]?code|pairing[_-]?code|totp[_-]?code|` +
			`authenticator[_-]?code|derived[_-]?key|root[_-]?key|` +
			`backup[_-]?key|vault[_-]?key|` +
			`token|session(?:[_-]?(?:id|cookie))?|credentials?|auth|secret|connection[_-]?string|dsn)` +
			`["']?\s*([:=])\s*(["']?)([^\s"',;\]}]{4,})`),
		laneEAssignmentLike},
}

// laneESafeCredentialValue reports whether a captured
// value is a dummy/redacted/example form that may ship
// in a committed artefact.
func laneESafeCredentialValue(value string) bool {
	if advSafeEnum(value) {
		return true
	}
	value = strings.TrimRight(value, ".,)]}>\"'")
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "$") || strings.HasPrefix(lower, "{{") ||
		strings.HasPrefix(lower, "<") || strings.HasPrefix(lower, "[") {
		return true
	}
	for _, safe := range []string{
		"redacted", "changeme", "change-me", "example", "sample",
		"dummy", "placeholder", "your-", "your_", "insert", "todo",
		"xxx", "***", "none", "null", "undefined", "required",
		"optional", "missing", "empty", "unset", "not-set",
		"not_set", "n/a", "true", "false", "password", "passwd",
		"pass", "user", "username", "expired", "invalid",
	} {
		if lower == safe || strings.HasPrefix(lower, safe+"-") ||
			strings.HasPrefix(lower, safe+"_") {
			return true
		}
	}
	return false
}

// laneEQueryCredentialLike vets a token/session/sig
// value: a state word is prose, a digit/symbol/mixed
// value is a live credential.
func laneEQueryCredentialLike(value string) bool {
	value = strings.TrimRight(value, ".,)]}>\"'")
	if len(value) < 4 || laneESafeCredentialValue(value) ||
		advHyphenProse(value) {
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

// laneEAssignmentLike vets a credential assignment.
// Token/session/auth values use the query vetting;
// password/api_key/secret values count in the equals
// and quoted forms, while an unquoted all-letter value
// after a colon is prose.
func laneEAssignmentLike(m []string) bool {
	key := strings.ToLower(m[1])
	sep, quote, value := m[2], m[3], strings.TrimRight(m[4], ".)]}>")
	if quote == "" {
		// An unquoted value ends at the next query pair.
		if i := strings.IndexByte(value, '&'); i >= 0 {
			value = value[:i]
		}
	}
	if len(value) < 4 || laneESafeCredentialValue(value) {
		return false
	}
	if (key == "dsn" || strings.Contains(key, "connection")) &&
		advSchemeNameValue(value) {
		return false
	}
	switch key {
	case "token", "session", "session_id", "session-id",
		"session_cookie", "session-cookie", "auth",
		"csrf_token", "csrf-token", "csrftoken":
		return laneEQueryCredentialLike(value)
	}
	if sep == ":" && quote == "" {
		if advHyphenProse(value) {
			return false
		}
		for _, r := range value {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return true
			}
		}
		return false
	}
	return true
}

// laneENormalizedViews returns the raw value plus its
// decoded/folded view, so an encoded or lookalike
// spelling is judged as the secret it renders as.
// Decoding is bounded to three layers.
func laneENormalizedViews(value string) []string {
	normalized := value
	for layer := 0; layer < 6; layer++ {
		next := laneEStripFormat(laneEDecodeEscapes(
			laneEDecodePercent(laneEStripFormat(
				advFoldLookalikes(
					laneEFoldFullwidth(normalized))))))
		if next == normalized {
			break
		}
		normalized = next
	}
	if normalized == value {
		return []string{value}
	}
	return []string{value, normalized}
}

func laneEFoldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xff01 + '!'
		case r == 0x3000:
			return ' '
		default:
			return r
		}
	}, s)
}

// laneEStripFormat removes invisible format characters
// (zero-width, bidi, variation selectors, tag chars)
// that split a shape without changing its rendering.
func laneEStripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0x00ad || r == 0x034f || r == 0x061c ||
			r == 0x180e || (r >= 0x180b && r <= 0x180f) ||
			r == 0x17b4 || r == 0x17b5 ||
			(r >= 0x200b && r <= 0x200f) ||
			(r >= 0x202a && r <= 0x202e) ||
			r == 0x2060 || (r >= 0x2061 && r <= 0x2064) ||
			(r >= 0x2066 && r <= 0x2069) ||
			r == 0x115f || r == 0x1160 || r == 0x3164 ||
			(r >= 0xfe00 && r <= 0xfe0f) || r == 0xfeff ||
			r == 0xffa0 || r == 0xfffc ||
			(r >= 0xe0000 && r <= 0xe01ef):
			return -1
		default:
			return r
		}
	}, s)
}

func laneEDecodePercent(s string) string {
	if !strings.ContainsAny(s, "%&") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) &&
			isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(byte(hexVal(s[i+1])<<4 | hexVal(s[i+2])))
			i += 3
			continue
		}
		if s[i] == '&' && i+2 < len(s) && s[i+1] == '#' {
			j := i + 2
			base := 10
			if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
				base, j = 16, j+1
			}
			start, n := j, 0
			for j < len(s) && j-start < 7 {
				d := laneEDigitVal(s[j], base)
				if d < 0 {
					break
				}
				n, j = n*base+d, j+1
			}
			if j > start && n > 0 && n <= 0x10ffff &&
				!(n >= 0xd800 && n <= 0xdfff) &&
				(j >= len(s) || s[j] == ';' ||
					(s[j] >= 'a' && s[j] <= 'z') ||
					(s[j] >= 'A' && s[j] <= 'Z')) {
				b.WriteRune(rune(n))
				i = j
				if i < len(s) && s[i] == ';' {
					i++
				}
				continue
			}
		}
		if s[i] == '&' {
			if semi := strings.IndexByte(s[i:], ';'); semi > 1 && semi <= 10 {
				if c, ok := laneENamedEntities[s[i+1:i+semi]]; ok {
					b.WriteByte(c)
					i += semi + 1
					continue
				}
			}
			matched := false
			for _, name := range []string{
				"percnt", "equals", "lowbar", "hyphen",
				"commat", "period", "colon", "quest",
				"dollar", "excl", "semi", "quot", "apos",
				"bsol", "sol", "num",
			} {
				if strings.HasPrefix(s[i+1:], name) {
					b.WriteByte(laneENamedEntities[name])
					i += 1 + len(name)
					matched = true
					break
				}
			}
			if matched {
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

var laneENamedEntities = map[string]byte{
	"equals": '=', "colon": ':', "quot": '"', "apos": '\'',
	"amp": '&', "lt": '<', "gt": '>', "sol": '/', "bsol": '\\',
	"percnt": '%', "num": '#', "semi": ';', "comma": ',',
	"period": '.', "lowbar": '_', "hyphen": '-', "plus": '+',
	"commat": '@', "quest": '?', "excl": '!', "dollar": '$',
	"lpar": '(', "rpar": ')', "lsqb": '[', "rsqb": ']',
	"lcub": '{', "rcub": '}', "vert": '|', "tilde": '~',
	"grave": '`', "circ": '^', "ast": '*',
}

func advSchemeNameValue(value string) bool {
	switch strings.ToLower(strings.TrimRight(value, ".,)]}>\"'")) {
	case "postgres", "postgresql", "mysql", "mariadb",
		"mongodb", "redis", "sqlite", "mssql", "sqlserver",
		"oracle", "amqp", "kafka", "cassandra", "nats":
		return true
	}
	return false
}

func laneEDigitVal(c byte, base int) int {
	var v int
	switch {
	case c >= '0' && c <= '9':
		v = int(c - '0')
	case c >= 'a' && c <= 'f':
		v = int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		v = int(c-'A') + 10
	default:
		return -1
	}
	if v >= base {
		return -1
	}
	return v
}

// laneEDecodeEscapes undoes JSON/JS \uXXXX and \xXX
// escapes for detection.
func laneEDecodeEscapes(s string) string {
	if !strings.ContainsAny(s, "\\%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+5 < len(s) && s[i+1] == 'u' {
			if v, ok := laneEHex(s[i+2 : i+6]); ok &&
				v > 0 && v <= 0x10ffff &&
				!(v >= 0xd800 && v <= 0xdfff) {
				b.WriteRune(rune(v))
				i += 6
				continue
			}
		}
		if s[i] == '\\' && i+2 < len(s) && s[i+1] == 'u' &&
			s[i+2] == '{' {
			if end := strings.IndexByte(s[i:], '}'); end > 3 &&
				end <= 9 {
				if v, ok := laneEHex(s[i+3 : i+end]); ok &&
					v > 0 && v <= 0x10ffff &&
					!(v >= 0xd800 && v <= 0xdfff) {
					b.WriteRune(rune(v))
					i += end + 1
					continue
				}
			}
		}
		if s[i] == '\\' && i+9 < len(s) && s[i+1] == 'U' {
			if v, ok := laneEHex(s[i+2 : i+10]); ok &&
				v > 0 && v <= 0x10ffff &&
				!(v >= 0xd800 && v <= 0xdfff) {
				b.WriteRune(rune(v))
				i += 10
				continue
			}
		}
		if s[i] == '\\' && i+1 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '7' {
			v, j := 0, i+1
			for j < len(s) && j < i+4 &&
				s[j] >= '0' && s[j] <= '7' {
				v = v*8 + int(s[j]-'0')
				j++
			}
			if v > 0 && v <= 0x10ffff {
				b.WriteRune(rune(v))
				i = j
				continue
			}
		}
		if s[i] == '\\' && i+1 < len(s) &&
			(s[i+1] == 'u' || s[i+1] == 'x') {
			n := 4
			if s[i+1] == 'x' {
				n = 2
			}
			if i+2+n <= len(s) {
				v, ok := 0, true
				for _, c := range []byte(s[i+2 : i+2+n]) {
					d := laneEDigitVal(c, 16)
					if d < 0 {
						ok = false
						break
					}
					v = v*16 + d
				}
				if ok && v > 0 && v <= 0x10ffff &&
					!(v >= 0xd800 && v <= 0xdfff) {
					b.WriteRune(rune(v))
					i += 2 + n
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// laneEExtraDescriptorSecretKind checks the lane E
// shapes over every normalized view, vetting each match
// incrementally so a dummy value first cannot shield a
// live one later in the same field.
func laneEExtraDescriptorSecretKind(value string) string {
	for _, view := range laneENormalizedViews(value) {
		for _, p := range laneEExtraDescriptorPatterns {
			if p.check == nil {
				if p.re.MatchString(view) {
					return p.kind
				}
				continue
			}
			for rest := view; rest != ""; {
				loc := p.re.FindStringSubmatchIndex(rest)
				if loc == nil {
					break
				}
				m := make([]string, len(loc)/2)
				for i := range m {
					if loc[2*i] >= 0 {
						m[i] = rest[loc[2*i]:loc[2*i+1]]
					}
				}
				if p.check(m) {
					return p.kind
				}
				rest = rest[loc[0]+1:]
			}
		}
	}
	return ""
}
