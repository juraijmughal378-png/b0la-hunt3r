package reportlint

// Lane E 2026-12-23 secret-echo hardening.
//
// The earlier waves covered the classic provider prefixes
// and password=/api_key= assignments, but a client report
// could still ship: a database/queue connection string
// (postgres://svc:<pass>@host, redis://:<pass>@host), an
// Azure AccountKey/SharedAccessSignature, newer provider
// tokens (Stripe webhook, Docker PAT, HuggingFace, Google
// OAuth, Groq, Supabase, Shopify, DigitalOcean, Telegram
// bot), an "Authorization: Token/ApiKey" header, a bare
// token:/passphrase=/pwd= assignment, and a signed-URL
// sig=/signature= parameter. Each shape below is vetted
// the same way the existing ones are: redacted, example
// and state-word forms ("token: expired", "sig=expired",
// postgres://user:password@) stay clean.
//
// Encoded spellings are judged decoded, one more layer
// than before: JSON/JS \uXXXX and \xXX escapes, named
// HTML entities (&equals;), a second percent/entity layer
// (%2567hp_...), fullwidth ASCII and variation-selector /
// tag-character splits all render as the secret in some
// consumer, so normalizeForScan folds them before the
// shape detectors run. Detection only; the original text
// is never rewritten or echoed.

import (
	"regexp"
	"strings"
)

// laneEExtraSecretPatterns are appended to secretPatterns
// by init so secretKindsIn, reportableFindingID and the
// SARIF export all share the wider detector set.
var laneEExtraSecretPatterns = []struct {
	kind    string
	re      *regexp.Regexp
	check   func(m []string) bool
	needles []string
	fold    bool
}{
	// Connection strings for the stores a report names:
	// scheme://user:pass@host and the empty-user
	// redis://:pass@host form. The https form is the
	// existing basic_auth_url pattern.
	// Adversarial review: any scheme, not just the
	// whitelisted stores (nats://, cassandra://, …).
	// http(s) is the basic_auth_url pattern above.
	{"connection_string_url", regexp.MustCompile(
		`(?i)\b[a-z][a-z0-9+.-]{1,31}://([^\s/@:]*):([^\s/@]+)@([^\s/@:]+)?`),
		func(m []string) bool {
			lower := strings.ToLower(m[0])
			if strings.HasPrefix(lower, "http://") ||
				strings.HasPrefix(lower, "https://") {
				return false
			}
			return basicAuthURLLike(m)
		}, []string{"://"}, true},
	// Azure storage / SAS connection-string pairs.
	{"azure_connection_string", regexp.MustCompile(
		`(?i)\b(?:accountkey|sharedaccesskey|sharedaccesssignature)\s*=\s*([^\s;]{8,})`),
		func(m []string) bool { return !safeCredentialValue(m[1]) },
		[]string{"accountkey", "sharedaccess"}, true},
	{"stripe_webhook_secret", regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{16,}\b`),
		advProviderBodyLike("whsec_"),
		[]string{"whsec_"}, false},
	{"docker_pat", regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{16,}\b`), nil,
		[]string{"dckr_pat_"}, false},
	{"huggingface_token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("hf_"),
		[]string{"hf_"}, false},
	{"google_oauth_token", regexp.MustCompile(`\bya29\.[A-Za-z0-9_-]{20,}\b`), nil,
		[]string{"ya29."}, false},
	{"google_oauth_client_secret", regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{16,}\b`), nil,
		[]string{"GOCSPX-"}, false},
	{"groq_key", regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("gsk_"),
		[]string{"gsk_"}, false},
	{"supabase_key", regexp.MustCompile(`\bsbp_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("sbp_"),
		[]string{"sbp_"}, false},
	{"shopify_token", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[A-Za-z0-9]{16,}\b`), nil,
		[]string{"shp"}, false},
	{"digitalocean_token", regexp.MustCompile(`\bdop_v1_[A-Za-z0-9]{32,}\b`), nil,
		[]string{"dop_v1_"}, false},
	{"telegram_bot_token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b`), nil,
		[]string{":AA"}, false},
	{"age_secret_key", regexp.MustCompile(`\bAGE-SECRET-KEY-1[AC-HJ-NP-Z02-9]{40,}\b`), nil,
		[]string{"AGE-SECRET-KEY-"}, false},
	{"slack_config_token", regexp.MustCompile(`\bxoxe(?:\.xox[bp])?-[A-Za-z0-9-]{10,}\b`), nil,
		[]string{"xoxe"}, false},
	// Authorization schemes other than Bearer/Basic.
	{"authorization_scheme_token", regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*(?:token|apikey|api[-_ ]?key)\s+([A-Za-z0-9._~+/=-]{8,})`),
		func(m []string) bool { return bearerTokenLike(m[1]) },
		[]string{"authorization"}, true},
	// Bare assignments the credential_assignment key list
	// missed. Capture groups: key, separator, quote, value.
	{"credential_assignment", regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_-])((?:x[-_])?(?:passphrase|pwd|token|session(?:[_-]?(?:id|cookie))?|csrf[_-]?token|credentials?|auth|connection[_-]?string|dsn))["']?\s*([:=])\s*(["']?)([^\s"',;\]}]{4,})`),
		laneEBareAssignmentLike,
		[]string{"passphrase", "pwd", "token", "session", "csrf",
			"credential", "auth", "connection", "dsn"}, true},
	// Signed-URL parameters: the signature is the credential.
	{"signed_url_parameter", regexp.MustCompile(
		`(?i)(?:^|[?&;\s"'])(?:sig|signature|x-amz-signature|x-goog-signature)\s*=\s*([^\s&#"',;\]}]{8,})`),
		func(m []string) bool { return advSignedLike(m[1]) },
		[]string{"sig=", "signature="}, true},
}

func init() {
	secretPatterns = append(secretPatterns, laneEExtraSecretPatterns...)
}

// laneEBareAssignmentLike vets a bare token:/session=/
// passphrase= style match. Token/session/auth values use
// the query-credential vetting (a state word like
// "expired" is prose, a digit/symbol/mixed-case value is
// live); passphrase/pwd/connection-string values use the
// credential-assignment vetting (equals/quoted counts,
// unquoted all-letter after a colon is prose).
func laneEBareAssignmentLike(m []string) bool {
	key := strings.ToLower(m[1])
	// An unquoted value ends at the next query pair:
	// "?auth=basic&token=<redacted>" is two state words,
	// not one symbol-carrying credential.
	if m[3] == "" {
		if i := strings.IndexByte(m[4], '&'); i >= 0 {
			m = append([]string(nil), m...)
			m[4] = m[4][:i]
		}
	}
	if (key == "dsn" || strings.Contains(key, "connection")) &&
		advSchemeNameValue(m[4]) {
		return false
	}
	switch {
	case strings.Contains(key, "token"), strings.Contains(key, "session"),
		key == "auth", key == "x-auth", key == "x_auth":
		return queryCredentialLike(m[4])
	default:
		return credentialAssignmentLike([]string{"", m[2], m[3], m[4]})
	}
}

// laneEFoldFullwidth folds fullwidth ASCII (and the
// ideographic space) to ASCII for detection: a fullwidth
// "ｇｈｐ＿…" renders as the token to a reader and to
// copy/paste consumers that fold it.
func laneEFoldFullwidth(s string) string {
	if !hasNonASCII(s) {
		return s
	}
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

// laneENamedEntities are the named HTML entities that can
// spell a separator or quote inside a secret shape.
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

// advSchemeNameValue reports whether a dsn/connection
// value merely names the driver ("dsn=postgres").
func advSchemeNameValue(value string) bool {
	switch strings.ToLower(strings.TrimRight(value, ".,)]}>\"'")) {
	case "postgres", "postgresql", "mysql", "mariadb",
		"mongodb", "redis", "sqlite", "mssql", "sqlserver",
		"oracle", "amqp", "kafka", "cassandra", "nats":
		return true
	}
	return false
}

// laneEDecodeEscapes undoes JSON/JS string escapes
// (\uXXXX, \xXX) and named HTML entities for detection.
// Invalid sequences pass through verbatim. Adversarial
// review additions: \u{…} (ES6), \UXXXXXXXX (Python),
// octal \ooo, %uXXXX (legacy IIS) and named entities
// without the semicolon ("password&equals…").
func laneEDecodeEscapes(s string) string {
	if !strings.ContainsAny(s, "\\&%") {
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
				if v, ok := laneEHex(s[i+2 : i+2+n]); ok &&
					v > 0 && v <= 0x10ffff &&
					!(v >= 0xd800 && v <= 0xdfff) {
					b.WriteRune(rune(v))
					i += 2 + n
					continue
				}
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
			// Semicolon-less named entity ("&equals"
			// directly before the value). Only longer
			// names, so "&ampersand" stays prose.
			matched := false
			for _, name := range []string{
				"percnt", "equals", "lowbar", "hyphen",
				"commat", "period", "colon", "quest",
				"dollar", "excl", "semi", "quot", "apos",
				"bsol", "sol", "num", "amp",
			} {
				if len(name) < 4 {
					continue
				}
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

// laneEHasEntitySemi reports whether an '&' at i starts
// a short entity-shaped span ending in ';'.
func laneEHasEntitySemi(s string, i int) bool {
	end := i + 11
	if end > len(s) {
		end = len(s)
	}
	return strings.Contains(s[i:end], ";")
}

func laneEHex(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		d := digitVal(s[i], 16)
		if d < 0 {
			return 0, false
		}
		v = v*16 + d
	}
	return v, true
}

// laneESarifPlaceholderSpan reports whether a hand-built
// SARIF message carries a bracket/angle/template
// placeholder span, which can contain a pasted secret.
// The bare word "placeholder" (Lint's own message) is not
// a span and survives.
var laneESarifPlaceholderSpanRe = regexp.MustCompile(
	`(?i)\[(?:insert|todo|tbd|your|client|company|name|date)\b[^\]]*\]` +
		`|<(?:insert|your|client|company|name|date|todo|tbd)\b[^>]*>` +
		`|\{\{|\$\{[a-z][^}]*\}`)

func laneESarifPlaceholderSpan(message string) bool {
	return laneESarifPlaceholderSpanRe.MatchString(normalizeForScan(message))
}

// laneESarifRuleName renders a rule id as the PascalCase
// single-word name SARIF asks reportingDescriptor.name to
// be ("missing_taxonomy_family" -> "MissingTaxonomyFamily").
func laneESarifRuleName(code string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(code, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	}) {
		if part == "" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]))
		b.WriteString(part[1:])
	}
	name := b.String()
	if name == "" || (name[0] >= '0' && name[0] <= '9') {
		name = "Rule" + name
	}
	return name
}
