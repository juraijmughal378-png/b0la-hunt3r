// Package fieldvis is the response field-visibility
// inventory over recorded traffic: the second extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §2).
//
// Excessive data exposure (OWASP API3:2023, broken object
// property level authorisation) is the read-side mirror of
// mass assignment: the serializer emits the whole model —
// passwordHash, role, isAdmin, internalNotes — and the UI
// displays three fields of thirty. UI filtering is cosmetic;
// the surplus fields are already on the wire for anyone who
// reads the raw response. The testing question is per
// endpoint and per role: does a low-privilege identity
// receive the same fields as an administrator for the same
// resource?
//
// The exposure module answers the spec-side half (declared
// schemas vs sensitive names). This module answers the
// recordings-side half: for each endpoint template, the set
// of JSON field paths each identity actually received in
// 2xx responses — nested objects by dot path, arrays
// traversed into their object elements — and two signals:
//
//   - sensitive-named fields on the wire (password, token,
//     secret, hash, role, admin, ssn, internal, ...), whoever
//     received them;
//   - field sets that differ between identities on the same
//     template — proof the server does project by caller,
//     and a map of exactly which fields are role-gated, so a
//     later probe knows what to look for in the wrong hands.
//
// Verdicts per template:
//   - sensitive_fields_exposed: at least one sensitive-named
//     field was served to some identity.
//   - field_set_differs: no sensitive names, but identities
//     received different field sets.
//   - field_set_uniform: every identity received the same
//     fields and none is sensitive-named.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath rule. A field
// named "token" may be a CSRF token meant for the caller; a
// role field may be the caller's own. Recordings cannot say
// whose data the fields describe. Confirmation needs the
// oracle comparing canary objects across identities (Week
// 4). Field names only are recorded — never values, so the
// inventory itself cannot leak what it inventories.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package fieldvis

import (
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^[+-]?\d+$`)
	hexIDRe    = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictSensitive = "sensitive_fields_exposed"
	VerdictDiffers   = "field_set_differs"
	VerdictUniform   = "field_set_uniform"
)

// sensitiveTokens are the whole field-name tokens that
// mark a field as sensitive-named, matched against the
// tokens of the last path component (split on separators
// and camelCase humps), never as substrings — so
// "discardCount", "secretary" and "hashtag" stay quiet
// while "passwordHash" and "tokenCount" flag. This is
// the exposure module's matching rule, with this
// module's wider token set (role, admin, internal, ...).
var sensitiveTokens = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"passphrase": true, "passcode": true, "hash": true,
	"token": true, "secret": true, "apikey": true,
	"ssn": true, "role": true, "admin": true,
	"internal": true, "private": true, "salary": true,
	"bank": true, "card": true, "cvv": true, "cvc": true,
	"otp": true, "session": true, "credential": true,
	"pin": true, "pincode": true, "salt": true,
	"iban": true, "authorization": true, "jwt": true,
	"totp": true, "mnemonic": true, "seedphrase": true,
	"accesskey": true,
	// Authorisation fields beyond role/admin and the
	// cookie credential carrier (review 2026-12-28).
	"superuser": true, "permission": true, "staff": true,
	"cookie": true,
	// Credential-code compounds and key-material names
	// (2026-12-29, matching exposure/differ); bare
	// "code"/"key"/"seed" stay quiet.
	"encryptionkey": true, "signingkey": true,
	"sshkey": true, "masterkey": true, "gpgkey": true,
	"walletseed": true, "keymaterial": true,
	"verificationcode": true, "confirmationcode": true,
	"authcode": true, "recoverycode": true,
	"backupcode": true, "onetimecode": true,
	"resetcode": true, "securityanswer": true,
	"bearer": true,
	// Secret compounds with no trigger word and the
	// *_key family exposure/differ treat as secrets
	// (2026-12-29b); bare "seed"/"phrase"/"key" stay quiet.
	"recoveryphrase": true, "backupphrase": true,
	"masterseed": true, "backupseed": true,
	"seedwords": true, "hmackey": true, "aeskey": true,
	"pgpkey": true, "deploykey": true,
	"presharedkey": true, "sharedkey": true,
	"accountkey": true, "clientkey": true,
	"authkey": true, "recoverykey": true,
	"decryptionkey": true, "licensekey": true,
	"webhookkey": true, "appkey": true,
	"consumerkey": true, "activationkey": true,
	// 2026-12-29d: access/activation/unlock/invite/
	// pairing/totp/authenticator codes, derived/root/
	// backup/vault keys and connection strings.
	"accesscode": true, "activationcode": true,
	"unlockcode": true, "invitecode": true,
	"pairingcode": true, "totpcode": true,
	"authenticatorcode": true, "derivedkey": true,
	"rootkey": true, "backupkey": true, "vaultkey": true,
	"connectionstring": true,
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		hexIDRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// isSensitive judges the last recorded path component:
// components are dot-joined with literal dots escaped
// (see escapeComponent), so the last unescaped dot is
// the separator and a dotted single key ("pass.word",
// recorded pass\.word) is judged whole.
func isSensitive(field string) bool {
	last := field
	for i := len(field) - 1; i >= 0; i-- {
		if field[i] != '.' {
			continue
		}
		// The dot is a separator unless escaped by an odd
		// number of backslashes: a parent key ending in a
		// literal backslash records as "pass\\.word", and
		// its child "word" is not sensitive just because
		// the joined tokens spell "password" (2026-12-23).
		backslashes := 0
		for j := i - 1; j >= 0 && field[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			last = field[i+1:]
			break
		}
	}
	return isSensitiveName(last)
}

// homoglyphs folds lookalike letters (Cyrillic/Greek
// letters that render as Latin ones, common accented
// Latin) to the letter they imitate, so a field name
// cannot hide a sensitive token behind a swapped code
// point. Same table as the exposure module.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'Ѕ': 'S', 'І': 'I', 'Ј': 'J',
	'Һ': 'H',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ε': 'e', 'υ': 'u', 'ϲ': 'c',
	'ɡ': 'g',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A', 'Å': 'A',
	'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I',
	'Ò': 'O', 'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ø': 'O',
	'Ù': 'U', 'Ú': 'U', 'Û': 'U', 'Ü': 'U',
	'Ý': 'Y', 'Ñ': 'N', 'Ç': 'C',
}

// normalizeFieldName undoes obfuscation spellings before
// tokenising: percent-encoding (bounded passes, so
// double encoding unwraps but a hostile name cannot
// loop), fullwidth ASCII, zero-width/format characters,
// homoglyph letters, and leet @/$ between letters
// ("p@ssword"). A literal percent that is not valid
// encoding stays.
// isFormatRune reports zero-width, bidi and other
// format characters: they join surrounding letters for
// matching and are never recorded, so they cannot split
// an identity/template/field or spoof a report line.
func isFormatRune(r rune) bool {
	return r >= '\u200b' && r <= '\u200f' ||
		r >= '\u202a' && r <= '\u202e' ||
		r >= '\u2060' && r <= '\u2064' ||
		r >= '\u2066' && r <= '\u2069' ||
		r == '\ufeff' || r == '\u00ad' || r == '\u180e' ||
		r == '\u061c'
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to the ASCII they imitate and drops format
// characters, so alternate spellings of one method,
// identity or path segment aggregate instead of
// fabricating a split (the shadow/tenantid rule).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isFormatRune(r):
			return -1
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　':
			return ' '
		default:
			if folded, ok := homoglyphs[r]; ok {
				return folded
			}
			return r
		}
	}, foldExtraLetters(s))
}

func normalizeFieldNameMode(name string, foldLeet bool) string {
	name = foldExtraLetters(name)
	for pass := 0; pass < 3; pass++ {
		decoded, changed := percentDecodeOnce(name)
		name = decoded
		if !changed {
			break
		}
	}
	runes := []rune(name)
	var b strings.Builder
	b.Grow(len(name))
	for i, r := range runes {
		switch {
		case r >= '！' && r <= '～': // fullwidth ASCII
			b.WriteRune(r - '！' + '!')
		case r == '　': // ideographic space
			b.WriteRune(' ')
		case isFormatRune(r):
			// Zero-width / format characters join the
			// surrounding letters instead of splitting.
		case foldLeet && (r == '@' || r == '$') && leetAdjacent(runes, i):
			if r == '@' {
				b.WriteRune('a')
			} else {
				b.WriteRune('s')
			}
		default:
			if folded, ok := homoglyphs[r]; ok {
				r = folded
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leetAdjacent reports whether the @/$ at runes[i] touches a
// letter, possibly through a run of @/$ ("pa$$word",
// "$ecret"): the run imitates letters, a standalone symbol
// does not.
func leetAdjacent(runes []rune, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if runes[j] == '@' || runes[j] == '$' {
			continue
		}
		if isASCIILetter(runes[j]) {
			return true
		}
		break
	}
	for j := i + 1; j < len(runes); j++ {
		if runes[j] == '@' || runes[j] == '$' {
			continue
		}
		return isASCIILetter(runes[j])
	}
	return false
}

func isASCIILetter(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

func percentDecodeOnce(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexValue(s[i+1]); ok1 {
				if lo, ok2 := hexValue(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					changed = true
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), changed
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func fieldNameTokensMode(name string, acronym, foldLeet bool) []string {
	tokens := []string{}
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, strings.ToLower(current.String()))
			current.Reset()
		}
	}
	runes := []rune(normalizeFieldNameMode(name, foldLeet))
	for i, r := range runes {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			current.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			split := false
			if i > 0 {
				prev := runes[i-1]
				if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
					split = true
				}
				if acronym && prev >= 'A' && prev <= 'Z' &&
					i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z' {
					split = true
				}
			}
			if split {
				flush()
			}
			current.WriteRune(r)
		default:
			flush()
		}
	}
	flush()
	return tokens
}

// tokenForms returns the spellings each token is checked
// under, level by level: as-is, trailing digits stripped
// ("password1"), plural stripped too ("api_keys" ->
// "key"), and leet-folded ("passw0rd", "t0ken") with and
// without the plural. No level matches a substring.
func tokenForms(tokens []string) [][]string {
	levels := make([][]string, 10)
	for level := range levels {
		levels[level] = make([]string, len(tokens))
		for i, tok := range tokens {
			form := tok
			switch level {
			case 1, 2, 3:
				form = strings.TrimRight(form, "0123456789")
				if level == 2 {
					form = stripPlural(form, "s")
				} else if level == 3 {
					form = stripPlural(form, "es")
				}
			case 4, 5, 6:
				form = leetFold(form)
				if level == 5 {
					form = stripPlural(form, "s")
				} else if level == 6 {
					form = stripPlural(form, "es")
				}
			case 7, 8, 9:
				// Digit suffix after a leet spelling
				// ("passw0rd1", "t0ken2").
				form = leetFold(strings.TrimRight(form, "0123456789"))
				if level == 8 {
					form = stripPlural(form, "s")
				} else if level == 9 {
					form = stripPlural(form, "es")
				}
			}
			levels[level][i] = form
		}
	}
	return levels
}

// stripPlural removes one plural suffix; both spellings
// are tried as separate levels because "roles" needs
// the "s" strip (role) while "addresses" needs "es".
func stripPlural(form, suffix string) string {
	if strings.HasSuffix(form, suffix) && len(form) > len(suffix) {
		return form[:len(form)-len(suffix)]
	}
	return form
}

func leetFold(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1':
			return 'i'
		case '3':
			return 'e'
		case '4':
			return 'a'
		case '5':
			return 's'
		case '7':
			return 't'
		}
		return r
	}, s)
}

// maxSensitiveTokenLen bounds the concatenation window
// ("authorization" is the longest sensitive token), so a
// huge name stays linear work.
const maxSensitiveTokenLen = 17 // "authenticatorcode" (2026-12-29d)

// isSensitiveName reports whether a field name's tokens
// mark it sensitive. A sensitive word split into pieces
// ("pass_wo_rd", "api key") counts via contiguous-token
// concatenation.
// sensitiveNameCache memoises the pure isSensitiveName:
// field names repeat across every exchange of a recording
// (id, owner_id, title, ...), and the uncached judgement
// tokenises four ways x ten forms per call (2026-12-23
// stress profile: 350MB / 25% of alloc objects per 10k
// Collect). Bounded like models' foldCache: beyond the
// cap results are computed but not stored. Only safe
// keys are stored verbatim (2026-12-23 adversarial
// review): a dynamic JSON key can itself be a
// token/email/ID value, and retaining it verbatim as a
// process-lifetime map key would keep the secret
// foldFieldKey is about to redact, while distinct values
// filled the cap ahead of the repeatable field-name
// vocabulary. Unsafe keys memoise under a hash key
// instead (models.MemoHashStore).
var sensitiveNameCache sync.Map // string -> bool
var sensitiveNameCacheSize atomic.Int64
var sensitiveNameHashCache sync.Map // [16]byte -> bool
var sensitiveNameHashCacheSize atomic.Int64

const sensitiveNameCacheCap = 50000

func isSensitiveName(name string) bool {
	if v, ok := sensitiveNameCache.Load(name); ok {
		return v.(bool)
	}
	if v, ok := models.MemoHashLoad(&sensitiveNameHashCache, name); ok {
		return v.(bool)
	}
	out := isSensitiveNameUncached(name)
	if models.MemoKeySafe(name) {
		models.MemoStore(&sensitiveNameCache, &sensitiveNameCacheSize,
			sensitiveNameCacheCap, name, out)
	} else {
		models.MemoHashStore(&sensitiveNameHashCache, &sensitiveNameHashCacheSize,
			sensitiveNameCacheCap, name, out)
	}
	return out
}

func isSensitiveNameUncached(name string) bool {
	for _, acronym := range []bool{false, true} {
		for _, foldLeet := range []bool{true, false} {
			for _, tokens := range tokenForms(fieldNameTokensMode(name, acronym, foldLeet)) {
				for i, tok := range tokens {
					if sensitiveTokens[tok] {
						return true
					}
					joined := tok
					for j := i + 1; j < len(tokens) && len(joined) < maxSensitiveTokenLen; j++ {
						joined += tokens[j]
						if len(joined) > maxSensitiveTokenLen {
							break
						}
						if sensitiveTokens[joined] {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// maxDisplayLen caps any recorded label, segment or
// field-name component. A truncated value carries a
// short hash of the whole, so distinct long values stay
// distinct records without printing unbounded text (or
// amplifying a giant parent key into every child path).
const maxDisplayLen = 256

func capDisplay(s string) string {
	if len(s) <= maxDisplayLen {
		return s
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	cut := s[:maxDisplayLen]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return fmt.Sprintf("%s~%08x", cut, h.Sum32())
}

// escapeControls renders control characters as \uXXXX
// so a recorded value can never inject a line into
// Detail or a report.
func escapeControls(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || isFormatRune(r)
	}) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isFormatRune(r) {
			continue
		}
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// templateOf renders a URL path with ID-shaped segments
// collapsed. An unparseable or empty URL renders "/";
// Analyze skips those instead of grouping them there.
func templateOf(rawURL string) string {
	template, _ := parseTemplate(rawURL)
	return template
}

func parseTemplate(rawURL string) (string, bool) {
	template, _, ok := parseTemplateOrigin(rawURL)
	return template, ok
}

// parseTemplateOrigin also returns the canonical grouping
// origin (never rendered): same template on two origins is
// two surfaces, and merging their field sets fabricates a
// field_set_differs verdict (lane AC 2026-12-25, sibling
// tenantid/methodmix/enumeration rule).
func parseTemplateOrigin(rawURL string) (string, string, bool) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return "/", "", false
	}
	// Recordings from Windows tooling carry backslash
	// separators; browsers treat them as slashes too.
	parsed, err := url.Parse(strings.ReplaceAll(raw, `\`, "/"))
	if err != nil {
		return "/", "", false
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		segments = appendSegment(segments, seg, 0)
	}
	return "/" + strings.Join(segments, "/"), originOfParsed(parsed), true
}

func originOfParsed(parsed *url.URL) string {
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.TrimRight(strings.ToLower(foldHostName(parsed.Hostname())), ".")
	if host == "" {
		return ""
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || atonLoopback(host) {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if n, err := strconv.Atoi(port); port != "" && err == nil {
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port == "" {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

// appendSegment folds one raw path segment onto the
// template stack: matrix parameters ("42;jsessionid=…")
// and name=value values are dropped so the values they
// carry never print, percent-encoding is unwrapped
// (bounded, so double-encoded IDs and dot segments
// resolve), "." is dropped and ".." pops.
func appendSegment(segments []string, seg string, depth int) []string {
	if depth > 4 {
		return segments
	}
	for pass := 0; pass < 3; pass++ {
		seg = strings.TrimSpace(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = strings.TrimSpace(seg[:i])
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == seg {
			break
		}
		seg = decoded
	}
	seg = foldLookalikes(strings.TrimSpace(seg))
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = strings.TrimSpace(seg[:i])
	}
	if seg == "" || seg == "." {
		return segments
	}
	if strings.ContainsAny(seg, `/\`) {
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			segments = appendSegment(segments, part, depth+1)
		}
		return segments
	}
	if seg == ".." {
		if len(segments) > 0 {
			return segments[:len(segments)-1]
		}
		return segments
	}
	if i := strings.Index(seg, "="); i >= 0 {
		name := strings.TrimSpace(seg[:i])
		if name == "" || models.IsTokenPathSegment(name) {
			return append(segments, "{redacted}")
		}
		if isIDShaped(name) {
			name = "{id}"
		}
		return append(segments, capDisplay(escapeControls(name))+"={redacted}")
	}
	if isIDShaped(seg) {
		return append(segments, "{id}")
	}
	if i := strings.LastIndex(seg, "."); i > 0 {
		if base, ext := seg[:i], seg[i+1:]; isIDShaped(base) &&
			len(ext) >= 1 && len(ext) <= 10 && isAlphaNumeric(ext) {
			return append(segments, "{id}."+strings.ToLower(ext))
		}
	}
	if strings.Contains(seg, "@") {
		return append(segments, "{redacted}")
	}
	if idSuffixSegment(seg) {
		return append(segments, "{id}")
	}
	return append(segments, capDisplay(escapeControls(models.FoldPathSegment(seg))))
}

func isAlphaNumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return s != ""
}

// escapeComponent records one JSON key as a path
// component: literal dots, commas, backslashes and
// control characters are escaped, so a dotted key is
// never confused with nesting, a comma cannot fabricate
// Detail list items, and no key injects a line.
func escapeComponent(key string) string {
	var b strings.Builder
	for _, r := range key {
		if isFormatRune(r) {
			continue
		}
		if r >= '！' && r <= '～' {
			r = r - '！' + '!'
		}
		switch {
		case r == '\\' || r == '.' || r == ',':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return capDisplay(b.String())
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (the shadow rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "pypi-", "xoxe-", "hf_", "glpat-",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string: a
// secret glued to a label, method or field key
// ("alice sk-live-…", "password=…") is still the secret.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(`/:\|,;=`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// redactedLabel renders a secret-carrying label without
// the secret; the hash keeps distinct labels distinct
// records instead of merging them into one.
func redactedLabel(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("{redacted}~%08x", h.Sum32())
}

// sensitiveTokenOf returns the sensitive token a name
// carries, so a glued-secret key can keep its signal
// ("password={redacted}") without keeping the value.
func sensitiveTokenOf(name string) string {
	for _, acronym := range []bool{false, true} {
		for _, foldLeet := range []bool{true, false} {
			for _, tokens := range tokenForms(fieldNameTokensMode(name, acronym, foldLeet)) {
				for i, tok := range tokens {
					if sensitiveTokens[tok] {
						return tok
					}
					joined := tok
					for j := i + 1; j < len(tokens) && len(joined) < maxSensitiveTokenLen; j++ {
						joined += tokens[j]
						if len(joined) > maxSensitiveTokenLen {
							break
						}
						if sensitiveTokens[joined] {
							return joined
						}
					}
				}
			}
		}
	}
	return ""
}

// foldFieldKey records one JSON key. A dynamic map key
// that is itself an identifier or token value (an email,
// UUID, JWT, hex digest, opaque wallet id, numeric id)
// folds to {id}/{redacted} — field names are recorded,
// values are not, and a key can be a value. A
// sensitive-named key keeps its name even when it
// carries digits ("sha256Hash", "base64Token"): that is
// a field name, and folding it would hide the signal.
func foldFieldKey(key string) string {
	// A key carrying its value ("password=…", "token: …",
	// "alice sk-live-…") is a value, not a field name:
	// keep the sensitive signal, never the secret. The
	// separator form redacts at any value length.
	if i := strings.IndexAny(key, "=:"); i > 0 && isSensitiveName(key[:i]) {
		return sensitiveTokenOf(key[:i]) + "={redacted}"
	}
	if containsSecretShape(key) {
		if tok := sensitiveTokenOf(key); tok != "" {
			return tok + "={redacted}"
		}
		return "{redacted}"
	}
	if !isSensitiveName(key) {
		switch {
		case isIDShaped(key):
			return "{id}"
		case models.IsTokenPathSegment(key):
			return "{redacted}"
		case models.IsOpaqueIDSegment(key) && strings.ContainsAny(key, "-_."):
			return "{id}"
		}
	}
	return escapeComponent(key)
}

// maxFieldNodes bounds the breadth walk of one body
// (the depth cap alone does not): a huge array of
// objects records at most this many visited nodes.
const maxFieldNodes = 100000

// fieldPaths collects the JSON field paths in a response
// body: nested objects by dot path, arrays traversed into
// object elements under the same prefix. Depth-capped and
// node-budgeted so a pathological body cannot blow up
// the inventory. The cap counts object (field-path)
// levels only: an array wrapper adds no field level, so
// it must not consume depth — a grouped array
// ([[{...}]]) hid fields the same shape in a single
// array recorded (review 2026-12-28). Nested arrays stay
// bounded by the node budget and the parser's own depth
// cap. An empty key keeps its level: {"":…}
// records "" and ".child", never a bare "child".
func fieldPaths(body string) map[string]bool {
	out, _ := fieldPathsSensitive(body)
	return out
}

// fieldPathsSensitive is fieldPaths plus the subset of
// recorded paths whose own key is sensitive-named, judged
// on the raw key during the walk: judging the recorded
// path afterwards misses a sensitive suffix past the
// display cap (a 300-char key ending "_password" records
// truncated) and must not let a parent component's tokens
// colour its children (2026-12-23).
func fieldPathsSensitive(body string) (map[string]bool, map[string]bool) {
	out := map[string]bool{}
	sensitive := map[string]bool{}
	if body == "" {
		return out, sensitive
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return out, sensitive
	}
	budget := maxFieldNodes
	var walk func(value any, prefix string, hasPrefix bool, depth int)
	walk = func(value any, prefix string, hasPrefix bool, depth int) {
		if depth <= 0 || budget <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				if budget <= 0 {
					return
				}
				budget--
				component := foldFieldKey(key)
				path := component
				if hasPrefix {
					path = prefix + "." + component
				}
				out[path] = true
				if isSensitiveName(key) || isSensitive(path) {
					sensitive[path] = true
				}
				walk(v.Values[key], path, true, depth-1)
			}
		case []any:
			for _, item := range v {
				if budget <= 0 {
					return
				}
				budget--
				// Same prefix, same depth: an array is
				// transparent in the field path.
				walk(item, prefix, hasPrefix, depth)
			}
		}
	}
	walk(parsed, "", false, 6)
	return out, sensitive
}

// Template is one endpoint template's field-visibility
// record: the field set each identity received, the
// sensitive-named fields among them, and the verdict.
type Template struct {
	Method          string
	Template        string
	Identities      []string
	FieldsByID      map[string][]string
	SensitiveFields []string
	Verdict         string
	// origin is the grouping origin, unexported so output
	// never prints it; it separates same-template records
	// on different surfaces and orders them deterministically.
	origin string
}

// detailSafe makes one rendered value safe for the
// one-sentence Detail: control characters are escaped
// (no line injection, even for a manually built
// Template) and, for list items, commas are escaped so
// one identity or field cannot read as several.
func detailSafe(s string, listItem bool) string {
	s = escapeControls(s)
	if listItem && strings.Contains(s, ",") {
		// Escape commas that are not already escaped
		// (recorded field names escape their own).
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == ',' && (i == 0 || s[i-1] != '\\') {
				b.WriteByte('\\')
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return s
}

// detailScrub renders one hand-built list item safely:
// secret/email/token-shaped values redact (lane AC
// 2026-12-25 — Detail previously escaped controls only, so
// a secret glued into a field or identity printed verbatim,
// unlike every sibling inventory).
func detailScrub(s string) string {
	if containsSecretShape(s) || strings.Contains(s, "@") ||
		models.IsTokenPathSegment(s) {
		return redactedLabel(s)
	}
	return detailSafe(capDisplay(s), true)
}

func detailScrubList(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			continue
		}
		scrubbed := detailScrub(item)
		if !seen[scrubbed] {
			seen[scrubbed] = true
			out = append(out, scrubbed)
		}
	}
	return out
}

// Detail explains the template in one sentence. Hand-built
// values are scrubbed, and a verdict whose own evidence
// does not support it is not asserted (lane AC).
func (t Template) Detail() string {
	method := normalizeMethod(t.Method)
	if method == "" {
		method = "{redacted}"
	}
	rawTemplate := t.Template
	if i := strings.IndexAny(rawTemplate, "?#"); i >= 0 {
		rawTemplate = rawTemplate[:i]
	}
	segments := []string{}
	for _, seg := range strings.Split(rawTemplate, "/") {
		if seg == "" {
			continue
		}
		if containsSecretShape(seg) || strings.Contains(seg, "@") ||
			models.IsTokenPathSegment(seg) {
			segments = append(segments, "{redacted}")
			continue
		}
		if idSuffixSegment(seg) {
			segments = append(segments, "{id}")
			continue
		}
		segments = append(segments, detailSafe(capDisplay(seg), false))
	}
	template := "/" + strings.Join(segments, "/")
	sensitive := detailScrubList(t.SensitiveFields)
	identities := detailScrubList(t.Identities)
	switch {
	case t.Verdict == VerdictSensitive && len(sensitive) > 0:
		return fmt.Sprintf("%s %s served sensitive-named field(s) %s — field names only are recorded here; whether they describe the caller or someone else needs the oracle", method, template, strings.Join(sensitive, ", "))
	case t.Verdict == VerdictDiffers && len(identities) >= 2:
		return fmt.Sprintf("%s %s served different field sets to different identities (%s) — the server projects by caller; the differing fields are the role-gated ones to watch in the wrong hands", method, template, strings.Join(identities, ", "))
	case t.Verdict == VerdictUniform:
		return fmt.Sprintf("%s %s served the same fields to every identity and none is sensitive-named", method, template)
	default:
		return fmt.Sprintf("%s %s field visibility could not be judged from the recording", method, template)
	}
}

// normalizeMethod trims padding, upper-cases and
// neutralises control characters, so " get " aggregates
// with "GET" and no method injects a line. An empty
// result marks a malformed recording.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, method)
	method = strings.ToUpper(strings.TrimSpace(foldLookalikes(method)))
	if method == "" {
		return ""
	}
	// A recorded "method" carrying a credential or any
	// non-method characters ("Bearer …") is not a
	// method: real methods are letter/digit/hyphen
	// tokens, so anything else redacts (hash keeps
	// distinct malformed methods distinct records).
	if containsSecretShape(method) ||
		strings.ContainsFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) {
		return redactedLabel(method)
	}
	return capDisplay(method)
}

// normalizeIdentity trims padding and neutralises
// control characters, so " alice " is alice — padding
// must not fabricate a second identity or a difference.
// Case and emptiness still distinguish identities.
func normalizeIdentity(identity string) string {
	identity = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, identity)
	identity = strings.TrimSpace(foldLookalikes(identity))
	if containsSecretShape(identity) || strings.ContainsAny(identity, ",;@=") {
		return redactedLabel(identity)
	}
	return capDisplay(identity)
}

// Analyze inventories response field visibility per
// (method, template) over 2xx JSON responses, in
// verdict-severity order, then template order.
func Analyze(exchanges []models.Exchange) []Template {
	type templateAgg struct {
		method    string
		template  string
		origin    string
		byID      map[string]map[string]bool
		sensitive map[string]bool
	}
	type templateKey struct{ method, template, origin string }
	templates := map[templateKey]*templateAgg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		method := normalizeMethod(ex.Method)
		template, origin, ok := parseTemplateOrigin(ex.URL)
		if method == "" || !ok {
			// A malformed recording has no endpoint to
			// inventory; grouping it at "" or "/" would
			// fabricate a record (and a difference).
			continue
		}
		fields, sensitive := fieldPathsSensitive(ex.ResponseBody)
		if len(fields) == 0 {
			continue
		}
		key := templateKey{method, template, origin}
		agg, ok := templates[key]
		if !ok {
			agg = &templateAgg{method: method, template: template, origin: origin, byID: map[string]map[string]bool{}, sensitive: map[string]bool{}}
			templates[key] = agg
		}
		identity := normalizeIdentity(ex.IdentityLabel)
		set, ok := agg.byID[identity]
		if !ok {
			set = map[string]bool{}
			agg.byID[identity] = set
		}
		for field := range fields {
			set[field] = true
		}
		for field := range sensitive {
			agg.sensitive[field] = true
		}
	}
	out := []Template{}
	for _, agg := range templates {
		t := Template{
			Method:     agg.method,
			Template:   agg.template,
			origin:     agg.origin,
			FieldsByID: map[string][]string{},
		}
		sensitive := agg.sensitive
		var reference []string
		differs := false
		for identity, set := range agg.byID {
			fields := sortedKeys(set)
			t.FieldsByID[identity] = fields
			t.Identities = append(t.Identities, identity)
			// Compare the sorted slices themselves: a
			// joined-string comparison lets a separator
			// inside a field name fabricate equality.
			if reference == nil {
				reference = fields
			} else if !equalStrings(fields, reference) {
				differs = true
			}
		}
		sort.Strings(t.Identities)
		t.SensitiveFields = sortedKeys(sensitive)
		switch {
		case len(t.SensitiveFields) > 0:
			t.Verdict = VerdictSensitive
		case differs:
			t.Verdict = VerdictDiffers
		default:
			t.Verdict = VerdictUniform
		}
		out = append(out, t)
	}
	severity := map[string]int{VerdictSensitive: 0, VerdictDiffers: 1, VerdictUniform: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].origin < out[j].origin
	})
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
