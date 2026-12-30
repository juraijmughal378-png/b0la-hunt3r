// Package exposure is the excessive data exposure detector
// (OWASP API3:2023, read side) (Go port).
//
// The mass-assignment prober (massassign) covers the API3 write
// side — privileged properties stored on update. This module
// covers the read side: a response that returns fields the API
// never declares, or fields whose names mark them as credentials
// or secrets.
//
// The check is deterministic and passive: it runs offline over
// Recorder exports, diffing each 2xx JSON response against the
// operation's declared response schema in the OpenAPI spec (the
// same spec coverage inventories). No new requests are made, no
// value is ever stored or printed — findings name the field path
// only, so a leaked hash or token can never land in a report.
//
// Two finding kinds:
//
// - undeclared_field — the field is present in a response but
// absent from the operation's declared response schema. Only
// reported when the spec actually declares a schema for that
// operation and status; operations without a schema are reported
// as declared=nil (unknown, not clean).
// - sensitive_field — the field's name marks it as sensitive
// (password, token, pincode, … — see SensitiveNameTokens),
// whether or not the spec declares it. A declared sensitive field
// is "exposed by design"; an undeclared one is both kinds at once
// and is reported as two findings.
//
// Field names are matched on whole tokens (snake_case parts and
// camelCase humps), so author never trips the auth token and
// shipping never trips pin. Obfuscated spellings are normalised
// first (percent-encoding, fullwidth and homoglyph letters,
// zero-width characters), so they cannot slip past the matcher
// while lookalikes stay quiet.
//
// Findings never carry a secret or ID value: the stored URL is
// redacted (userinfo, query and fragment dropped, token- and
// ID-shaped path segments folded), identity and method labels
// are normalised so padded spellings aggregate into one finding
// instead of splitting it, and control characters are escaped
// so a hostile label or field name cannot inject report lines.
//
// Mirrors b0la_hunt3r/exposure.py.
package exposure

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// SensitiveNameTokens are field-name tokens that mark a value as
// sensitive. Matched against whole tokens of a field name (split
// on _/- and camelCase humps), never as substrings — so "author"
// and "shipping" stay clean.
var SensitiveNameTokens = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"token": true, "apikey": true, "ssn": true, "cvv": true,
	"cvc": true, "pincode": true, "pin": true, "otp": true,
	"hash": true, "salt": true, "privatekey": true,
	"creditcard": true, "cardnumber": true, "iban": true,
	"authorization": true, "credential": true,
	"passphrase": true, "passcode": true, "sessionid": true,
	"accesskey": true, "totp": true, "seedphrase": true,
	"mnemonic": true,
	// 2026-12-25: disguised-label gaps — a session cookie,
	// JWT, bearer value or signing/encryption/secret key
	// is credential material under any of these names.
	"cookie": true, "sessioncookie": true, "jwt": true,
	"bearer": true, "secretkey": true, "encryptionkey": true,
	"signingkey": true,
	// 2026-12-28: a reset code is the reset credential
	// itself; bare "code" stays quiet (statusCode).
	"resetcode": true,
	// 2026-12-29: credential-code compounds and
	// key-material names the differ already masks;
	// bare "code"/"key"/"seed" stay quiet.
	"sshkey": true, "masterkey": true, "gpgkey": true,
	"walletseed": true, "keymaterial": true,
	"verificationcode": true, "confirmationcode": true,
	"authcode": true, "recoverycode": true,
	"backupcode": true, "onetimecode": true,
	"securityanswer": true,
	// 2026-12-29b: secret compounds with no trigger word
	// and the *_key family the differ masks; bare
	// "seed"/"phrase"/"key" stay quiet.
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

// homoglyphs folds lookalike letters (Cyrillic and Greek
// capitals/small letters that render as Latin ones, plus common
// accented Latin letters) to the Latin letter they imitate, so
// a field name cannot hide a sensitive token behind a swapped
// code point. Only letters that imitate ASCII fold; a genuinely
// non-Latin name keeps its separators and stays unmatched.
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

func normalizeFieldNameMode(name string, foldLeet bool) string {
	for pass := 0; pass < 3; pass++ {
		decoded, changed := percentDecodeOnce(name)
		name = decoded
		if !changed {
			break
		}
	}
	name = ligatureFold.Replace(name)
	runes := []rune(name)
	var b strings.Builder
	b.Grow(len(name))
	for i, r := range runes {
		switch {
		case r >= '！' && r <= '～': // fullwidth ASCII
			b.WriteRune(r - '！' + '!')
		case r == '　': // ideographic space
			b.WriteRune(' ')
		case r >= '\u200b' && r <= '\u200f' || r == '\ufeff' ||
			r == '\u00ad' || r == '\u2060' || r == '\u180e':
			// Zero-width / format characters join the
			// surrounding letters instead of splitting.
		case foldLeet && (r == '@' || r == '$') && leetAdjacent(runes, i):
			// Leet spellings ("p@ssword", "pa$$word",
			// "$ecret") fold to the letter they imitate,
			// as in fieldvis (2026-12-23).
			if r == '@' {
				b.WriteRune('a')
			} else {
				b.WriteRune('s')
			}
		default:
			if folded, ok := extraFoldRune(r); ok {
				if folded >= 0 {
					b.WriteRune(folded)
				}
				continue
			}
			if folded, ok := homoglyphs[r]; ok {
				r = folded
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leetAdjacent reports whether the @/$ at runes[i] touches a
// letter, possibly through a run of @/$ ("pa$$word"): the
// run imitates letters, a standalone symbol does not.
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

// FieldNameTokens splits a JSON field name into lowercase tokens.
//
// "apiKey" -> ["api", "key"]; "card_number" -> ["card", "number"];
// "pincode" -> ["pincode"]. The name is normalised first (see
// normalizeFieldName), so obfuscated spellings tokenise as the
// name they imitate.
func FieldNameTokens(name string) []string {
	return fieldNameTokens(name, false)
}

// fieldNameTokens is FieldNameTokens with an optional
// acronym-aware split: "OTPCode" -> ["otp", "code"] instead of
// the single blob ["otpcode"]. IsSensitiveName checks both
// tokenisations, because the acronym split alone would lose
// "PINcode" (["pi", "ncode"]) whose plain form is the sensitive
// token "pincode".
func fieldNameTokens(name string, acronym bool) []string {
	return fieldNameTokensMode(name, acronym, true)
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
			// CamelCase hump: split before an uppercase letter
			// preceded by a lowercase letter or digit (Python:
			// (?<=[a-z0-9])(?=[A-Z])).
			split := false
			if i > 0 {
				prev := runes[i-1]
				if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
					split = true
				}
				// Acronym boundary: the last capital of a
				// run, followed by a lowercase letter,
				// starts the next word (OTP|Code).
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
			// Any other character is a separator.
			flush()
		}
	}
	flush()
	return tokens
}

// maxSensitiveTokenLen bounds the concatenation window in
// IsSensitiveName (the longest sensitive token,
// "authorization").
const maxSensitiveTokenLen = 17 // "authenticatorcode" (2026-12-29d)

// tokenForms returns the spellings a token is checked under:
// as-is, with a trailing digit suffix stripped ("password1"),
// with a plural suffix stripped too ("passwords",
// "api_keys" -> "key"), and leet-folded ("passw0rd",
// "t0ken") with the same suffix strips, including a digit
// suffix after the leet spelling ("passw0rd1"). Checking
// every level keeps "pass_word" matching at the plain level
// while the suffixed/leet levels catch those spellings; no
// level ever matches a substring, so "passage" and
// "tokenizer" stay quiet.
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

// stripPlural removes one plural suffix; both spellings are
// tried as separate levels because "passwords" needs the
// "s" strip while "hashes" needs "es".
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

// IsSensitiveName reports whether a field name's tokens mark it
// as sensitive.
//
// "api" + "key" together count (api_key), as does a bare token;
// "author" and "shipping" do not match anything in the sensitive
// set. A sensitive word split into any number of pieces
// ("pass_wo_rd") counts via contiguous-token concatenation,
// bounded by the longest sensitive token so a huge name stays
// linear work.
func IsSensitiveName(name string) bool {
	for _, acronym := range []bool{false, true} {
		for _, foldLeet := range []bool{true, false} {
			for _, tokens := range tokenForms(fieldNameTokensMode(name, acronym, foldLeet)) {
				for i, tok := range tokens {
					if SensitiveNameTokens[tok] {
						return true
					}
					joined := tok
					for j := i + 1; j < len(tokens) && len(joined) < maxSensitiveTokenLen; j++ {
						joined += tokens[j]
						if len(joined) > maxSensitiveTokenLen {
							break
						}
						if SensitiveNameTokens[joined] {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// metadataTokens mark a field as describing a sensitive
// field rather than carrying it (2026-12-25, the piileak
// rule): passwordChangedAt, hasPassword, tokenType,
// hashAlgorithm and secretQuestion are inventory, not the
// secret itself, and reporting them sensitive_field
// overclaims an exposure.
var metadataTokens = map[string]bool{
	"changed": true, "verified": true, "count": true,
	"hint": true, "question": true, "policy": true,
	"required": true, "enabled": true, "exists": true,
	"present": true, "length": true, "expires": true,
	"expiry": true, "created": true, "updated": true,
	"less": true, "type": true, "status": true,
	"set": true, "expired": true, "revoked": true,
	"version": true, "algorithm": true,
}

// sensitiveMaterial reports whether a sensitive-named
// field actually carries material in this response: a
// metadata name, a descriptor name (apiKeyId, ssnLast4),
// or an empty/null/masked/boolean/empty-container value
// exposes nothing, however the field is named. A numeric
// value stays material (a PIN or OTP serialised as a
// number), as does a non-empty container. The value is
// judged, never stored or printed.
func sensitiveMaterial(name string, value any) bool {
	tokens := FieldNameTokens(name)
	hasReset, hasToken, hasMaterial := false, false, false
	for i, tok := range tokens {
		hasReset = hasReset || tok == "reset"
		hasToken = hasToken || tok == "token"
		// A value/code/link/url/hash suffix carries the
		// material itself, however the name is prefixed
		// (review 2026-12-28): passwordResetCode,
		// passwordResetLink and hasPasswordValue are not
		// inventory. A bare "key" counts the same way
		// (passwordResetKey) unless it completes "apiKey",
		// whose presence flag hasApiKey is inventory.
		switch tok {
		case "value", "code", "link", "url":
			hasMaterial = true
		case "hash", "secret":
			// Only as a second noun (hasPasswordHash);
			// hasSecret alone is a presence flag.
			if i > 0 && tokens[i-1] != "has" {
				hasMaterial = true
			}
		case "key":
			if i == 0 || tokens[i-1] != "api" {
				hasMaterial = true
			}
		}
	}
	// A reset token is the credential itself, not
	// metadata about one: passwordResetToken stays loud.
	// The has-/reset- inventory exemptions likewise stop
	// at a material suffix; falling through still lets an
	// empty/masked/boolean value stay quiet below.
	if hasReset && !hasToken && !hasMaterial {
		return false
	}
	if len(tokens) > 1 && tokens[0] == "has" && !hasMaterial {
		return false
	}
	for i, tok := range tokens {
		if !metadataTokens[tok] {
			continue
		}
		// Metadata must describe, not launder
		// (review 2026-12-27): passwordChangedValue
		// carries a value; passwordChangedAt does not.
		rest := tokens[i+1:]
		descriptive := true
		for _, r := range rest {
			if r != "at" && r != "on" && r != "date" && r != "time" {
				descriptive = false
			}
		}
		if descriptive {
			return false
		}
	}
	if len(tokens) > 1 && strings.Join(tokens, "") != "sessionid" {
		switch tokens[len(tokens)-1] {
		case "id", "prefix", "suffix", "last4", "lastfour":
			return false
		}
	}
	return valueMaterial(value, 0)
}

// valueMaterial reports whether a value carries material
// at any depth: a container of only nulls, booleans,
// empty/masked strings and empty containers
// (password:[null], password:{"value":""}) exposes
// nothing, however non-empty the container itself is
// (2026-12-30). Depth is capped like the response walk.
func valueMaterial(value any, depth int) bool {
	if depth > maxResponseDepth {
		return false
	}
	switch v := value.(type) {
	case nil, bool:
		return false
	case string:
		return !emptyOrMasked(v)
	case []any:
		for _, item := range v {
			if valueMaterial(item, depth+1) {
				return true
			}
		}
		return false
	case *jsonx.Object:
		for _, key := range v.Keys {
			if valueMaterial(v.Values[key], depth+1) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, item := range v {
			if valueMaterial(item, depth+1) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// emptyOrMasked reports whether a string value carries no
// material: empty, null-spelled, or a mask run
// (********, ••••). A short value is material, not a mask,
// and a partial mask keeping a tail (••••1234) is too.
func emptyOrMasked(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return true
	}
	switch strings.ToLower(v) {
	case "null", "none", "redacted", "[redacted]", "<redacted>":
		return true
	}
	if len([]rune(v)) < 4 {
		return false
	}
	for _, r := range v {
		// A space-grouped mask (•••• ••••) is the same
		// mask with grouping (2026-12-30).
		if !strings.ContainsRune("*•·xX-._ ", r) {
			return false
		}
	}
	return true
}

// ResponseSchema returns the declared JSON response schema for
// one operation + status.
//
// It looks up the operation in the raw spec (SpecOperations drops
// the response bodies), trying the exact status, then "2xx", then
// "default". Spellings other waves already treat as valid spec
// resolve too: padded or upper-case status keys (" 201 ", "2XX"),
// a padded/upper-case method key, and JSON media types with a
// vendor prefix or parameters ("application/vnd.api+json;
// charset=utf-8"), with application/json preferred and every
// tie broken by sorted key so map order never leaks. A
// response-object $ref (#/components/responses/<Name>)
// resolves to its target. It returns nil when the operation
// or the selected response declares no JSON schema — a
// selected response never borrows a lower-precedence
// (2xx/default) schema, which may describe errors — and the
// caller then treats declared-ness as unknown, not clean
// (2026-12-30b).
func ResponseSchema(spec map[string]any, operation models.Operation, status int) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[operation.Path].(map[string]any)
	details := operationDetails(item, operation.Method)
	if details == nil {
		return nil
	}
	responses, _ := details["responses"].(map[string]any)
	exact := strconv.Itoa(status)
	groups := []func(string) bool{
		func(key string) bool { return strings.TrimSpace(key) == exact },
		func(key string) bool { return strings.EqualFold(strings.TrimSpace(key), "2xx") },
		func(key string) bool { return strings.EqualFold(strings.TrimSpace(key), "default") },
	}
	for _, match := range groups {
		present := false
		for _, key := range sortedKeys(responses) {
			if !match(key) {
				continue
			}
			present = true
			if schema := jsonContentSchema(
				resolveResponseRef(spec, responses[key])); schema != nil {
				return schema
			}
		}
		if present {
			// The selected response exists but declares
			// no JSON schema: unknown, not the next
			// group's schema (2026-12-30b).
			return nil
		}
	}
	return nil
}

// resolveResponseRef follows a local response-object $ref
// (#/components/responses/<Name>) to its target, with a
// cycle guard; sibling keywords beside the $ref (OpenAPI
// 3.1) win over the target's. Anything else returns as-is.
func resolveResponseRef(spec map[string]any, response any) any {
	entry, _ := response.(map[string]any)
	seen := map[string]bool{}
	for entry != nil {
		ref, _ := entry["$ref"].(string)
		const prefix = "#/components/responses/"
		if !strings.HasPrefix(ref, prefix) {
			return entry
		}
		name := unescapePointerSegment(
			strings.Split(strings.TrimPrefix(ref, prefix), "/")[0])
		if name == "" || seen[name] {
			return entry
		}
		seen[name] = true
		components, _ := spec["components"].(map[string]any)
		responses, _ := components["responses"].(map[string]any)
		target, _ := responses[name].(map[string]any)
		if target == nil {
			return entry
		}
		if len(entry) == 1 {
			entry = target
			continue
		}
		merged := make(map[string]any, len(target)+len(entry))
		for key, value := range target {
			merged[key] = value
		}
		for key, value := range entry {
			if key != "$ref" {
				merged[key] = value
			}
		}
		entry = merged
	}
	return response
}

// operationDetails finds an operation's spec node, tolerating
// method case and padding on both the spec key and the lookup.
func operationDetails(item map[string]any, method string) map[string]any {
	want := strings.ToLower(strings.TrimSpace(method))
	keys := sortedKeys(item)
	// The canonical lowercase key wins over a padded or
	// upper-case duplicate.
	for _, key := range keys {
		if key == want {
			details, _ := item[key].(map[string]any)
			return details
		}
	}
	for _, key := range keys {
		if strings.ToLower(strings.TrimSpace(key)) == want {
			details, _ := item[key].(map[string]any)
			return details
		}
	}
	return nil
}

// jsonContentSchema picks the JSON schema from a response node:
// application/json first, then any +json vendor type, ignoring
// case and media parameters, deterministically.
func jsonContentSchema(response any) map[string]any {
	entry, _ := response.(map[string]any)
	content, _ := entry["content"].(map[string]any)
	var fallback, wildcard map[string]any
	for _, key := range sortedKeys(content) {
		media := strings.ToLower(strings.TrimSpace(strings.Split(key, ";")[0]))
		isJSON := media == "application/json" || strings.HasSuffix(media, "+json")
		isWildcard := media == "*/*" || media == "application/*"
		if !isJSON && !isWildcard {
			continue
		}
		mediaMap, _ := content[key].(map[string]any)
		schema, _ := mediaMap["schema"].(map[string]any)
		if schema == nil {
			continue
		}
		if media == "application/json" {
			return schema
		}
		if isJSON && fallback == nil {
			fallback = schema
		}
		if isWildcard && wildcard == nil {
			wildcard = schema
		}
	}
	if fallback != nil {
		return fallback
	}
	return wildcard
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// localRefName returns the component name of a local $ref
// (#/components/schemas/<Name>[/...]), if the schema is one.
// The name is JSON-pointer-unescaped (~1, ~0) and
// percent-decoded, so a component called "My User" resolves
// from #/components/schemas/My%20User.
func localRefName(schema map[string]any) (string, bool) {
	ref, _ := schema["$ref"].(string)
	if !strings.HasPrefix(ref, "#/components/schemas/") {
		return "", false
	}
	rest := strings.TrimPrefix(ref, "#/components/schemas/")
	if rest == "" {
		return "", false
	}
	return unescapePointerSegment(strings.Split(rest, "/")[0]), true
}

func unescapePointerSegment(segment string) string {
	if decoded, err := url.PathUnescape(segment); err == nil {
		segment = decoded
	}
	segment = strings.ReplaceAll(segment, "~1", "/")
	return strings.ReplaceAll(segment, "~0", "~")
}

// refSiblings returns the schema's keywords beside $ref
// (OpenAPI 3.1 evaluates them alongside the target), or an
// empty map when there are none.
func refSiblings(schema map[string]any) map[string]any {
	siblings := make(map[string]any, len(schema))
	for key, value := range schema {
		if key != "$ref" {
			siblings[key] = value
		}
	}
	return siblings
}

// resolve follows local $refs (#/components/schemas/<Name>,
// optionally pointing deeper, e.g. .../User/properties/role)
// with a cycle guard; anything else is returned as-is.
// Sibling keywords beside a $ref are merged over the target
// (properties and allOf/oneOf/anyOf union), so a field the
// sibling declares is not reported undeclared. Iterative,
// so a long ref chain cannot grow the stack.
func resolve(schema map[string]any, components map[string]any, seen map[string]bool) map[string]any {
	for {
		name, ok := localRefName(schema)
		if !ok {
			return schema
		}
		if seen[name] {
			return refSiblings(schema)
		}
		ref, _ := schema["$ref"].(string)
		rest := strings.TrimPrefix(ref, "#/components/schemas/")
		segments := strings.Split(rest, "/")
		target, _ := components[name].(map[string]any)
		for _, segment := range segments[1:] {
			if target == nil {
				break
			}
			target, _ = target[unescapePointerSegment(segment)].(map[string]any)
		}
		if target == nil {
			return refSiblings(schema)
		}
		seen[name] = true
		if len(schema) == 1 {
			schema = target
			continue
		}
		merged := make(map[string]any, len(target)+len(schema))
		for key, value := range target {
			merged[key] = value
		}
		for key, value := range schema {
			if key == "$ref" {
				continue
			}
			switch key {
			case "properties":
				mergedProps := make(map[string]any)
				if existing, ok := merged[key].(map[string]any); ok {
					for prop, sub := range existing {
						mergedProps[prop] = sub
					}
				}
				if siblingProps, ok := value.(map[string]any); ok {
					for prop, sub := range siblingProps {
						mergedProps[prop] = sub
					}
				}
				merged[key] = mergedProps
			case "allOf", "oneOf", "anyOf":
				combined := []any{}
				if existing, ok := merged[key].([]any); ok {
					combined = append(combined, existing...)
				}
				if siblingBranches, ok := value.([]any); ok {
					combined = append(combined, siblingBranches...)
				}
				merged[key] = combined
			default:
				merged[key] = value
			}
		}
		schema = merged
	}
}

// FieldPair is one (containing-path, field name) pair.
type FieldPair struct {
	Path string
	Name string
}

// Bounds for DeclaredFieldPairs: a recursive component schema
// (a User whose friend is a User) expands a few levels — enough
// for the nesting real responses carry — then stops instead of
// recursing forever, and total work is capped so a diamond of
// allOf $refs cannot blow up exponentially. Traversal order is
// sorted, so hitting a cap is deterministic.
const (
	maxSchemaDepth    = 256
	maxSchemaSteps    = 100000
	maxRefExpansions  = 3
	maxResponseDepth  = 1000
	wildcardField     = "*"
	deepWildcardField = "**"
)

// escapePathComponent renders one field name as a path
// component that cannot be confused with path structure:
// literal dots, brackets, stars, backslashes and control
// characters are escaped, so a key "a.b" (recorded a\.b)
// never matches the nested path a.b, a key "a[*]" never
// matches an array path, and a property literally named
// "*" never acts as the additionalProperties wildcard
// (2026-12-23). Plain names pass through unchanged.
func escapePathComponent(name string) string {
	if !strings.ContainsAny(name, `\.*[]`) && !strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) {
		return name
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '\\' || r == '.' || r == '*' || r == '[' || r == ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// unescapePathComponent reverses escapePathComponent.
func unescapePathComponent(component string) string {
	if !strings.Contains(component, `\`) {
		return component
	}
	var b strings.Builder
	for i := 0; i < len(component); i++ {
		if component[i] == '\\' && i+1 < len(component) {
			if component[i+1] == 'u' && i+5 < len(component) {
				if n, err := strconv.ParseInt(component[i+2:i+6], 16, 32); err == nil {
					b.WriteRune(rune(n))
					i += 5
					continue
				}
			}
			i++
			b.WriteByte(component[i])
			continue
		}
		b.WriteByte(component[i])
	}
	return b.String()
}

// joinFieldPath appends one raw field name to a containing
// path, escaping the name (see escapePathComponent).
func joinFieldPath(path, name string) string {
	if path == "" {
		return escapePathComponent(name)
	}
	return path + "." + escapePathComponent(name)
}

// splitFieldPath splits a path on unescaped dots only.
func splitFieldPath(path string) []string {
	segments := []string{}
	start := 0
	for i := 0; i < len(path); i++ {
		if path[i] == '\\' {
			i++
			continue
		}
		if path[i] == '.' {
			segments = append(segments, path[start:i])
			start = i + 1
		}
	}
	return append(segments, path[start:])
}

// declaredPattern is one patternProperties entry: fields at
// path whose name matches re are declared, and their
// subfields are declared under the sentinel child path.
type declaredPattern struct {
	path  string
	re    *regexp.Regexp
	child string
}

// DeclaredFieldPairs returns every (containing-path, field name)
// the schema declares.
//
// Paths mirror the response JSON: "" for the root object, "user"
// for fields of a nested user object, "[*]" for fields of array
// elements. Field names in paths and pairs are escaped
// (escapePathComponent), so a dotted or star literal name
// cannot masquerade as nesting or a wildcard. allOf merges, oneOf / anyOf union — a field declared
// by any branch counts as declared, because the server may
// legitimately return it.
//
// An explicit additionalProperties declares extra fields: true
// adds the wildcard pairs (path, "*") and (path, "**") (any
// field, at any depth below path), and a schema adds (path, "*")
// plus that schema's fields under path+".*" — the scan's
// declared check interprets the wildcards. additionalProperties:
// false, or its absence beside properties, keeps the strict
// reading. An array schema with no items constraint likewise
// declares its elements unconstrained.
func DeclaredFieldPairs(schema map[string]any, components map[string]any) map[FieldPair]bool {
	pairs, _ := declaredFieldPairs(schema, components)
	return pairs
}

// declaredFieldPairs is DeclaredFieldPairs plus the
// patternProperties entries, which a pair set cannot encode.
func declaredFieldPairs(schema map[string]any, components map[string]any) (map[FieldPair]bool, []declaredPattern) {
	pairs := make(map[FieldPair]bool)
	var patterns []declaredPattern
	type visit struct {
		node uintptr
		path string
		refs string
	}
	visited := make(map[visit]bool)
	steps := 0
	var walk func(node map[string]any, path string, refStack []string, ancestors map[uintptr]bool, depth int)
	walk = func(node map[string]any, path string, refStack []string, ancestors map[uintptr]bool, depth int) {
		if depth > maxSchemaDepth || steps >= maxSchemaSteps {
			return
		}
		steps++
		// Bound recursive $refs by ancestor count: the same
		// component may nest a few levels, never forever.
		_, wasRef := localRefName(node)
		if name, ok := localRefName(node); ok {
			count := 0
			for _, seen := range refStack {
				if seen == name {
					count++
				}
			}
			if count >= maxRefExpansions {
				return
			}
			refStack = append(append([]string{}, refStack...), name)
		}
		node = resolve(node, components, make(map[string]bool))
		if node == nil {
			return
		}
		ptr := reflect.ValueOf(node).Pointer()
		key := visit{ptr, path, strings.Join(refStack, "\x00")}
		if visited[key] {
			// The same schema at the same path under the
			// same ref chain (an allOf diamond) adds
			// nothing the first visit did not.
			return
		}
		visited[key] = true
		if !wasRef && ancestors[ptr] {
			// An inline schema containing itself (only
			// possible built programmatically) stops here;
			// $ref recursion is bounded above instead, so
			// a friend-of-friend still expands.
			return
		}
		ancestors[ptr] = true
		defer delete(ancestors, ptr)

		for _, key := range []string{"allOf", "oneOf", "anyOf"} {
			branches, _ := node[key].([]any)
			for _, branch := range branches {
				if branchMap, ok := branch.(map[string]any); ok {
					walk(branchMap, path, refStack, ancestors, depth+1)
				}
			}
		}
		if node["type"] == "array" {
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			switch items := node["items"].(type) {
			case map[string]any:
				walk(items, child, refStack, ancestors, depth+1)
			case bool:
				if items {
					pairs[FieldPair{child, wildcardField}] = true
					pairs[FieldPair{child, deepWildcardField}] = true
				}
			case nil:
				// No items constraint: elements are
				// unconstrained by the spec.
				pairs[FieldPair{child, wildcardField}] = true
				pairs[FieldPair{child, deepWildcardField}] = true
			}
			return
		}
		properties, _ := node["properties"].(map[string]any)
		for _, name := range sortedKeys(properties) {
			// A writeOnly property is never returned and
			// a false schema forbids the field outright
			// (2026-12-25): neither declares a response
			// field, so neither can false-cover an
			// exposed value as "declared by design" nor
			// feed depgraph a producer identifier.
			if sub, ok := properties[name].(map[string]any); ok {
				if resolved := resolve(sub, components, make(map[string]bool)); resolved != nil {
					if writeOnly, _ := resolved["writeOnly"].(bool); writeOnly {
						continue
					}
				}
			}
			if forbidden, ok := properties[name].(bool); ok && !forbidden {
				continue
			}
			pairs[FieldPair{path, escapePathComponent(name)}] = true
			child := joinFieldPath(path, name)
			switch sub := properties[name].(type) {
			case map[string]any:
				walk(sub, child, refStack, ancestors, depth+1)
			case bool:
				// A boolean true schema (OpenAPI 3.1)
				// declares anything below the field.
				if sub {
					pairs[FieldPair{child, deepWildcardField}] = true
				}
			}
		}
		// patternProperties declares fields whose name
		// matches the pattern (JSON Schema / OpenAPI 3.1);
		// without this, every x- extension field reads as
		// undeclared drift. The sub-schema is walked under
		// a sentinel child path only the declared check's
		// pattern matching can reach, so subfields are
		// declared only under pattern-matching keys. A
		// false pattern schema forbids the field, so it
		// declares nothing; an uncompilable pattern is a
		// broken spec and likewise declares nothing.
		if patternProps, ok := node["patternProperties"].(map[string]any); ok {
			for _, pattern := range sortedKeys(patternProps) {
				re, err := regexp.Compile(pattern)
				if err != nil {
					continue
				}
				// Number by the global pattern count, not
				// the index within this node: two
				// patternProperties blocks at the same path
				// (one per allOf branch) would otherwise
				// share a sentinel child and union their
				// sub-schemas (review 2026-12-28c).
				child := fmt.Sprintf("\x00pattern%d", len(patterns))
				if path != "" {
					child = path + "." + child
				}
				switch sub := patternProps[pattern].(type) {
				case map[string]any:
					patterns = append(patterns, declaredPattern{path, re, child})
					walk(sub, child, refStack, ancestors, depth+1)
				case bool:
					if sub {
						patterns = append(patterns, declaredPattern{path, re, child})
						pairs[FieldPair{child, deepWildcardField}] = true
					}
				}
			}
		}
		switch additional := node["additionalProperties"].(type) {
		case bool:
			if additional {
				pairs[FieldPair{path, wildcardField}] = true
				pairs[FieldPair{path, deepWildcardField}] = true
			}
		case map[string]any:
			pairs[FieldPair{path, wildcardField}] = true
			child := wildcardField
			if path != "" {
				child = path + "." + wildcardField
			}
			walk(additional, child, refStack, ancestors, depth+1)
		}
	}
	walk(schema, "", nil, make(map[uintptr]bool), 0)
	return pairs, patterns
}

// declaredChecker answers declared-ness against DeclaredFieldPairs,
// interpreting the additionalProperties wildcards.
type declaredChecker struct {
	pairs     map[FieldPair]bool
	patterns  []declaredPattern
	deepBases []string
}

func newDeclaredChecker(pairs map[FieldPair]bool, patterns []declaredPattern) *declaredChecker {
	checker := &declaredChecker{pairs: pairs, patterns: patterns}
	for pair := range pairs {
		if pair.Name == deepWildcardField {
			checker.deepBases = append(checker.deepBases, pair.Path)
		}
	}
	sort.Strings(checker.deepBases)
	return checker
}

func (c *declaredChecker) declared(pair FieldPair) bool {
	return c.declaredDepth(pair, 0)
}

func (c *declaredChecker) declaredDepth(pair FieldPair, depth int) bool {
	if c.declaredBasic(pair) {
		return true
	}
	if depth > 8 {
		return false
	}
	// patternProperties: the field itself is declared when
	// its name matches a pattern at its containing path,
	// and a subfield is declared when the key above it
	// matches and the pattern's sub-schema declares the
	// rest (checked under the sentinel child path).
	for _, pattern := range c.patterns {
		if pair.Path == pattern.path &&
			pattern.re.MatchString(unescapePathComponent(pair.Name)) {
			return true
		}
		relative, ok := patternRelative(pattern.path, pair.Path)
		if !ok || relative == "" {
			continue
		}
		segment, rest := splitFirstSegment(relative)
		key := unescapePathComponent(strings.TrimSuffix(segment, "[*]"))
		if !pattern.re.MatchString(key) {
			continue
		}
		if c.declaredDepth(FieldPair{pattern.child + rest, pair.Name}, depth+1) {
			return true
		}
		// An array-valued pattern property declares its
		// element fields under child+"[*]".
		if strings.HasSuffix(segment, "[*]") &&
			c.declaredDepth(FieldPair{pattern.child + "[*]" + rest, pair.Name}, depth+1) {
			return true
		}
	}
	return false
}

// patternRelative returns pairPath relative to a pattern's
// containing path, when pairPath is strictly below it.
func patternRelative(patternPath, pairPath string) (string, bool) {
	if patternPath == "" {
		return pairPath, pairPath != ""
	}
	if strings.HasPrefix(pairPath, patternPath+".") {
		return pairPath[len(patternPath)+1:], true
	}
	return "", false
}

// splitFirstSegment splits a relative path into its first
// segment and the remainder (starting with "." or "[*]").
func splitFirstSegment(relative string) (string, string) {
	for i := 0; i < len(relative); i++ {
		if relative[i] == '\\' {
			i++
			continue
		}
		if relative[i] == '.' {
			return relative[:i], relative[i:]
		}
		if relative[i] == '[' && strings.HasPrefix(relative[i:], "[*]") {
			// An array suffix belongs to the segment;
			// the remainder starts after it.
			rest := relative[i+3:]
			if rest == "" || strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "[") {
				return relative[:i+3], rest
			}
		}
	}
	return relative, ""
}

// wildcardSegment renders one response path segment as
// the additionalProperties wildcard segment it may match:
// "meta" -> "*", and "meta[*]" -> "*[*]" (review
// 2026-12-28b: an additionalProperties value schema that
// is an array of objects declares under "*[*]", so
// replacing the whole segment, array suffix included,
// never matched). A bare "[*]" segment has no arbitrary
// key to wildcard and stays itself.
func wildcardSegment(segment string) string {
	base := segment
	suffix := ""
	for strings.HasSuffix(base, "[*]") {
		base = strings.TrimSuffix(base, "[*]")
		suffix += "[*]"
	}
	if base == "" {
		return segment
	}
	return wildcardField + suffix
}

// deepBaseMatches reports whether pairPath is at or below
// a deep-wildcard base, where base segments may themselves
// be additionalProperties wildcards ("*[*]" from an open
// array under an arbitrary key).
func deepBaseMatches(base, pairPath string) bool {
	if base == "" {
		return true
	}
	baseSegments := splitFieldPath(base)
	pathSegments := splitFieldPath(pairPath)
	if len(pathSegments) < len(baseSegments) {
		return false
	}
	for i, baseSegment := range baseSegments {
		// An array under the base ("meta[*]" below the
		// open "meta") is still below it.
		trimmed := pathSegments[i]
		for strings.HasSuffix(trimmed, "[*]") {
			trimmed = strings.TrimSuffix(trimmed, "[*]")
		}
		if baseSegment != pathSegments[i] &&
			baseSegment != trimmed &&
			baseSegment != wildcardSegment(pathSegments[i]) {
			return false
		}
	}
	return true
}

func (c *declaredChecker) declaredBasic(pair FieldPair) bool {
	if c.pairs[pair] || c.pairs[FieldPair{pair.Path, wildcardField}] {
		return true
	}
	for _, base := range c.deepBases {
		if deepBaseMatches(base, pair.Path) {
			return true
		}
	}
	// Fields under an arbitrary additionalProperties key are
	// declared under a "*" path segment: meta.email matches
	// the declared (*, email), meta[*].email the declared
	// (*[*], email). Try replacing path segments with their
	// wildcard form, all subsets for shallow paths; a
	// wildcard field name at the variant path (an open
	// additionalProperties schema under the key) counts too.
	if pair.Path == "" {
		return false
	}
	segments := splitFieldPath(pair.Path)
	matches := func(variant []string) bool {
		path := strings.Join(variant, ".")
		return c.pairs[FieldPair{path, pair.Name}] ||
			c.pairs[FieldPair{path, wildcardField}]
	}
	if len(segments) > 8 {
		for i := range segments {
			variant := append([]string{}, segments...)
			variant[i] = wildcardSegment(segments[i])
			if matches(variant) {
				return true
			}
		}
		return false
	}
	for mask := 1; mask < 1<<len(segments); mask++ {
		variant := append([]string{}, segments...)
		for i := range segments {
			if mask&(1<<i) != 0 {
				variant[i] = wildcardSegment(segments[i])
			}
		}
		if matches(variant) {
			return true
		}
	}
	return false
}

// ResponseFieldPairs returns every (containing-path, field name)
// in a parsed JSON body, in document order. Paths mirror
// DeclaredFieldPairs. Nesting past maxResponseDepth (the JSON
// parser's own cap) is not walked, so a cyclic object built
// programmatically terminates instead of recursing forever.
func ResponseFieldPairs(body any) []FieldPair {
	pairs := []FieldPair{}
	responseFieldPairsEach(body, func(pair FieldPair, _, _ string, _ any) {
		pairs = append(pairs, pair)
	})
	return pairs
}

// redactFieldComponent renders one JSON key safe to store on
// a finding. A dynamic key is data, not a field name — a map
// keyed by session token, email or SSN would otherwise print
// the secret verbatim in the field path. Token- and
// email-shaped keys fold to "{redacted}", ID- and SSN-shaped
// keys to "{id}"; ordinary field names pass through.
func redactFieldComponent(name string) string {
	if containsSecretShape(name) {
		return "{redacted}"
	}
	if isIDSegment(name) || isPIISegment(name) {
		return "{id}"
	}
	return models.FoldPathSegment(name)
}

// isPIISegment reports a PII value riding in one segment
// (review 2026-12-28b): an SSN, a grouped-digit value
// (card, phone or date-of-birth spelling — digits joined
// by - . _ space or a leading +, at least eight digits),
// or a percent-encoded email, optionally behind a label
// prefix ("ssn-123-45-6789") or before a file extension
// ("1990-01-15.json"). The SSN shape previously folded
// only dynamic JSON keys, so a finding URL or operation
// label printed it verbatim. Route words and short
// grouped numbers ("2026-12", "order-status") stay.
func isPIISegment(segment string) bool {
	decoded := segment
	for pass := 0; pass < 3; pass++ {
		next, changed := percentDecodeOnce(decoded)
		decoded = next
		if !changed {
			break
		}
	}
	if at := strings.Index(decoded, "@"); at > 0 && at < len(decoded)-1 {
		return true
	}
	candidate := decoded
	if i := strings.LastIndex(candidate, "."); i > 0 {
		if ext := candidate[i+1:]; len(ext) >= 2 && len(ext) <= 5 &&
			strings.IndexFunc(ext, func(r rune) bool {
				return r < 'a' || r > 'z'
			}) < 0 {
			candidate = candidate[:i]
		}
	}
	if isSSNSegment(candidate) || groupedDigits(candidate) {
		return true
	}
	// Label-prefixed: "ssn-123-45-6789", "dob_1990-01-15".
	if i := strings.IndexAny(candidate, "-_"); i > 0 && i < len(candidate)-1 {
		head := candidate[:i]
		letters := strings.IndexFunc(head, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		}) < 0
		if letters {
			rest := candidate[i+1:]
			return isSSNSegment(rest) || groupedDigits(rest)
		}
	}
	return false
}

// groupedDigits reports a segment made only of digits and
// grouping separators carrying at least eight digits, with
// at least one separator (a bare digit run is isIDSegment's).
func groupedDigits(segment string) bool {
	digits, separators := 0, 0
	for i := 0; i < len(segment); i++ {
		switch c := segment[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '-' || c == '.' || c == '_' || c == ' ':
			separators++
		case c == '+' && i == 0:
		default:
			return false
		}
	}
	return digits >= 8 && separators > 0
}

// isSSNSegment reports the 3-2-4 digit SSN shape.
func isSSNSegment(segment string) bool {
	if len(segment) != 11 || segment[3] != '-' || segment[6] != '-' {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if i == 3 || i == 6 {
			continue
		}
		if segment[i] < '0' || segment[i] > '9' {
			return false
		}
	}
	return true
}

// responseFieldPairsEach streams ResponseFieldPairs without
// materialising the slice, so the scan can deduplicate per
// exchange as it goes. The second argument is the display
// field path: every key passed through redactFieldComponent
// and escapePathComponent, so findings never carry a dynamic
// key's secret value and a dotted key cannot read as
// nesting. The third is the raw field name, which the
// sensitive-name check judges (escaping must not hide a
// token). Matching uses the escaped pair. The fourth
// argument is the field's value, judged only for whether
// sensitive material is present — never stored or printed.
func responseFieldPairsEach(body any, fn func(FieldPair, string, string, any)) {
	var walk func(node any, path, display string, depth int)
	walk = func(node any, path, display string, depth int) {
		if depth > maxResponseDepth {
			return
		}
		switch v := node.(type) {
		case *jsonx.Object:
			for _, name := range v.Keys {
				child := joinFieldPath(path, name)
				childDisplay := escapePathComponent(redactFieldComponent(name))
				if display != "" {
					childDisplay = display + "." + childDisplay
				}
				fn(FieldPair{path, escapePathComponent(name)}, childDisplay, name, v.Values[name])
				walk(v.Values[name], child, childDisplay, depth+1)
			}
		case []any:
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			childDisplay := "[*]"
			if display != "" {
				childDisplay = display + "[*]"
			}
			for _, item := range v {
				walk(item, child, childDisplay, depth+1)
			}
		}
	}
	walk(body, "", "", 0)
}

// ExposureReport is the outcome of scanning a set of exchanges.
//
// Findings are deduplicated by (operation, field path, kind);
// Identities on a finding lists every identity whose traffic
// showed the field, and Occurrences counts the exchanges. Scanned
// counts 2xx JSON responses examined; SkippedNonJSON /
// SkippedNon2xx count the exchanges the scan could not judge,
// and OperationsWithoutSchema names the (method, path) pairs whose
// responses the spec does not describe at all.
type ExposureReport struct {
	Findings                []models.ExposureFinding
	Scanned                 int
	SkippedNonJSON          int
	SkippedNon2xx           int
	OperationsWithoutSchema []string
}

// normalizeMethod canonicalises a recorded method so padded or
// control-split spellings (" get ", "GE\nT") aggregate with the
// plain form instead of splitting findings or missing the spec
// operation.
func normalizeMethod(method string) string {
	method = foldExtraLetters(method)
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	cleaned = strings.ToUpper(strings.TrimSpace(cleaned))
	if isRedactedLabel(strings.ToLower(cleaned)) {
		// Already redacted by an earlier pass; keep the
		// canonical spelling so aggregation is stable.
		return strings.ToLower(cleaned)
	}
	if containsSecretShape(cleaned) {
		return redactedLabel(cleaned)
	}
	return cleaned
}

// secretPrefixes are credential shapes that must never print,
// however they were labelled (the fieldvis/shadow rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
	"ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string: a
// secret glued to an identity or method label is still the
// secret, and findings must never carry it (2026-12-23).
func containsSecretShape(s string) bool {
	if credentialPairShape(s) {
		return true
	}
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	// AKIA/ASIA/AIza key IDs glued after other text
	// (2026-12-25): the prefix plus a key-length
	// alphanumeric run, as shadow judges them. An AKIA…
	// segment printed verbatim in a finding URL before.
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) {
				c := rest[run]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9') {
					break
				}
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(`/:\|,;=`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

// credentialPairShape reports a name=value / name:value
// pair whose name names a credential (password:hunter2,
// sessionKey=…): the value rides in the label/segment
// itself and must never print, however short it is
// (2026-12-30, headerpolicy isCredentialPair parity).
// Ordinary pairs (id:42, page=2) and ordinary words
// ending in "key" (monkey=…) stay quiet.
func credentialPairShape(s string) bool {
	i := strings.IndexAny(s, "=:")
	if i <= 0 || i == len(s)-1 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s[:i]))
	switch name {
	case "key", "token", "secret", "password", "passwd", "pwd",
		"auth", "session", "sessionid", "sid", "apikey",
		"credential", "credentials", "privatekey", "bearer",
		"cookie", "otp", "pin", "user", "username", "root":
		return true
	}
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return true
		}
	}
	if strings.HasSuffix(name, "key") && len(name) > 3 {
		switch name {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

// redactedLabel renders a secret-carrying label without the
// secret; the hash keeps distinct labels distinct records
// instead of merging them into one.
func redactedLabel(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("{redacted}~%08x", h.Sum32())
}

// isRedactedLabel reports the redactedLabel shape, so
// normalisation stays idempotent.
func isRedactedLabel(s string) bool {
	rest, ok := strings.CutPrefix(s, "{redacted}~")
	if !ok || len(rest) != 8 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if _, ok := hexValue(rest[i]); !ok {
			return false
		}
	}
	return true
}

// redactOperationLabel folds secret-shaped segments of an
// operation label ("GET /api/<token>/things",
// "GET /api/reset/password=<value>"): the URL on a finding
// is redacted, and the operation label must not re-print
// what the URL redaction folded. Ordinary template
// segments, including {param} placeholders, survive.
func redactOperationLabel(label string) string {
	method, path, found := strings.Cut(label, " ")
	if !found {
		if containsSecretShape(label) {
			return redactedLabel(label)
		}
		return label
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if j := strings.Index(segment, ";"); j >= 0 {
			segment = segment[:j]
		}
		if j := strings.Index(segment, "="); j > 0 {
			segment = segment[:j] + "={redacted}"
		} else if containsSecretShape(segment) {
			segment = "{redacted}"
		} else if isPIISegment(segment) {
			segment = "{id}"
		}
		segments[i] = segment
	}
	return method + " " + strings.Join(segments, "/")
}

// normalizeIdentity canonicalises an identity label the same
// way: padding and internal whitespace runs (including line
// breaks, which would otherwise inject report lines) collapse,
// so " alice " and "alice" are one identity.
func normalizeIdentity(label string) string {
	label = strings.Join(strings.Fields(foldExtraLetters(label)), " ")
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") {
		return redactedLabel(label)
	}
	return label
}

// normalizeURL canonicalises a recorded URL for operation
// matching: surrounding padding and embedded tab/CR/LF (which
// browsers strip) go, and backslashes become slashes, so
// http:\\host\api\users matches the same operation as the
// plain spelling. Host spelling, trailing dots and default vs
// non-default ports never affect matching, which is by path.
func normalizeURL(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	return strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
}

// escapeControls renders control characters in a field path or
// operation label as visible escapes, so a hostile JSON key or
// spec path cannot inject extra report lines.
func escapeControls(s string) string {
	if !strings.ContainsAny(s, "\\\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// redactFindingURL renders a recorded URL safe to store on a
// finding: models.RedactURL drops userinfo, query and fragment
// and folds token-shaped segments, and ID-shaped segments
// (numeric, UUID, long hex) fold to "{id}" on top, so neither a
// secret nor an object ID riding in the URL lands in a report.
func redactFindingURL(raw string) string {
	redacted := models.RedactURL(normalizeURL(raw))
	prefix, path := "", redacted
	if i := strings.Index(redacted, "://"); i >= 0 {
		if j := strings.Index(redacted[i+3:], "/"); j >= 0 {
			prefix, path = redacted[:i+3+j], redacted[i+3+j:]
		} else {
			return redacted
		}
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if containsSecretShape(segment) {
			segments[i] = "{redacted}"
		} else if isIDSegment(segment) || isPIISegment(segment) {
			segments[i] = "{id}"
		}
	}
	return prefix + strings.Join(segments, "/")
}

func isIDSegment(segment string) bool {
	if segment == "" {
		return false
	}
	digits, hex := true, true
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c < '0' || c > '9' {
			digits = false
		}
		if _, ok := hexValue(c); !ok {
			hex = false
		}
	}
	if digits {
		return true
	}
	if idLikeSegmentExposure(segment) {
		return true
	}
	if hex && len(segment) >= 16 {
		return true
	}
	// UUID shape: 8-4-4-4-12 hex groups.
	if len(segment) == 36 {
		for i := 0; i < len(segment); i++ {
			switch i {
			case 8, 13, 18, 23:
				if segment[i] != '-' {
					return false
				}
			default:
				if _, ok := hexValue(segment[i]); !ok {
					return false
				}
			}
		}
		return true
	}
	return false
}

// ScanExchanges scans recorded exchanges for excessive data
// exposure.
//
// With a spec, undeclared fields are flagged wherever the spec
// declares a response schema, and the sensitive-name scan runs
// everywhere. Without a spec (spec is nil) only the
// sensitive-name scan runs and every finding has Declared nil.
//
// Output is deterministic under input reordering: findings are
// sorted, identities sorted, the representative
// identity/method/URL is the lexicographically smallest seen,
// and a declared flag merged across status schemas keeps the
// most alarming value (undeclared over unknown over declared).
func ScanExchanges(exchanges []models.Exchange, spec map[string]any) ExposureReport {
	var operations []models.Operation
	if spec != nil {
		operations = coverage.SpecOperations(spec)
	}
	components := map[string]any{}
	if spec != nil {
		if comps, ok := spec["components"].(map[string]any); ok {
			if schemas, ok := comps["schemas"].(map[string]any); ok {
				components = schemas
			}
		}
	}
	report := ExposureReport{
		Findings:                []models.ExposureFinding{},
		OperationsWithoutSchema: []string{},
	}
	dedup := make(map[[3]string]*models.ExposureFinding)
	noSchema := make(map[string]bool)
	// Declared checkers are cached per operation+status: the
	// spec is fixed for the scan, so a huge recording of one
	// operation walks its schema once.
	checkers := make(map[string]*declaredChecker)

	for _, exchange := range exchanges {
		if exchange.Status < 200 || exchange.Status >= 300 {
			report.SkippedNon2xx++
			continue
		}
		body, err := jsonx.Parse([]byte(exchange.ResponseBody))
		if err != nil {
			report.SkippedNonJSON++
			continue
		}
		report.Scanned++

		// Normalise once: padded method/identity/URL
		// spellings aggregate with the plain forms.
		exchange.Method = normalizeMethod(exchange.Method)
		exchange.IdentityLabel = normalizeIdentity(exchange.IdentityLabel)

		var operation *models.Operation
		if len(operations) > 0 {
			operation = coverage.OperationForURL(operations, exchange.Method, normalizeURL(exchange.URL))
		}
		opLabel := "unknown"
		if operation != nil {
			opLabel = operation.Method + " " + operation.Path
		}
		var declared *declaredChecker
		if spec != nil && operation != nil {
			cacheKey := opLabel + "\x00" + strconv.Itoa(exchange.Status)
			if cached, ok := checkers[cacheKey]; ok {
				declared = cached
			} else if schema := ResponseSchema(spec, *operation, exchange.Status); schema == nil {
				noSchema[escapeControls(redactOperationLabel(opLabel))] = true
			} else {
				pairs, patterns := declaredFieldPairs(schema, components)
				declared = newDeclaredChecker(pairs, patterns)
				checkers[cacheKey] = declared
			}
		}

		// One occurrence per exchange per field, however
		// many array elements repeat it — and however many
		// distinct dynamic keys fold to the same display
		// path. The declared flag is part of the dedup key
		// so a folded pair cannot hide an undeclared twin.
		seen := make(map[[3]string]bool)
		counted := make(map[[2]string]bool)
		// Every key occurrence is judged, duplicate
		// keys included (review_20261230.go); the
		// parsed-body walk is the fallback for a body
		// the raw walker cannot read.
		events, walked := duplicateAwareFieldEvents([]byte(exchange.ResponseBody))
		if !walked {
			responseFieldPairsEach(body, func(pair FieldPair, fieldPath, rawName string, value any) {
				events = append(events, fieldEvent{
					pair: pair, display: fieldPath, rawName: rawName,
					sensitive: IsSensitiveName(rawName) &&
						sensitiveMaterial(rawName, value),
				})
			})
		}
		for _, event := range events {
			pair, fieldPath := event.pair, event.display
			addOnce := func(kind string, declaredFlag *bool) {
				flag := "unknown"
				if declaredFlag != nil {
					flag = strconv.FormatBool(*declaredFlag)
				}
				key := [3]string{fieldPath, kind, flag}
				if seen[key] {
					return
				}
				seen[key] = true
				// Occurrences count exchanges: a second
				// folded twin in the same exchange (same
				// display path, different declared flag)
				// merges its flag without counting the
				// exchange again (2026-12-23).
				countKey := [2]string{fieldPath, kind}
				count := !counted[countKey]
				counted[countKey] = true
				addFindingCounted(dedup, exchange, opLabel, fieldPath, kind, declaredFlag, count)
			}
			if declared != nil && !declared.declared(pair) {
				addOnce("undeclared_field", boolPtr(false))
			}
			if event.sensitive {
				var declaredFlag *bool
				if declared != nil {
					declaredFlag = boolPtr(declared.declared(pair))
				}
				addOnce("sensitive_field", declaredFlag)
			}
		}
	}

	findings := make([]models.ExposureFinding, 0, len(dedup))
	for _, finding := range dedup {
		findings = append(findings, *finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Operation != findings[j].Operation {
			return findings[i].Operation < findings[j].Operation
		}
		if findings[i].FieldPath != findings[j].FieldPath {
			return findings[i].FieldPath < findings[j].FieldPath
		}
		return findings[i].Kind < findings[j].Kind
	})
	report.Findings = findings
	for label := range noSchema {
		report.OperationsWithoutSchema = append(report.OperationsWithoutSchema, label)
	}
	sort.Strings(report.OperationsWithoutSchema)
	return report
}

func boolPtr(b bool) *bool { return &b }

// mergeDeclared keeps the most alarming declared flag across
// merged occurrences: undeclared (false) over unknown (nil) over
// declared (true), so the merged value does not depend on which
// status schema was seen first.
func mergeDeclared(a, b *bool) *bool {
	rank := func(v *bool) int {
		switch {
		case v == nil:
			return 1
		case !*v:
			return 2
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func addFinding(dedup map[[3]string]*models.ExposureFinding, exchange models.Exchange, operation, fieldPath, kind string, declared *bool) {
	addFindingCounted(dedup, exchange, operation, fieldPath, kind, declared, true)
}

func addFindingCounted(dedup map[[3]string]*models.ExposureFinding, exchange models.Exchange, operation, fieldPath, kind string, declared *bool, count bool) {
	// Normalise here too, so direct callers get the same
	// aggregation and redaction as the scan path. All three
	// are idempotent.
	identity := normalizeIdentity(exchange.IdentityLabel)
	method := normalizeMethod(exchange.Method)
	url := redactFindingURL(exchange.URL)
	operation = escapeControls(redactOperationLabel(operation))
	fieldPath = escapeControls(fieldPath)

	key := [3]string{operation, fieldPath, kind}
	existing, ok := dedup[key]
	if !ok {
		dedup[key] = &models.ExposureFinding{
			IdentityLabel: identity,
			Method:        method,
			URL:           url,
			Operation:     operation,
			FieldPath:     fieldPath,
			Kind:          kind,
			Declared:      declared,
			Identities:    []string{identity},
			Occurrences:   1,
		}
		return
	}
	if count {
		existing.Occurrences++
	}
	existing.Declared = mergeDeclared(existing.Declared, declared)
	// Canonical representative: the lexicographically
	// smallest (identity, method, URL) seen, so reordering
	// the input cannot change the finding.
	candidate := identity + "\x00" + method + "\x00" + url
	current := existing.IdentityLabel + "\x00" + existing.Method + "\x00" + existing.URL
	if candidate < current {
		existing.IdentityLabel = identity
		existing.Method = method
		existing.URL = url
	}
	found := false
	for _, label := range existing.Identities {
		if label == identity {
			found = true
			break
		}
	}
	if !found {
		existing.Identities = append(existing.Identities, identity)
		sort.Strings(existing.Identities)
	}
}
