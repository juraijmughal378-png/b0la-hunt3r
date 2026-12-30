// Package piileak is the excessive-data-exposure
// inventory over recorded traffic: OWASP API3:2023
// (Broken Object Property Level Authorization) as seen
// from served response bodies.
//
// The failure is a design habit, not a bug in one line:
// an endpoint serialises a whole backend object and
// lets the client filter what it shows. Anyone reading
// raw traffic sees the hidden fields — email addresses,
// phone numbers, tokens, internal IDs, roles — and the
// 2026 cases keep proving it: a deals platform's
// login-or-signup endpoint returned full name, email,
// user ID and referral code for a phone number with no
// OTP and no login at all (a pre-auth PII leak and a
// user-enumeration oracle in one call), and Gravity
// SMTP CVE-2026-4020 exposed API keys via a single
// request across 100,000 WordPress sites. Upstream's
// 2026 wording is that this is the outbound blind
// spot: gateways inspect what comes in, not what the
// backend gives out, so a legitimate authenticated call
// can still leak PII, payment tokens and internal
// metadata. WSTG-APIT-03 tells testers to look for
// exactly these fields: passwordHash, apiKey, ssn,
// internalId, role, isAdmin.
//
// This module inventories what served responses
// actually carry, per (method, template, field/shape):
//   - piileak_secret_field: the response carries a
//     field whose name is a secret (password, password
//     hash, API key, private key, CVV, card number,
//     SSN, bank account, IBAN). Loud: a secret should
//     never be serialised into a response at all.
//   - piileak_pii_field: the response carries a field
//     whose name is personal data (email, phone,
//     address, date of birth, passport, national ID,
//     salary, role, admin flag, auth token). Quiet
//     inventory: the field may legitimately belong to
//     the caller, but its presence is the first thing
//     an excessive-exposure review needs to see.
//   - piileak_pii_value_shape: a string value matches
//     a PII shape (email, phone, credit-card number
//     passing the Luhn check, SSN, IBAN) or a secret
//     shape (provider key, private-key PEM, JWT)
//     under a field name that is not itself sensitive,
//     whole-value or embedded in free text. Loud
//     for card/SSN/secret shapes, quiet for
//     email/phone. This catches the case where the
//     field was renamed but the data is the same.
//
// Values are NEVER recorded: Detail carries the field
// name, the shape name, and counts only. A card number
// is judged by the Luhn check on the string in memory
// and then dropped; no value, hash or fragment of it
// is kept. The same rule covers values smuggled into
// field names, identity labels, methods and URL
// segments: those are sanitised or replaced by the
// canonical sensitive name / a placeholder before they
// can reach an Entry. Shapes are checksum/range
// validated (Luhn, IBAN mod-97, issued SSN ranges) and
// spelling-folded (percent, fullwidth, zero-width,
// separator variants) so obfuscation does not hide a
// leak and invalid lookalikes stay quiet. Metadata
// fields about a secret (passwordChangedAt, hasPassword)
// inventory quietly, never loud. Only served successes (2xx) count, only
// JSON bodies are walked (depth capped at 8, node
// count capped at 10,000 so a pathological body cannot
// hang the scan), and only string values are
// shape-checked. A verdict is a signal, never a
// finding: an email field in a response to its own
// owner is normal, and a token field on a login
// endpoint is by design. Confirmation needs the
// operator to check whether the field belongs to the
// caller and whether the UI ever displays it — and,
// for cross-identity cases, the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated.
package piileak

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictSecretField = "piileak_secret_field"
	VerdictPIIField    = "piileak_pii_field"
	VerdictPIIValue    = "piileak_pii_value_shape"
)

// secretFields are field names that should never be
// serialised into a response. Matched case-insensitively
// on the exact lowercased name, and on snake/camel
// splits (so "passwordHash" and "password_hash" match).
var secretFields = map[string]bool{
	"password": true, "passwordhash": true, "passwd": true,
	"pwd": true, "apikey": true, "apisecret": true,
	"secret": true, "clientsecret": true, "privatekey": true,
	"cvv": true, "cvc": true, "cardnumber": true,
	"creditcard": true, "ssn": true, "socialsecurity": true,
	"bankaccount": true, "accountnumber": true, "iban": true,
	// 2026-12-19: credential names sibling inventories
	// already treat as sensitive.
	"passphrase": true, "passcode": true, "totp": true,
	"mnemonic": true, "seedphrase": true, "sessionid": true,
	"otp": true, "pin": true, "pincode": true,
	"credential": true, "authorization": true,
	"resettoken": true, "tokenreset": true,
	// One-time / recovery credentials are secrets too:
	// backupCodes, recovery_code, verificationCode.
	"backupcode": true, "recoverycode": true,
	"verificationcode": true,
	// Key compounds with no separator/camel split to
	// find (2026-12-28): signingkey, secretkey, …
	"signingkey": true, "encryptionkey": true,
	"masterkey": true, "sessionkey": true,
	"authkey": true, "secretkey": true,
	// 2026-12-28 second pass: credential names with no
	// sensitive split part — the AWS access-key pair,
	// sshKey, connection strings / database URLs
	// (credentials embedded by design), and cookie
	// values (session material).
	"accesskey": true, "secretaccesskey": true,
	"sshkey": true, "connectionstring": true,
	"databaseurl": true, "cookie": true,
}

// piiFields are field names carrying personal data.
// Their presence is inventory, not an accusation.
var piiFields = map[string]bool{
	"email": true, "emailaddress": true, "phone": true,
	"phonenumber": true, "mobile": true, "mobilenumber": true,
	"address": true, "streetaddress": true, "dob": true,
	"dateofbirth": true, "birthdate": true,
	"passport": true, "passportnumber": true, "nationalid": true,
	"salary": true, "income": true, "role": true,
	"isadmin": true, "accesstoken": true, "refreshtoken": true,
	"authtoken": true, "token": true, "internalid": true,
	// A jwt field is credential inventory, quiet like
	// accessToken on a login response (2026-12-28b).
	"jwt": true,
}

var (
	emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	phoneRe = regexp.MustCompile(`^\+?\(?[0-9][0-9\s\-().]{7,15}[0-9]$`)
	ssnRe   = regexp.MustCompile(`^\d{3}[- .]\d{2}[- .]\d{4}$`)
	ibanRe  = regexp.MustCompile(`^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$`)
)

const (
	maxWalkDepth = 8
	maxWalkNodes = 10000
)

// Entry is one exposure signal for one (method,
// template, field/shape) triple.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Field      string // field name as recorded, "" for value shapes
	Shape      string // "email" | "phone" | "card" | "ssn" | "iban" | "secret"
	Loud       bool   // card/SSN/IBAN shapes and secret fields are loud
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
// Field, identities and shape are re-sanitised here so a
// hand-built Entry cannot inject lines or leak a value
// that rode in as a field name or identity label.
func (e Entry) Detail() string {
	ids := []string{}
	for _, id := range e.Identities {
		if id = cleanIdentity(id); !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	statuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !containsInt(statuses, s) {
			statuses = append(statuses, s)
		}
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(ids, ", "), joinStatuses(statuses))
	field := e.Field
	if !safeFieldName(field) {
		field = "{field}"
	}
	switch e.Verdict {
	case VerdictSecretField:
		return fmt.Sprintf("served responses carry a secret field %q; %s", field, seen)
	case VerdictPIIField:
		return fmt.Sprintf("served responses carry a personal-data field %q; %s", field, seen)
	case VerdictPIIValue:
		shape := e.Shape
		switch shape {
		case "email", "phone", "card", "ssn", "iban", "secret":
		default:
			shape = "pii"
		}
		return fmt.Sprintf("served responses carry %s-shaped values; %s", shape, seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// Analyze inventories PII/secret shapes in served
// response bodies.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict, field, shape string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, field, shape string, loud bool, e models.Exchange) {
		k := key{method, template, verdict, field, shape}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Field: field, Shape: shape, Loud: loud}
			byKey[k] = en
		}
		en.Hits++
		if id := cleanIdentity(e.IdentityLabel); !contains(en.Identities, id) {
			en.Identities = append(en.Identities, id)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		if strings.TrimSpace(e.ResponseBody) == "" {
			continue
		}
		v, err := parseDupJSON([]byte(stripXSSIPrefix(e.ResponseBody)))
		if err != nil {
			continue
		}
		template := templateOf(e.URL)
		method := cleanMethod(e.Method)
		nodes := 0
		walk(v, 0, &nodes, func(field string, value string) {
			secretName, isSecret := fieldMatchName(field, secretFields)
			piiName, isPII := fieldMatchName(field, piiFields)
			meta := metadataField(field)
			// A secret-named descriptor (apiKeyId,
			// api_key_prefix, ssnLast4) or an empty /
			// masked value (password:"", password:null,
			// password:"********") carries no secret
			// material: quiet inventory, never loud.
			// Container and numeric values arrive as
			// sentinels and stay loud.
			quietSecret := meta || secretDescriptorField(field) ||
				emptyOrMasked(value)
			// A shaped value under a metadata/descriptor
			// name is the data itself, whatever the name
			// claims: apiKeyId carrying a full key, or
			// passwordChangedAt carrying one, is not
			// quiet inventory (2026-12-30 lane AV).
			suppressed := meta || secretDescriptorField(field)
			shape, shapeLoud := "", false
			if suppressed && !(isSecret && !quietSecret) {
				shape, shapeLoud = valueShape(value)
			}
			switch {
			case isSecret && !quietSecret:
				add(method, template, VerdictSecretField, displayField(field, secretName), "", true, e)
			case shape != "":
				add(method, template, VerdictPIIValue, "", shape, shapeLoud, e)
			case isSecret && quietSecret:
				// Metadata about a secret (passwordChangedAt,
				// hasPassword, secretQuestion) is inventory,
				// not the secret itself: quiet, never loud.
				add(method, template, VerdictPIIField, displayField(field, secretName), "", false, e)
			case isPII && !meta:
				add(method, template, VerdictPIIField, displayField(field, piiName), "", false, e)
			case isPII && meta:
				// emailVerified / tokenCount describe the
				// field; they are not the personal data.
			default:
				if shape, loud := valueShape(value); shape != "" {
					add(method, template, VerdictPIIValue, "", shape, loud, e)
				}
			}
		})
	}

	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].Shape < out[j].Shape
	})
	return out
}

// walk visits every (field name, string value) pair in a
// parsed JSON value. Array elements carry the field name
// of their parent. Depth and node count are capped so a
// pathological body cannot hang the scan. The callback
// receives field names and values; values are never
// stored by the caller.
func walk(v any, depth int, nodes *int, fn func(field, value string)) {
	if depth > maxWalkDepth || *nodes > maxWalkNodes {
		return
	}
	*nodes++
	switch t := v.(type) {
	case *dupObject:
		walkObject(t, depth, nodes, fn)
	case *jsonx.Object:
		walkObject(dupFromJSONX(t.Keys, t.Values), depth, nodes, fn)
	case jsonx.Object:
		walkObject(dupFromJSONX(t.Keys, t.Values), depth, nodes, fn)
	case []any:
		for _, item := range t {
			if *nodes > maxWalkNodes {
				return
			}
			walk(item, depth+1, nodes, fn)
		}
	case string:
		fn("", t)
		walkEncodedJSON(t, depth, nodes, fn)
	case json.Number:
		// A card serialised as a JSON number under no
		// field name is still a card; other numbers are
		// counts/IDs and stay unjudged.
		if isCardNumber(t.String()) {
			fn("", t.String())
		}
	}
}

func walkField(v any, field string, depth int, nodes *int, fn func(field, value string)) {
	if *nodes > maxWalkNodes {
		return
	}
	*nodes++
	switch t := v.(type) {
	case string:
		fn(field, t)
		walkEncodedJSON(t, depth, nodes, fn)
	case *dupObject, *jsonx.Object, jsonx.Object, []any:
		if field != "" && (fieldMatches(field, secretFields) || fieldMatches(field, piiFields)) {
			// A sensitive field holding a container is
			// still serialised: {"password":{"hash":...}}
			// must not vanish into its inner keys. Emit
			// the field once, then walk the contents
			// under their own names / as bare values so
			// nested shapes still surface. The sentinel
			// value keeps a container distinct from an
			// empty/masked scalar in the callback.
			budget := maxWalkNodes
			if containerHasMaterial(t, depth, &budget) {
				fn(field, "\x00container")
			} else {
				// Empty/masked/null-only container: no
				// material, quiet like an empty scalar
				// (2026-12-28).
				fn(field, "")
			}
			walk(t, depth+1, nodes, fn)
			return
		}
		// Named container: recurse, keeping the field
		// name for the strings inside it.
		walkNamed(t, field, depth+1, nodes, fn)
	case json.Number:
		if isCardNumber(t.String()) {
			fn(field, t.String())
		} else {
			// Sentinel: a numeric secret (otp:123456)
			// is material, unlike null/empty; the
			// digits themselves are never passed on
			// for shape checks (IDs are not phone
			// numbers).
			fn(field, "\x00number")
		}
	default:
		// Non-string scalar: field-name inventory still
		// applies (isAdmin:true, salary:95000).
		fn(field, "")
	}
}

// walkNamed recurses into a container whose values
// belong to the named field.
func walkNamed(v any, field string, depth int, nodes *int, fn func(field, value string)) {
	if depth > maxWalkDepth || *nodes > maxWalkNodes {
		return
	}
	*nodes++
	switch t := v.(type) {
	case *dupObject:
		walkObject(t, depth, nodes, fn)
	case *jsonx.Object:
		walkObject(dupFromJSONX(t.Keys, t.Values), depth, nodes, fn)
	case jsonx.Object:
		walkObject(dupFromJSONX(t.Keys, t.Values), depth, nodes, fn)
	case []any:
		for _, item := range t {
			if *nodes > maxWalkNodes {
				return
			}
			if s, ok := item.(string); ok {
				*nodes++
				fn(field, s)
				walkEncodedJSON(s, depth+1, nodes, fn)
			} else if n, ok := item.(json.Number); ok && isCardNumber(n.String()) {
				*nodes++
				fn(field, n.String())
			} else {
				walk(item, depth+1, nodes, fn)
			}
		}
	}
}

// stripXSSIPrefix removes an anti-hijacking guard prefix
// ()]}', or for(;;); / while(1);) a client strips before
// parsing the JSON behind it (2026-12-29 third pass), a
// JSONP callback wrapper (cb({...});, optionally behind
// the /**/ anti-hijacking comment) whose argument the
// client reads the same way (2026-12-30 wave4), and
// surrounding whitespace. Anything else is returned as-is:
// a call whose argument is not a JSON container, or with
// trailing content after the closing paren, is not a
// wrapper and stays unjudged.
func stripXSSIPrefix(s string) string {
	// A BOM before the JSON is encoding dressing a
	// client strips the same way (2026-12-30 lane AV).
	trimmed := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(s), "\ufeff"))
	for _, prefix := range []string{")]}',", "for(;;);", "while(1);"} {
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(trimmed, "/**/"))
	// Callback name: dotted JS identifiers (app.cb,
	// jQuery3510_123), then '(' opening the argument.
	i := 0
	for i < len(body) && (body[i] == '_' || body[i] == '$' || body[i] == '.' ||
		body[i] >= 'a' && body[i] <= 'z' ||
		body[i] >= 'A' && body[i] <= 'Z' ||
		body[i] >= '0' && body[i] <= '9') {
		i++
	}
	if i == 0 || i >= len(body) || body[i] != '(' ||
		body[0] == '.' || body[i-1] == '.' ||
		body[0] >= '0' && body[0] <= '9' ||
		strings.Contains(body[:i], "..") {
		return trimmed
	}
	rest := strings.TrimSpace(body[i+1:])
	if len(rest) < 2 || rest[0] != '{' && rest[0] != '[' {
		return trimmed
	}
	// The wrapper must close the body: ')' with an
	// optional ';' after it, nothing else.
	end := strings.TrimSpace(strings.TrimSuffix(rest, ";"))
	if !strings.HasSuffix(end, ")") {
		return trimmed
	}
	return strings.TrimSpace(end[:len(end)-1])
}

// walkEncodedJSON walks a JSON object/array serialised
// inside a string value ({"data":"{\"password\":…}"}):
// double-encoded payloads carry the same fields as the
// plain object, so the inner names are judged too. The
// shared depth/node budgets bound nesting, and only a
// value that parses as a container is walked — an ordinary
// string that merely starts with a brace is not.
func walkEncodedJSON(value string, depth int, nodes *int, fn func(field, value string)) {
	trimmed := stripXSSIPrefix(value)
	if len(trimmed) < 2 || len(trimmed) > 1<<20 ||
		(trimmed[0] != '{' && trimmed[0] != '[') {
		return
	}
	parsed, err := parseDupJSON([]byte(trimmed))
	if err != nil {
		return
	}
	walk(parsed, depth+1, nodes, fn)
}

// foldText undoes transport/obfuscation spellings so the
// same data is judged the same way however it was dressed:
// one percent-decoding pass, fullwidth ASCII folded to
// ASCII, zero-width/BOM/soft-hyphen runes dropped, NBSP
// and unicode dashes normalised to space/hyphen.
func foldText(s string) string {
	s = decodeEncodedText(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			// Tag characters spell ASCII invisibly
			// (U+E0040 is a tag @): fold, don't drop.
			b.WriteRune(r - 0xE0000)
			continue
		}
		if isCombiningMark(r) {
			continue
		}
		if folded, ok := foldExtraLetter(r); ok {
			b.WriteRune(folded)
			continue
		}
		if folded, ok := foldExtraDigit(r); ok {
			b.WriteRune(folded)
			continue
		}
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		case r == 0x3000 || r == 0x00A0:
			b.WriteByte(' ')
		case isFormatRune(r):
			// dropped: zero-width, bidi, word-joiner and
			// friends must not hide a name or ride into
			// a report.
		case r >= 0x2010 && r <= 0x2015:
			b.WriteByte('-')
		case r >= 0x0660 && r <= 0x0669:
			b.WriteRune('0' + r - 0x0660)
		case r >= 0x06F0 && r <= 0x06F9:
			b.WriteRune('0' + r - 0x06F0)
		default:
			if folded, ok := homoglyphs[r]; ok {
				b.WriteRune(folded)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// isFormatRune reports Unicode format/bidi characters
// that render invisibly or reorder text: they can hide a
// sensitive name from matching and spoof a report line.
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00AD || r == 0x061C || r == 0x180E || r == 0xFEFF:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x206F:
		return true
	case r >= 0xFE00 && r <= 0xFE0F: // variation selectors
		return true
	case r == 0xE0001 || r >= 0xE0020 && r <= 0xE007F: // tag chars
		return true
	case r == 0x17B4 || r == 0x17B5 || r == 0x115F ||
		r == 0x1160 || r == 0x3164 || r == 0xFFA0:
		return true
	case r >= 0xFFF9 && r <= 0xFFFB:
		return true
	}
	return false
}

// homoglyphs folds Cyrillic/Greek lookalike letters to
// the Latin letter they imitate, so a field name cannot
// hide a sensitive token behind a swapped code point
// (same table as the exposure inventory).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	'α': 'a', 'ε': 'e', 'η': 'n', 'ο': 'o', 'ρ': 'p', 'τ': 't',
	'υ': 'u', 'χ': 'x', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H',
	'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'ɑ': 'a', 'ı': 'i', 'օ': 'o',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (shadow precedent).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

// secretShapeRe matches provider credential shapes in
// lowercased text with no word boundaries, so glued and
// exact-segment spellings both count. It is a redaction
// check only, never a detection pattern: the prefix list
// alone missed AWS/Google/Stripe-webhook/npm/HF/Groq
// shapes riding in as an identity, field name or URL
// segment, which then printed verbatim.
var secretShapeRe = regexp.MustCompile(
	`(?:akia|asia)[0-9a-z]{16}` +
		`|gh[pousr]_[a-z0-9]{36,}` +
		`|github_pat_[a-z0-9_]{22,}` +
		`|(?:glpat|glrt)-[a-z0-9_-]{20,}` +
		`|(?:xox[baprs]|xapp|xoxe)-[a-z0-9-]{10,}` +
		`|(?:[rs]k_live|whsec)_[a-z0-9]{16,}` +
		`|aiza[0-9a-z_-]{35}` +
		`|sk-(?:proj-)?[a-z0-9_-]{20,}` +
		`|gocspx-[a-z0-9_-]{20,}` +
		`|sg\.[a-z0-9_-]{22}\.[a-z0-9_-]{43}` +
		`|npm_[a-z0-9]{36}` +
		`|pypi-[a-z0-9_-]{32,}` +
		`|dop_v1_[a-f0-9]{64}` +
		`|shp(?:at|ca|pa|ss)_[a-f0-9]{32}` +
		`|hf_[a-z0-9]{34,}` +
		`|gsk_[a-z0-9]{40,}`)

// containsSecretShape reports whether a string carries a
// credential shape anywhere: a known prefix glued after
// other text, a provider shape, or a token-shaped field.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(foldText(s))
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	if secretShapeRe.MatchString(lowered) {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// normaliseField lowercases a field name and strips
// separators, so "passwordHash", "password_hash" and
// "password-hash" all normalise to "passwordhash".
func normaliseField(field string) string {
	return strings.Join(splitFieldParts(field), "")
}

// splitFieldParts folds a field name and splits it on any
// non-alphanumeric separator and on camel humps, lowercased:
// "user/password", "api key" and "dbPassword" all split
// into their word parts.
func splitFieldParts(field string) []string {
	parts := []string{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			parts = append(parts, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range foldText(field) {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && cur.Len() > 0 {
			flush()
		}
		cur.WriteRune(r)
	}
	flush()
	return parts
}

// maxSensitiveLen bounds joined-part matching: the longest
// sensitive name ("verificationcode") is 16 chars, so longer
// joins can never match and are never built. This keeps a
// hostile many-part field name linear, not quadratic.
const maxSensitiveLen = 16

// partVariants returns the spellings of one part that may
// carry the sensitive token: itself, digit-suffix stripped
// ("password2"), and singularised ("emails", "apiKeys").
func partVariants(part string) []string {
	trimmed := strings.TrimRight(part, "0123456789")
	variants := []string{part}
	for _, v := range []string{trimmed,
		strings.TrimSuffix(part, "s"),
		strings.TrimSuffix(trimmed, "s"),
		strings.TrimSuffix(trimmed, "es")} {
		if v != "" && v != part {
			variants = append(variants, v)
		}
	}
	return variants
}

// fieldMatchName matches exact names and forms where a
// sensitive token is one split part or a join of adjacent
// parts: user_password, dbPassword, userEmail, apiKeys.
// It returns the canonical sensitive name that matched.
func fieldMatchName(field string, set map[string]bool) (string, bool) {
	parts := splitFieldParts(field)
	for i := range parts {
		joined := ""
		for j := i; j < len(parts); j++ {
			for _, v := range partVariants(parts[j]) {
				if len(joined)+len(v) <= maxSensitiveLen && set[joined+v] {
					return joined + v, true
				}
			}
			if len(joined)+len(parts[j]) > maxSensitiveLen {
				break
			}
			joined += parts[j]
		}
	}
	// Glued lowercase compound (dbpassword): no split
	// part carries the token, the suffix does.
	return gluedSuffixMatch(parts, set)
}

// fieldMatches is fieldMatchName without the canonical name.
func fieldMatches(field string, set map[string]bool) bool {
	_, ok := fieldMatchName(field, set)
	return ok
}

// metadataParts mark a field as describing a sensitive
// field rather than carrying it: passwordChangedAt,
// emailVerified, tokenCount, secretQuestion, passwordLess.
var metadataParts = map[string]bool{
	"changed": true, "verified": true, "count": true,
	"hint": true, "question": true, "policy": true,
	"required": true, "enabled": true, "exists": true,
	"present": true, "length": true, "expires": true,
	"expiry": true, "created": true, "updated": true,
	"less": true, "type": true, "status": true,
	"reset": true, "set": true, "expired": true,
	"revoked": true, "version": true,
}

// metadataField reports whether the field name describes
// a sensitive field (or, with a has- prefix, merely
// asserts one exists: hasPassword).
func metadataField(field string) bool {
	parts := splitFieldParts(field)
	// A reset token is the credential itself, not
	// metadata about one: passwordResetToken must stay
	// loud even though "reset" is a metadata part.
	hasReset, hasToken := false, false
	for _, p := range parts {
		hasReset = hasReset || p == "reset"
		hasToken = hasToken || p == "token"
	}
	if hasReset && hasToken {
		return false
	}
	if len(parts) > 1 && parts[0] == "has" {
		return true
	}
	for _, p := range parts {
		for _, v := range partVariants(p) {
			if metadataParts[v] {
				return true
			}
		}
	}
	return false
}

// secretDescriptorField reports whether a secret-named
// field merely describes the secret by a trailing
// descriptor part: apiKeyId, api_key_prefix, ssnLast4.
// Only applied to secret matches, so nationalId /
// internalId (personal-data fields in their own right)
// are unaffected.
func secretDescriptorField(field string) bool {
	if secretFields[normaliseField(field)] {
		return false // sessionId is the secret name itself
	}
	parts := splitFieldParts(field)
	if len(parts) < 2 {
		return false
	}
	switch parts[len(parts)-1] {
	case "id", "prefix", "suffix", "last4", "lastfour":
		return true
	}
	return false
}

// emptyOrMasked reports whether a secret field's value
// carries no material: empty, null/placeholder-spelled,
// or a mask run (********, ••••, xxxxxxxx), including
// the mask-with-last4 convention (•••• 1234). Sentinel
// values for containers/numbers are not empty or
// masked. A real password that is itself a mask run
// plus four digits is the accepted tradeoff, as the
// pure mask run already was (2026-12-28 second pass).
func emptyOrMasked(value string) bool {
	v := strings.TrimSpace(foldText(value))
	if v == "" {
		return true
	}
	switch strings.ToLower(v) {
	case "null", "none", "redacted", "[redacted]", "<redacted>",
		"n/a", "na", "unknown", "not set", "notset", "unset",
		"hidden", "masked", "-", "--":
		return true
	}
	if len([]rune(v)) < 4 {
		return false // a short value is material, not a mask
	}
	mask, digits := 0, 0
	for _, r := range v {
		switch {
		case strings.ContainsRune("*•·●xX-._ ", r):
			mask++
		case r >= '0' && r <= '9':
			digits++
		default:
			return false
		}
	}
	return mask >= 4 && digits <= 4
}

// safeFieldName reports whether a field name may be shown
// as recorded: short, printable schema characters only,
// no "@", and fewer than 7 digits total, so a value that
// rode in as (part of) a key — an email, card or SSN in
// the key name — is never printed.
func safeFieldName(field string) bool {
	if field == "" || len(field) > 64 {
		return false
	}
	if containsSecretShape(field) {
		return false
	}
	// A long opaque part glued to a schema name
	// (password_<value>) is a value riding in the key,
	// not schema: canonical name only. Ordinary long
	// schema words (confirmation, authentication as a
	// joined part) are the accepted tradeoff.
	parts := splitFieldParts(field)
	for _, part := range parts {
		if len(part) >= 13 && part != "authorization" &&
			part != "socialsecurity" {
			return false
		}
	}
	// A digit-bearing part glued to a schema name
	// (password_hunter2) is a value riding in the key:
	// canonical name only (2026-12-26 wave-7).
	if len(parts) > 1 {
		for _, part := range parts {
			if part == "last4" {
				continue
			}
			hasDigit, allDigit := false, true
			for _, r := range part {
				if r >= '0' && r <= '9' {
					hasDigit = true
				} else {
					allDigit = false
				}
			}
			if hasDigit && !allDigit {
				return false
			}
		}
	}
	digits := 0
	for _, r := range field {
		switch {
		case unicode.IsLetter(r) || r == '_' || r == '-' ||
			r == '.' || r == '/' || r == ':' || r == ' ':
		case unicode.IsDigit(r):
			digits++
		default:
			return false
		}
	}
	return digits < 7
}

// displayField is the field name as recorded (folded and
// trimmed, so padding/fullwidth spellings aggregate with
// the plain spelling) when safe to show, else the
// canonical sensitive name that matched.
func displayField(field, canonical string) string {
	folded := strings.TrimSpace(foldText(field))
	if safeFieldName(folded) {
		return folded
	}
	return canonical
}

// cleanIdentity sanitises an identity label for output:
// padding collapsed (so " alice " aggregates with
// "alice"), control/comma/semicolon injection removed,
// and a label that is itself PII-shaped (an email or a
// long digit run) replaced by a placeholder.
func cleanIdentity(id string) string {
	fields := strings.FieldsFunc(foldText(id), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) ||
			r == ',' || r == ';' || r == '"' || r == '\\'
	})
	cleaned := ""
	if len(fields) > 0 {
		cleaned = fields[0]
	}
	if cleaned == "" {
		return "unknown"
	}
	// Case spellings of one identity aggregate, like the
	// padded spelling already does.
	cleaned = strings.ToLower(cleaned)
	if containsSecretShape(cleaned) {
		return identityPlaceholder(cleaned)
	}
	digits := 0
	for _, r := range cleaned {
		if unicode.IsDigit(r) {
			digits++
		}
		if r == '@' {
			return identityPlaceholder(cleaned)
		}
	}
	if digits >= 7 || len(cleaned) > 64 {
		return identityPlaceholder(cleaned)
	}
	if shape, _ := valueShape(cleaned); shape != "" {
		return identityPlaceholder(cleaned)
	}
	return cleaned
}

// cleanMethod keeps the first method token, uppercased,
// so " get\n" aggregates with "GET" and nothing after a
// control character can ride into the entry.
func cleanMethod(method string) string {
	fields := strings.Fields(foldText(method))
	if len(fields) == 0 {
		return ""
	}
	if containsSecretShape(fields[0]) || len(fields[0]) > 16 {
		return "{redacted}"
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(fields[0]) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// directValueShape classifies a string value by PII shape.
// It returns the shape name and whether the shape is a
// loud one (card/SSN — data that should never appear
// under a generic field name). Email/phone shapes are
// quiet. A value that matches nothing returns ("", false).
// The value is folded first (percent/fullwidth/padding),
// and checksums/ranges are validated so lookalikes with
// invalid IBAN mod-97, unissued SSN ranges or placeholder
// cards stay quiet.
func directValueShape(value string) (string, bool) {
	v := strings.TrimSpace(foldText(value))
	if len(v) > 320 {
		return "", false
	}
	if isEmail(v) {
		return "email", false
	}
	if isSSN(v) {
		return "ssn", true
	}
	if isIBAN(v) {
		return "iban", true
	}
	if isCardNumber(v) {
		return "card", true
	}
	if isPhoneNumber(v) {
		return "phone", false
	}
	return "", false
}

// isEmail is emailRe plus label sanity: no leading,
// trailing or consecutive dots in the local part, and no
// empty or hyphen-edged domain label.
func isEmail(v string) bool {
	if len(v) > 254 || !emailRe.MatchString(v) {
		return false
	}
	local, domain, _ := strings.Cut(v, "@")
	if len(local) > 64 || strings.HasPrefix(local, ".") ||
		strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || strings.HasPrefix(label, "-") ||
			strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// isSSN matches the SSN shape with issued ranges only:
// area 001-665/667-899 (000, 666 and 900+ ITIN range are
// never SSNs), group 01-99, serial 0001-9999.
func isSSN(v string) bool {
	if !ssnRe.MatchString(v) {
		return false
	}
	area, _ := strconv.Atoi(v[0:3])
	group, _ := strconv.Atoi(v[4:6])
	serial, _ := strconv.Atoi(v[7:11])
	return area >= 1 && area != 666 && area < 900 &&
		group >= 1 && serial >= 1
}

// isIBAN matches the IBAN shape (printed space grouping
// allowed) with a valid mod-97 checksum.
func isIBAN(v string) bool {
	// Shape pre-scan (2026-12-23 stress profile): most
	// values are short IDs/titles, and building the
	// compact upper-case copy for each was pure waste.
	// This is a permissive superset of ibanRe — letters
	// and digits in the right places, 15-34 of them once
	// space/dash grouping is removed — so anything it
	// rejects could never match, and the regex below
	// still decides everything it lets through.
	n := 0
	for _, r := range v {
		if r == ' ' || r == '-' {
			continue
		}
		switch {
		case n < 2:
			if !unicode.IsLetter(r) {
				return false
			}
		case n < 4:
			if r < '0' || r > '9' {
				return false
			}
		default:
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
		n++
		if n > 34 {
			return false
		}
	}
	if n < 15 {
		return false
	}
	compact := strings.ToUpper(perfReplacer1.Replace(v))
	if !ibanRe.MatchString(compact) {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	mod := 0
	for _, r := range rearranged {
		if r >= '0' && r <= '9' {
			mod = (mod*10 + int(r-'0')) % 97
		} else {
			n := int(r-'A') + 10
			mod = (mod*10 + n/10) % 97
			mod = (mod*10 + n%10) % 97
		}
	}
	return mod == 1
}

// isCardNumber reports whether value is 13–19 digits
// (space/dash/dot separators allowed) passing the Luhn
// check. Length is bounded before scanning so a huge
// digit string is rejected in O(1), and placeholder
// numbers (leading zero, all same digit) stay quiet.
func isCardNumber(value string) bool {
	if len(value) > 37 { // 19 digits + 18 separators
		return false
	}
	var digits []byte
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= '0' && c <= '9':
			digits = append(digits, c)
		case c == ' ' || c == '-' || c == '.' || c == '\t' || c == '/' || c == '_':
			if len(digits) == 0 {
				return false
			}
		default:
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	if digits[0] == '0' {
		return false
	}
	same := true
	for _, d := range digits[1:] {
		if d != digits[0] {
			same = false
			break
		}
	}
	if same {
		return false
	}
	return luhnValid(string(digits))
}

// luhnValid is the Luhn checksum over a digit string.
func luhnValid(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// isPhoneNumber reports whether value looks like a phone
// number: 10–15 digits, optional leading +, separators
// (including dots) allowed. Short digit strings (IDs,
// counts) and dotted IPv4 addresses do not match.
func isPhoneNumber(value string) bool {
	if !phoneRe.MatchString(value) {
		return false
	}
	if parts := strings.Split(value, "."); len(parts) == 4 {
		ipv4 := true
		for _, p := range parts {
			if p == "" {
				ipv4 = false
			}
			for _, r := range p {
				if r < '0' || r > '9' {
					ipv4 = false
				}
			}
		}
		if ipv4 {
			return false
		}
	}
	digits := 0
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits >= 10 && digits <= 15
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint. A segment carrying
// "@", a control character or a PII shape is redacted
// outright, whatever the central folding rule says.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	// EscapedPath, decoded per segment: an encoded slash
	// is one segment's data, never template structure
	// (headerpolicy parity, 2026-12-28).
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		switch {
		case strings.Contains(seg, "@") || strings.ContainsFunc(seg, unicode.IsControl) ||
			containsSecretShape(seg) || segmentCredentialPair(foldText(seg)):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg) || shortIDSegment(seg) ||
			isIDShaped(foldText(seg)) || shortIDSegment(foldText(seg)):
			segments = append(segments, "{id}")
		default:
			if shape, _ := valueShape(seg); shape != "" {
				segments = append(segments, "{redacted}")
			} else if strings.ContainsAny(seg, `/\`) {
				segments = append(segments, url.PathEscape(seg))
			} else {
				segments = append(segments, models.FoldPathSegment(seg))
			}
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer(" ", "", "-", "")
