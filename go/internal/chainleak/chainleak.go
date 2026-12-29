// Package chainleak is the chained-disclosure inventory over
// recorded traffic: Week 2 day 1 (2026-12-09), from that day's
// research note (hidden_files/research/research-2026-12-09.md).
//
// The BOLA taxonomy built from 84 confirmed bug-bounty reports
// (APIsec Research Labs, 2026) names Chained Disclosure as one
// of the smaller families: the attacker does not guess the
// identifier at all — it is harvested from an earlier response
// (a list, a search result, a shared object) and then used
// against an object the caller does not own. Direct-reference
// tooling that only asks "can B read A's object?" misses the
// provenance question: where did B learn that ID?
//
// This module answers it deterministically over recordings, in
// recording order. An identifier value is "disclosed" to an
// identity when it appears in an id-like field (id / uuid /
// *Id / *_id) of that identity's 2xx response. A later exchange
// "uses" a value when it appears as a path segment, a query
// value, or an id-like field of the request body. A chain is
// recorded when the using identity was never disclosed the
// value in its own earlier responses, but another identity
// was — the ID reached the caller through some channel other
// than its own authorised traffic.
//
// Only strong identifier values are tracked — UUIDs, strings
// of at least 8 characters, and numbers of at least 4 digits —
// so catalogue row numbers and other small shared values do
// not flood the report. Values themselves are never printed;
// entries name the field, the template and the identities.
//
// Verdicts per (source identity, using identity, template,
// field):
//   - chained_disclosure_served: at least one chained use was
//     answered 2xx — the harvested ID worked cross-identity.
//   - chained_disclosure_refused: every chained use was
//     refused (401/403/404) — the check held.
//   - chained_disclosure_inconclusive: neither shape.
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. Public objects disclose their IDs to
// everyone legitimately, and recordings cannot show an
// out-of-band share. The Week 3 replay engine and Week 4
// oracle decide whether the object was actually private.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package chainleak

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe     = regexp.MustCompile(`^[+-]?\d+$`)
	compactUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	dateRe        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([t ].*)?$`)
	ulidRe        = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{26}$`)
	gqlArgRe      = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\[(?:\\.|"(?:\\.|[^"\\])*"|[^\]"])*\]|"(?:\\.|[^"\\])*"|-?[A-Za-z0-9][A-Za-z0-9_.-]{3,})`)
	xmlTagRe      = regexp.MustCompile(`<([A-Za-z_][\w:.-]*)[^>]*>([^<]+)</[A-Za-z_][\w:.-]*>`)
	xmlAttrRe     = regexp.MustCompile(`([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	multipartRe   = regexp.MustCompile(`(?i)content-disposition:\s*form-data;[^\r\n]*?name=(?:"([^"]+)"|'([^']+)'|([^\s;]+))`)
	unicodeEscRe  = regexp.MustCompile(`\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictServed       = "chained_disclosure_served"
	VerdictInconclusive = "chained_disclosure_inconclusive"
	VerdictRefused      = "chained_disclosure_refused"
)

// placeholderValue reports whether a value is a shared
// sentinel rather than an identifier: nil/all-same UUIDs,
// repeated or sequential runs, common sentinel words and
// ISO dates are disclosed to everyone and must stay quiet
// (wave 48).
func placeholderValue(v string) bool {
	lower := strings.ToLower(strings.TrimSpace(v))
	switch lower {
	case "undefined", "null", "none", "nil", "true", "false",
		"anonymous", "guest", "unknown", "missing", "deleted",
		"default", "password", "changeme", "notset", "not-set",
		"not_set", "n/a", "example", "sample", "placeholder",
		"redacted":
		return true
	}
	if dateRe.MatchString(lower) {
		return true
	}
	// A punctuation-only value ("--------", "........")
	// carries no identifier at all (wave38).
	if len(lower) >= 8 {
		hasAlnum := false
		for _, r := range lower {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasAlnum = true
				break
			}
		}
		if !hasAlnum {
			return true
		}
	}
	stripped := perfReplacer1.Replace(lower)
	if len(stripped) < 8 {
		return false
	}
	// A short pattern repeated to length ("abababab",
	// "12121212") is a sentinel spelling, not a
	// distinctive ID (wave38).
	for period := 1; period*2 <= len(stripped); period++ {
		if len(stripped)%period != 0 {
			continue
		}
		repeated := true
		for i := period; i < len(stripped); i++ {
			if stripped[i] != stripped[i%period] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	ascending, descending := true, true
	for i := 1; i < len(stripped); i++ {
		if stripped[i] != stripped[i-1]+1 {
			ascending = false
		}
		if stripped[i] != stripped[i-1]-1 {
			descending = false
		}
	}
	return ascending || descending
}

// decodeGlobalID unwraps a Relay-style GraphQL global ID,
// base64("Type:value"), in either alphabet with or without
// padding. Only a canonical encoding whose decoded form is
// a type name, a colon and a non-empty value qualifies, so
// an ordinary opaque ID is never reinterpreted.
func decodeGlobalID(v string) (string, bool) {
	if len(v) < 8 || len(v) > 8192 || strings.ContainsAny(v, " \t\r\n") {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(v)
		if err != nil || enc.EncodeToString(decoded) != v {
			continue
		}
		s := string(decoded)
		if !utf8.ValidString(s) {
			continue
		}
		typeName, inner, found := strings.Cut(s, ":")
		if !found || typeName == "" {
			continue
		}
		validType := true
		for i, r := range typeName {
			if !(unicode.IsLetter(r) || r == '_' || r == '-' || (i > 0 && unicode.IsDigit(r))) {
				validType = false
				break
			}
		}
		inner = strings.TrimSpace(inner)
		if validType && inner != "" {
			return inner, true
		}
	}
	return "", false
}

// unwrapIDSpelling strips structural spellings of the same
// identifier: surrounding wrappers, an urn:uuid: prefix and
// GraphQL global-ID encoding. The strength gate and the
// canonical form both judge the unwrapped value, so a
// global ID wrapping a weak or placeholder value stays
// quiet and a braced UUID matches its bare spelling.
func unwrapIDSpelling(v string) string {
	// Fullwidth/confusable spellings and zero-width splices
	// of one identifier are the same identifier (wave9).
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		return foldLookalikeRune(r)
	}, v)
	for i := 0; i < 4; i++ {
		v = strings.TrimSpace(v)
		if len(v) >= 2 {
			pairs := map[byte]byte{'[': ']', '{': '}', '(': ')', '<': '>', '"': '"', '\'': '\''}
			if close, ok := pairs[v[0]]; ok && v[len(v)-1] == close {
				v = v[1 : len(v)-1]
				continue
			}
		}
		if strings.HasPrefix(strings.ToLower(v), "urn:uuid:") {
			v = v[len("urn:uuid:"):]
			continue
		}
		if inner, ok := decodeGlobalID(v); ok {
			v = inner
			continue
		}
		break
	}
	return strings.TrimSpace(v)
}

// strongValue reports whether an identifier value is distinctive
// enough to track: a UUID, a 24-hex ObjectId, a string of at
// least 8 characters, or a number of at least 4 digits.
// Placeholder/sentinel shapes never qualify.
var floatIDRe = regexp.MustCompile(`^[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?$`)

// integralFloatID canonicalises an integral float spelling
// of a numeric ID ("123456.0", "1.23456e5") to the integer
// it names, mirroring scalarString's JSON-number rule for
// the string spelling. At least four mantissa digits are
// required, so a short token ("1e5", "42.0") never becomes
// a tracked identifier through the exponent, and length /
// exponent are capped like scalarString.
func integralFloatID(v string) (string, bool) {
	if !strings.ContainsAny(v, ".eE") || len(v) > 40 ||
		!floatIDRe.MatchString(v) {
		return "", false
	}
	mantissa := v
	if i := strings.IndexAny(v, "eE"); i >= 0 {
		if exp := strings.TrimLeft(v[i+1:], "+-"); len(exp) > 2 {
			return "", false
		}
		mantissa = v[:i]
	}
	digits := 0
	for _, r := range mantissa {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if digits < 4 {
		return "", false
	}
	rat, ok := new(big.Rat).SetString(v)
	if !ok || !rat.IsInt() {
		return "", false
	}
	return rat.Num().String(), true
}

func strongValue(v string) bool {
	v = unwrapIDSpelling(v)
	// No identifier is kilobytes long; an over-long value
	// is a blob, and tracking it would copy it through
	// every map key and encoding check (wave38).
	if len(v) > 2048 {
		return false
	}
	if placeholderValue(v) {
		return false
	}
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) || compactUUIDRe.MatchString(v) {
		return true
	}
	if numericRe.MatchString(v) {
		return len(strings.TrimLeft(v, "+-")) >= 4
	}
	if integer, ok := integralFloatID(v); ok {
		return len(strings.TrimLeft(integer, "-")) >= 4
	}
	// Runes, not bytes: a 4-rune multibyte word is not an
	// 8-character identifier (wave9).
	return utf8.RuneCountInString(v) >= 8
}

// canonicalValue folds spelling variants of the same
// identifier: surrounding padding, hex-ID case (UUID and
// ObjectId are case-insensitive) and numeric leading zeros.
// Opaque IDs stay case-sensitive — folding those would
// manufacture chains between distinct values.
func canonicalValue(v string) string {
	v = unwrapIDSpelling(v)
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return strings.ToLower(v)
	}
	if ulidRe.MatchString(v) {
		// ULIDs are case-insensitive Crockford base32.
		return strings.ToUpper(v)
	}
	if compactUUIDRe.MatchString(v) {
		lower := strings.ToLower(v)
		return lower[:8] + "-" + lower[8:12] + "-" + lower[12:16] + "-" + lower[16:20] + "-" + lower[20:]
	}
	if integer, ok := integralFloatID(v); ok {
		return integer
	}
	if numericRe.MatchString(v) {
		sign := ""
		digits := strings.TrimPrefix(v, "+")
		if strings.HasPrefix(digits, "-") {
			sign, digits = "-", digits[1:]
		}
		digits = strings.TrimLeft(digits, "0")
		if digits == "" {
			return "0"
		}
		return sign + digits
	}
	return v
}

// confusableLatin maps Cyrillic/Greek letters that render
// as Latin letters to the letter they imitate, so an
// obfuscated field name or identity label cannot hide
// behind a swapped code point.
var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
}

func foldLookalikeRune(r rune) rune {
	// Non-Latin decimal digit blocks render as the digit
	// they name, like the fullwidth forms (wave38).
	for _, zero := range []rune{0x0660, 0x06f0, 0x0966, 0x09e6, 0x0e50} {
		if r >= zero && r <= zero+9 {
			return '0' + (r - zero)
		}
	}
	switch {
	case r >= 0xff01 && r <= 0xff5e: // fullwidth ASCII
		return r - 0xfee0
	case r == 0x3000: // ideographic space
		return ' '
	default:
		if mapped, ok := confusableLatin[r]; ok {
			return mapped
		}
		// Math/circled/small-cap/combining spellings are
		// the same identity/field (2026-12-26).
		return foldExtraLetter(r)
	}
}

// cleanFieldName drops control/format characters and
// padding from a recorded field name so an obfuscated
// spelling (" user_id ", zero-width joins, fullwidth or
// confusable letters) is judged — and rendered — as the
// name it spells, never as raw bytes.
func cleanFieldName(field string) string {
	field = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		return foldLookalikeRune(r)
	}, field)
	return strings.TrimSpace(field)
}

// hasCamelSuffix reports whether field ends in suffix at
// a real camelCase boundary: the rune before the suffix
// is a lowercase letter or a digit (userID, vehicleUUID).
// An all-caps English word (VALID, ANDROID, FLUID) has an
// uppercase rune there and is not an identifier field.
func hasCamelSuffix(field, suffix string) bool {
	if len(field) <= len(suffix) || !strings.HasSuffix(field, suffix) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(field[:len(field)-len(suffix)])
	return unicode.IsLower(before) || unicode.IsDigit(before)
}

func isIDLike(field string) bool {
	// "valid", "hybrid", "android", "grid", "paid" end in
	// "id" but are not identifier fields. Require a real
	// boundary: exact id/uuid (incl. $id/@id), a separator
	// before id (order_id, order-id, user.id), or a
	// camelCase hump (orderId).
	field = cleanFieldName(field)
	lower := strings.ToLower(field)
	switch lower {
	case "id", "uuid", "guid", "uid", "$id", "@id", "$oid", "$uuid":
		return true
	}
	for _, suffix := range []string{
		"_id", "-id", ".id", "_uuid", "-uuid", ".uuid",
		"_guid", "-guid", ".guid", "_uid", "-uid", ".uid",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, suffix := range []string{"Id", "ID", "Uuid", "UUID", "Guid", "GUID", "Uid", "UID"} {
		if hasCamelSuffix(field, suffix) {
			return true
		}
	}
	return false
}

// isPluralIDLike matches ids/uuids spellings. It only ever
// applies to array values (see idFields), so the scalar
// isIDLike pin for "ids"/"uuids" stands.
func isPluralIDLike(field string) bool {
	field = cleanFieldName(field)
	lower := strings.ToLower(field)
	switch lower {
	case "ids", "uuids", "guids", "uids":
		return true
	}
	for _, suffix := range []string{
		"_ids", "-ids", ".ids", "_uuids", "-uuids", ".uuids",
		"_guids", "-guids", ".guids", "_uids", "-uids", ".uids",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	for _, suffix := range []string{"Ids", "IDs", "Uuids", "UUIDs", "Guids", "GUIDs", "Uids", "UIDs"} {
		if hasCamelSuffix(field, suffix) {
			return true
		}
	}
	return false
}

// fieldKey folds spelling variants of one identifier
// field (order_id / orderId / order-ids) to one namespace
// key, so provenance can tell an order_id disclosure from
// a user_id use of the same bare number (review
// 2026-12-28c).
func fieldKey(field string) string {
	f := strings.TrimLeft(strings.ToLower(cleanFieldName(field)), "$@")
	f = strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' {
			return -1
		}
		return r
	}, f)
	for _, pair := range [][2]string{
		{"uuids", "uuid"}, {"guids", "guid"},
		{"uids", "uid"}, {"ids", "id"},
	} {
		if strings.HasSuffix(f, pair[0]) {
			return f[:len(f)-len(pair[0])] + pair[1]
		}
	}
	return f
}

// genericField reports a namespace-free id field name
// (id, uuid, $oid): it names no resource, so it matches
// a disclosure or use in any specific namespace.
func genericField(field string) bool {
	switch fieldKey(field) {
	case "id", "uuid", "guid", "uid", "oid":
		return true
	}
	return false
}

// idSuffix renders the id-shaped tail kept when a field
// name folds, so the report still says what kind of field
// it was without printing the name itself.
func idSuffix(field string) string {
	lower := strings.ToLower(field)
	for _, suffix := range []string{"_uuids", "_uuid", "_ids", "_id", "-uuid", "-id", ".uuid", ".id"} {
		if strings.HasSuffix(lower, suffix) {
			return suffix
		}
	}
	return ""
}

// alnumLower keeps only lowercase ASCII letters and
// digits, so separator and case variants of one value
// compare equal for leakage checks.
func alnumLower(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// containsValueVariant reports whether text carries the
// identifier value in any recoverable spelling: exact,
// case-folded, percent-encoded, separator-swapped,
// leading-zero, wrapped, urn:/global-ID encoded, or as a
// structural candidate part. Rendering checks use it so a
// variant spelling cannot print what the exact spelling
// would have folded.
func containsValueVariant(text, value string) bool {
	if text == "" || value == "" {
		return false
	}
	variants := []string{text}
	// Percent-decoding repeats: a double-encoded spelling
	// is as recoverable as a single-encoded one (wave38).
	decoded := text
	for i := 0; i < 3; i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil || next == decoded {
			break
		}
		decoded = next
		variants = append(variants, decoded)
	}
	if unescaped := html.UnescapeString(text); unescaped != text {
		variants = append(variants, unescaped)
	}
	// \uXXXX / \xXX escape spellings decode the same way.
	if strings.Contains(text, `\`) {
		if unescaped := unicodeEscRe.ReplaceAllStringFunc(text, func(m string) string {
			sub := unicodeEscRe.FindStringSubmatch(m)
			digits := sub[1]
			if digits == "" {
				digits = sub[2]
			}
			if n, err := strconv.ParseInt(digits, 16, 32); err == nil {
				return string(rune(n))
			}
			return m
		}); unescaped != text {
			variants = append(variants, unescaped)
		}
	}
	// Hex/base64 encodings of the value are recoverable
	// spellings too: a label or field carrying one must
	// not print it (wave9). Separators spliced into the
	// encoding ("31 32 33…", a base64 split over lines)
	// do not change that, so the comparison runs on the
	// separator-stripped text as well (wave38).
	compactText := alnumLower(text)
	if strings.Contains(compactText, hex.EncodeToString([]byte(value))) {
		return true
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if encoded := enc.EncodeToString([]byte(value)); len(encoded) >= 8 &&
			(strings.Contains(text, encoded) ||
				strings.Contains(compactText, alnumLower(encoded))) {
			return true
		}
	}
	valueAlnum := alnumLower(value)
	for _, variant := range variants {
		if strings.Contains(strings.ToLower(variant), strings.ToLower(value)) {
			return true
		}
		if len(valueAlnum) >= 4 && strings.Contains(alnumLower(variant), valueAlnum) {
			return true
		}
		for _, candidate := range candidateValues(variant) {
			if canonicalValue(candidate) == value {
				return true
			}
		}
	}
	return false
}

// sanitizeField renders a disclosure field name for the
// inventory: control/format characters drop out, a
// secret-shaped or over-long name (a token used as a JSON
// key) folds, and a name embedding the disclosed value
// itself never prints it.
func sanitizeField(field, value string) string {
	field = cleanFieldName(field)
	if containsValueVariant(field, value) {
		return "{redacted}" + idSuffix(field)
	}
	if len(field) > 64 {
		return "{redacted}" + idSuffix(field)
	}
	if folded := models.FoldPathSegment(field); folded != field {
		return folded
	}
	// A token-shaped prefix glued to an id suffix folds too.
	if suffix := idSuffix(field); suffix != "" {
		prefix := field[:len(field)-len(suffix)]
		if models.IsTokenPathSegment(prefix) || models.FoldPathSegment(prefix) != prefix {
			return "{redacted}" + suffix
		}
	}
	return field
}

// secretShapedField reports one label field carrying
// credential material or an email address.
func secretShapedField(field string) bool {
	lower := strings.ToLower(field)
	for _, prefix := range []string{
		"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "akia", "asia", "aiza",
		"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "sk_live", "rk_live",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
		return true
	}
	if reviewCredentialPair(field) || strings.ContainsAny(field, ",;") {
		return true
	}
	return false
}

// normalizeLabel folds identity padding: control/format
// characters and whitespace runs cannot split aggregation
// or inject Detail lines, an over-long or token/email-
// shaped label folds, and an empty label renders as
// "(unlabeled)" so every entry names its identities.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return foldLookalikeRune(r)
	}, label)
	label = strings.Join(strings.Fields(label), " ")
	if label == "" {
		return "(unlabeled)"
	}
	if models.FoldPathSegment(label) != label {
		return "{redacted}"
	}
	// A secret-shaped or email-shaped field inside a
	// multi-word label ("bob alice@example.test") is not
	// route structure either; the whole-label fold above
	// misses it behind the space (wave38).
	for _, field := range strings.Fields(label) {
		if models.FoldPathSegment(field) != field || secretShapedField(field) {
			return "{redacted}"
		}
	}
	if runes := []rune(label); len(runes) > 64 {
		return string(runes[:64]) + "…"
	}
	return label
}

// identityKey is the provenance key for an identity
// label: the full cleaned label, lookalike-folded and
// case-folded. Display folding (truncation, redaction)
// never feeds this key, so distinct long or token-shaped
// labels stay distinct identities while case/fullwidth
// spellings of one label stay one identity.
func identityKey(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return foldLookalikeRune(r)
	}, label)
	label = strings.Join(strings.Fields(label), " ")
	if label == "" {
		return "(unlabeled)"
	}
	return strings.ToLower(label)
}

// cleanDisplay is Detail's last line of defence for an
// Entry built outside Analyze: single-line, valid UTF-8,
// bounded.
func cleanDisplay(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

// collectIDValues appends the strong scalars held directly
// by an id-like field, including inside (nested) arrays:
// {"ids":[123456]} discloses just as {"id":123456} does.
func collectIDValues(v any, field string, out map[string][]string) {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			collectIDValues(item, field, out)
		}
	case *jsonx.Object:
		// Value wrappers: {"order_id":{"value":123456}}
		// and extended-JSON number wrappers carry the
		// identifier under a fixed key. ($oid/$uuid are
		// id-like fields themselves and are collected by
		// the idFields recursion.)
		for _, k := range t.Keys {
			switch strings.ToLower(cleanFieldName(k)) {
			case "value", "$numberlong", "$numberint":
				collectIDValues(t.Values[k], field, out)
			}
		}
	default:
		if s, ok := scalarString(v); ok && strongValue(s) {
			out[field] = append(out[field], canonicalValue(s))
		}
	}
}

// idFields walks a parsed JSON value and returns field -> values
// for every id-like field holding a strong scalar. Plural
// ids/uuids spellings count only when array-valued, so a
// scalar under "ids" stays quiet (existing pin).
func idFields(v any, out map[string][]string) {
	switch t := v.(type) {
	case *jsonx.Object:
		for _, k := range t.Keys {
			val := t.Values[k]
			field := cleanFieldName(k)
			// GraphQL inline argument literals:
			// {"query":"{ order(id: 123456) }"} uses the
			// value just as a variables object does (wave9).
			if lower := strings.ToLower(field); lower == "query" || lower == "mutation" {
				if query, ok := val.(string); ok {
					for _, loc := range gqlArgRe.FindAllStringSubmatchIndex(query, 256) {
						// A $field: Type variable definition
						// names a type, not a value.
						if loc[0] > 0 && query[loc[0]-1] == '$' {
							continue
						}
						m := []string{query[loc[0]:loc[1]], query[loc[2]:loc[3]], query[loc[4]:loc[5]]}
						// List arguments use each element,
						// and a plural field counts exactly
						// when list-valued, mirroring the
						// JSON scalar-plural pin; negative
						// numeric IDs are IDs too (wave38).
						raw, isList := m[2], strings.HasPrefix(m[2], "[")
						if !isIDLike(m[1]) && !(isList && isPluralIDLike(m[1])) {
							continue
						}
						for _, token := range gqlArgTokens(raw) {
							if strongValue(token) {
								name := cleanFieldName(m[1])
								out[name] = append(out[name], canonicalValue(token))
							}
						}
					}
				}
			}
			if isIDLike(field) {
				collectIDValues(val, field, out)
			} else if _, isArray := val.([]any); isArray && isPluralIDLike(field) {
				collectIDValues(val, field, out)
			}
			idFields(val, out)
		}
	case []any:
		for _, item := range t {
			idFields(item, out)
		}
	}
}

// gqlArgTokens splits a GraphQL argument literal into
// its values: a list's elements or the scalar itself.
// Quoted strings are unescaped (\uXXXX, \/, \" …) and
// keep their full charset — an opaque base64-shaped ID
// ("abc+def/ghi=") is one value, not fragments.
func gqlArgTokens(raw string) []string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "[") {
		return []string{gqlUnquote(raw)}
	}
	var tokens []string
	inner := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	for i := 0; i < len(inner); {
		for i < len(inner) && (inner[i] == ',' || inner[i] == ' ' ||
			inner[i] == '\t' || inner[i] == '\n' || inner[i] == '\r') {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] == '"' {
			j := i + 1
			for j < len(inner) {
				if inner[j] == '\\' {
					j += 2
					continue
				}
				if inner[j] == '"' {
					j++
					break
				}
				j++
			}
			if j > len(inner) {
				j = len(inner)
			}
			tokens = append(tokens, gqlUnquote(inner[i:j]))
			i = j
			continue
		}
		j := i
		for j < len(inner) && !strings.ContainsRune(", \t\n\r", rune(inner[j])) {
			j++
		}
		tokens = append(tokens, inner[i:j])
		i = j
	}
	return tokens
}

func gqlUnquote(token string) string {
	token = strings.TrimSpace(token)
	if len(token) < 2 || token[0] != '"' || token[len(token)-1] != '"' {
		return strings.Trim(token, `"'`)
	}
	// GraphQL allows \/ where Go string literals do not.
	if unquoted, err := strconv.Unquote(
		strings.ReplaceAll(token, `\/`, "/")); err == nil {
		return unquoted
	}
	return unicodeEscRe.ReplaceAllStringFunc(token[1:len(token)-1],
		func(m string) string {
			sub := unicodeEscRe.FindStringSubmatch(m)
			digits := sub[1]
			if digits == "" {
				digits = sub[2]
			}
			if n, err := strconv.ParseInt(digits, 16, 32); err == nil {
				return string(rune(n))
			}
			return m
		})
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, ".eE") {
			// Integral float spellings (123456.0, 1.23456e5)
			// are the same numeric ID; non-integral values
			// are measurements, not identifiers. Length and
			// exponent are capped so a hostile exponent
			// cannot force a huge integer (wave9).
			if len(s) > 40 {
				return "", false
			}
			if i := strings.IndexAny(s, "eE"); i >= 0 {
				exp := strings.TrimLeft(s[i+1:], "+-")
				if len(exp) > 2 {
					return "", false
				}
			}
			rat, ok := new(big.Rat).SetString(s)
			if !ok || !rat.IsInt() {
				return "", false
			}
			return rat.Num().String(), true
		}
		return s, true
	}
	return "", false
}

// parseFormBody extracts id-like fields from a
// form-encoded body. Plural fields count only with an
// explicit array key (order_ids[]=), mirroring the JSON
// scalar-plural pin. Values expand through
// candidateValues so comma lists disclose each element.
func parseFormBody(body string) (map[string][]string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" || strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[") || !strings.Contains(trimmed, "=") {
		return nil, false
	}
	form, _ := url.ParseQuery(trimmed)
	// Some stacks separate form pairs with semicolons;
	// ParseQuery drops those pairs, so merge the
	// semicolon spelling as well (wave38).
	if strings.Contains(trimmed, ";") {
		if alt, _ := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&")); len(alt) > 0 {
			if form == nil {
				form = url.Values{}
			}
			for key, vals := range alt {
				form[key] = append(form[key], vals...)
			}
		}
	}
	if len(form) == 0 {
		return nil, false
	}
	out := map[string][]string{}
	for key, vals := range form {
		field, array := formField(key)
		if !isIDLike(field) && !(array && isPluralIDLike(field)) {
			continue
		}
		for _, raw := range vals {
			for _, candidate := range candidateValues(raw) {
				if strongValue(candidate) {
					out[field] = append(out[field], canonicalValue(candidate))
				}
			}
		}
	}
	return out, true
}

// formField extracts the id-shaped field from a form key,
// including Rails-style nesting (order[order_id],
// order[order_ids][]) (wave9).
func formField(key string) (string, bool) {
	array := strings.HasSuffix(key, "[]")
	key = strings.TrimSuffix(key, "[]")
	if open := strings.LastIndex(key, "["); open >= 0 && strings.HasSuffix(key, "]") {
		key = key[open+1 : len(key)-1]
	}
	return cleanFieldName(key), array
}

func addFieldValue(out map[string][]string, field, raw string, array bool) {
	if !isIDLike(field) && !(array && isPluralIDLike(field)) {
		return
	}
	for _, candidate := range candidateValues(raw) {
		if strongValue(candidate) {
			out[field] = append(out[field], canonicalValue(candidate))
		}
	}
}

// stripXMLNonContent removes XML comments and processing
// instructions (unterminated ones to end of body) and
// unwraps CDATA sections to their verbatim text, in one
// linear scan so a comment-like spelling inside CDATA
// stays text and CDATA-like spelling inside a comment
// stays discarded.
func stripXMLNonContent(s string) string {
	if !strings.Contains(s, "<!") && !strings.Contains(s, "<?") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		next, kind := -1, ""
		for _, marker := range []string{"<!--", "<?", "<![CDATA["} {
			if i := strings.Index(s, marker); i >= 0 && (next < 0 || i < next) {
				next, kind = i, marker
			}
		}
		if next < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:next])
		rest := s[next+len(kind):]
		switch kind {
		case "<!--":
			end := strings.Index(rest, "-->")
			if end < 0 {
				return b.String()
			}
			s = rest[end+3:]
		case "<?":
			end := strings.Index(rest, "?>")
			if end < 0 {
				return b.String()
			}
			s = rest[end+2:]
		default: // CDATA: verbatim text
			end := strings.Index(rest, "]]>")
			if end < 0 {
				b.WriteString(rest)
				return b.String()
			}
			b.WriteString(rest[:end])
			s = rest[end+3:]
		}
		b.WriteByte(' ')
	}
	return b.String()
}

// parseXMLBody extracts id-like element text and attribute
// values from an XML/SOAP body (wave9). Repeated plural
// elements are a list, so plural spellings count here.
func parseXMLBody(body string) (map[string][]string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		return nil, false
	}
	// CDATA sections carry the element text verbatim;
	// comments and processing instructions are discarded
	// by a parser, so markup inside them neither
	// discloses nor uses a value (2026-12-29).
	trimmed = stripXMLNonContent(trimmed)
	out := map[string][]string{}
	fieldOf := func(name string) string {
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[i+1:]
		}
		return cleanFieldName(name)
	}
	for _, m := range xmlTagRe.FindAllStringSubmatch(trimmed, 4096) {
		addFieldValue(out, fieldOf(m[1]), html.UnescapeString(strings.TrimSpace(m[2])), true)
	}
	for _, m := range xmlAttrRe.FindAllStringSubmatch(trimmed, 4096) {
		value := m[2]
		if value == "" {
			value = m[3]
		}
		addFieldValue(out, fieldOf(m[1]), html.UnescapeString(value), true)
	}
	return out, true
}

// parseMultipartBody extracts id-like form-data fields
// from a multipart body (wave9).
func parseMultipartBody(body string) (map[string][]string, bool) {
	if !strings.HasPrefix(strings.TrimSpace(body), "--") {
		return nil, false
	}
	locs := multipartRe.FindAllStringSubmatchIndex(body, 1024)
	if len(locs) == 0 {
		return nil, false
	}
	out := map[string][]string{}
	for _, loc := range locs {
		// name="…", name='…' and name=token spellings.
		name := ""
		for _, pair := range [][2]int{{loc[2], loc[3]}, {loc[4], loc[5]}, {loc[6], loc[7]}} {
			if pair[0] >= 0 {
				name = body[pair[0]:pair[1]]
				break
			}
		}
		field, array := formField(name)
		rest := body[loc[1]:]
		sep := strings.Index(rest, "\r\n\r\n")
		sepLen := 4
		if sep < 0 {
			sep, sepLen = strings.Index(rest, "\n\n"), 2
		}
		if sep < 0 {
			continue
		}
		value := rest[sep+sepLen:]
		if end := strings.Index(value, "\r\n--"); end >= 0 {
			value = value[:end]
		} else if end := strings.Index(value, "\n--"); end >= 0 {
			value = value[:end]
		}
		addFieldValue(out, field, strings.TrimSpace(value), array)
	}
	return out, true
}

func parseBody(body string) (map[string][]string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return nil, false
	}
	if v, err := jsonx.Parse([]byte(trimmed)); err == nil {
		out := map[string][]string{}
		idFields(v, out)
		return out, true
	}
	// JSONP callback wrapper: callback({…}); (wave38).
	if open := strings.Index(trimmed, "("); open > 0 && strings.HasSuffix(strings.TrimSuffix(trimmed, ";"), ")") &&
		!strings.ContainsAny(trimmed[:open], "= \t") {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(trimmed, ";"), ")")[open+1:])
		if !strings.HasPrefix(inner, "{") && !strings.HasPrefix(inner, "[") {
			inner = ""
		}
		if v, err := jsonx.Parse([]byte(strings.TrimSpace(inner))); err == nil {
			out := map[string][]string{}
			idFields(v, out)
			return out, true
		}
	}
	// NDJSON: one JSON document per line (wave38).
	if strings.Contains(trimmed, "\n") {
		out := map[string][]string{}
		parsed := 0
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if parsed >= 256 || (!strings.HasPrefix(line, "{") && !strings.HasPrefix(line, "[")) {
				continue
			}
			if v, err := jsonx.Parse([]byte(line)); err == nil {
				idFields(v, out)
				parsed++
			}
		}
		if parsed > 0 {
			return out, true
		}
	}
	if out, ok := parseXMLBody(body); ok {
		return out, true
	}
	if out, ok := parseMultipartBody(body); ok {
		return out, true
	}
	return parseFormBody(body)
}

// opaqueIDSegment reports whether a segment looks like an
// opaque identifier (at least 8 chars, letters and digits
// mixed, no separators) rather than a route word — crAPI
// community post IDs have this shape, and printing one would
// leak the very value this inventory never lists.
func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r == '-' || r == '_' || r == '.':
			// Separator-bearing IDs (wallet-abcdef-123)
			// are still identifier values; a route word
			// with separators but no digit stays a word.
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func idShapedSegment(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) ||
		numericRe.MatchString(seg) || opaqueIDSegment(seg)
}

// foldSegment renders one path segment for a template. A
// segment carrying the disclosed value — whole, embedded
// or as a structural part — folds to {id} whatever its
// shape: a letters-only ID has no digit for the opaque
// rule, and printing it would leak the very value this
// inventory never lists (wave 48).
func foldSegment(seg, value string) string {
	if containsValueVariant(seg, value) {
		return "{id}"
	}
	for _, candidate := range candidateValues(seg) {
		if value != "" && canonicalValue(candidate) == value {
			return "{id}"
		}
	}
	if models.IsTokenPathSegment(seg) {
		return "{redacted}"
	}
	if idShapedSegment(seg) || net.ParseIP(seg) != nil ||
		reviewIDSuffixSegment(seg) {
		return "{id}"
	}
	if len(seg) > 64 || !utf8.ValidString(seg) {
		return "{redacted}"
	}
	for _, r := range seg {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || r == '\\' {
			return "{redacted}"
		}
	}
	// Embedded name=value / name:value / matrix segments:
	// the value half is not route structure. A matrix head
	// that is itself ID-shaped stays {id}.
	if head, _, found := strings.Cut(seg, ";"); found {
		if idShapedSegment(head) {
			return "{id}"
		}
		return "{redacted}"
	}
	if strings.ContainsAny(seg, "=:") {
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '=' || r == ':'
		}) {
			if strongValue(part) {
				return "{redacted}"
			}
		}
	}
	return models.FoldPathSegment(seg)
}

// templateOf collapses ID-shaped path segments to {id}
// and token-shaped segments to {redacted} (wave 9). An
// unparseable URL templates to "/" — never verbatim.
func templateOf(rawURL string) string {
	return templateOfValue(rawURL, "")
}

func templateOfValue(rawURL, value string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		parts = append(parts, foldSegment(seg, value))
	}
	return "/" + strings.Join(parts, "/")
}

var knownExtensions = map[string]bool{
	"json": true, "xml": true, "html": true, "htm": true,
	"pdf": true, "csv": true, "txt": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true,
	"zip": true, "md": true, "ics": true,
}

// candidateValues expands one raw path/query token into
// the identifier values it may carry: the token itself,
// structural parts (comma lists, matrix ;params,
// name=value / name:value halves) and a known-extension
// stem (123456.json). Hyphen/underscore are not split —
// they are part of opaque IDs, and splitting them would
// manufacture matches against unrelated namespaces.
func candidateValues(raw string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		v = strings.Trim(strings.TrimSpace(v), "[]{}()<>\"'`")
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(raw)
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '/' || r == '\\' ||
			r == '|' || r == '&' || r == '.'
	}) {
		add(part)
	}
	// name=value / name:value, nested (urn:order:123456,
	// a=b=123456): every value-side suffix may carry the
	// identifier; a name half is a parameter name and must
	// not match a disclosed word. An ID-shaped head
	// (123456:foo) still counts (wave9).
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '/' || r == '\\' ||
			r == '|' || r == '&'
	}) {
		// Bound the suffix expansion: a part spliced with
		// thousands of separators would otherwise copy a
		// suffix per separator (quadratic). The first and
		// last few nestings are the ones that can carry
		// the identifier (wave38).
		seps := []int{}
		for i := 0; i < len(part); i++ {
			if part[i] == '=' || part[i] == ':' {
				seps = append(seps, i)
			}
		}
		if len(seps) > 16 {
			seps = append(seps[:8], seps[len(seps)-8:]...)
		}
		for _, i := range seps {
			if i > 0 {
				if head := part[:i]; idShapedSegment(head) {
					add(head)
				}
			}
			add(part[i+1:])
			for _, sub := range strings.FieldsFunc(part[i+1:], func(r rune) bool {
				return r == '.' || r == '|' || r == '&'
			}) {
				add(sub)
			}
		}
	}
	for _, v := range append([]string{}, out...) {
		if stem, ext, found := strings.Cut(v, "."); found && knownExtensions[strings.ToLower(ext)] {
			add(stem)
		}
		if i := strings.LastIndex(v, "."); i > 0 && knownExtensions[strings.ToLower(v[i+1:])] {
			add(v[:i])
		}
	}
	return out
}

// usedValues returns the strong identifier values an exchange
// sends: path segments, query keys/values and id-like
// request-body fields — JSON or form-encoded. Each value
// maps to every field it was sent under ("" for a
// field-less path/query use, the field name for body and
// id-like query keys), so a use in one namespace cannot
// chain to a disclosure in another (review 2026-12-28c).
// Values are canonicalised so spelling variants match
// disclosures.
func usedValues(ex models.Exchange) map[string][]string {
	used := map[string][]string{} // value -> fields
	addField := func(value, field string) {
		for _, kept := range used[value] {
			if kept == field {
				return
			}
		}
		used[value] = append(used[value], field)
	}
	add := func(raw, field string) {
		for _, candidate := range candidateValues(raw) {
			if strongValue(candidate) {
				addField(canonicalValue(candidate), field)
			}
			// An encoded spelling of a disclosed ID is
			// still a use of it: containsValueVariant
			// already treats base64/hex layers
			// as recoverable for redaction, so matching
			// must recognise them too (2026-12-23).
			for _, decoded := range decodedUseValues(candidate) {
				addField(canonicalValue(decoded), field)
			}
		}
	}
	if parsed, err := url.Parse(ex.URL); err == nil {
		// EscapedPath keeps an encoded slash (%2F) inside
		// its segment: unescaping per segment preserves an
		// identifier value that itself contains a slash,
		// while candidateValues still offers the parts.
		for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
			if seg != "" {
				if decoded, err := url.PathUnescape(seg); err == nil {
					seg = decoded
				}
				add(seg, "")
			}
		}
		for key, vals := range parsed.Query() {
			// A bare query key (?123456) can carry the value,
			// but a plain word key is a parameter name, not a
			// use of a disclosed word of the same spelling.
			if idShapedSegment(key) || strings.ContainsAny(key, "0123456789") {
				add(key, "")
			}
			// An id-like query key names the namespace
			// (?user_id=…), like a body field; query
			// values are a list, so plural keys count.
			field := ""
			if isIDLike(key) || isPluralIDLike(key) {
				field = cleanFieldName(key)
			}
			for _, v := range vals {
				add(v, field)
			}
		}
	}
	// parseBody covers JSON and form-encoded bodies; a
	// non-id field carrying the value is no use either way.
	if fields, ok := parseBody(ex.RequestBody); ok {
		for field, vals := range fields {
			for _, v := range vals {
				addField(v, field)
				for _, decoded := range decodedUseValues(v) {
					addField(canonicalValue(decoded), field)
				}
			}
		}
	}
	return used
}

// decodedUseValues returns the identifier values one
// candidate carries under a recoverable encoding layer:
// a canonical base64 encoding (either alphabet, padded
// or raw) or a hex encoding of the value. (Percent
// layers are not expanded: the server decodes once, and
// the double-encoded spelling stays quiet by pin.)
// Only a decoding that re-encodes to the exact
// candidate and is itself a strong, printable identifier
// counts, so an ordinary opaque ID gains no phantom twin
// unless it literally encodes one.
func decodedUseValues(candidate string) []string {
	variants := []string{candidate}
	seen := map[string]bool{candidate: true}
	var out []string
	keep := func(v string) {
		if v == "" || seen[v] || !utf8.ValidString(v) ||
			!strongValue(v) {
			return
		}
		for _, r := range v {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return
			}
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, variant := range variants {
		if len(variant) >= 8 {
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				if raw, err := enc.DecodeString(variant); err == nil &&
					enc.EncodeToString(raw) == variant {
					keep(string(raw))
				}
			}
		}
		if len(variant) >= 8 && len(variant)%2 == 0 {
			if raw, err := hex.DecodeString(variant); err == nil &&
				strings.EqualFold(hex.EncodeToString(raw), variant) {
				keep(string(raw))
			}
		}
	}
	return out
}

// Entry is one chained-disclosure record.
type Entry struct {
	SourceIdentity string // first identity the value was disclosed to
	UsingIdentity  string
	Template       string
	Field          string // id-like field the value was disclosed under
	Uses           int
	Served         int
	Refused        int
	Verdict        string
}

// Detail explains the entry in one sentence. The identifier
// value itself is never included.
func (e Entry) Detail() string {
	// Sanitise every rendered component, not only entries
	// Analyze built: a hand-built Entry must not print a
	// token-shaped identity, field or template segment,
	// nor counts its own Uses refutes (2026-12-26).
	uses := max(e.Uses, 0)
	served := min(max(e.Served, 0), uses)
	refused := min(max(e.Refused, 0), uses-served)
	if uses == 0 || identityKey(e.SourceIdentity) == identityKey(e.UsingIdentity) {
		// No use, or the same identity on both sides
		// (lookalike spellings included): no
		// cross-identity chain is evidenced, so Detail
		// must not assert one (review 2026-12-28).
		return fmt.Sprintf("%s / %s on %s: %d use(s), %d served, %d refused — no cross-identity chained disclosure is evidenced by this entry",
			cleanDisplay(normalizeLabel(e.UsingIdentity), 64),
			cleanDisplay(normalizeLabel(e.SourceIdentity), 64),
			cleanDisplay(templateOf(e.Template), 256),
			uses, served, refused)
	}
	return fmt.Sprintf("%s used a %s value first disclosed to %s (never in its own responses) on %s: %d use(s), %d served, %d refused — public objects disclose IDs legitimately, so ownership decides",
		cleanDisplay(normalizeLabel(e.UsingIdentity), 64),
		cleanDisplay(sanitizeField(e.Field, ""), 64),
		cleanDisplay(normalizeLabel(e.SourceIdentity), 64),
		cleanDisplay(templateOf(e.Template), 256),
		uses, served, refused)
}

// Analyze inventories chained disclosures in recording order.
func Analyze(exchanges []models.Exchange) []Entry {
	// fieldDisclosure is the provenance of one value in
	// one field namespace: who it was first disclosed to
	// there, and who has seen it there.
	type fieldDisclosure struct {
		source    string
		sourceKey string
		field     string
		seenBy    map[string]bool
	}
	type disclosure struct {
		firstSource    string
		firstSourceKey string
		field          string
		seenBy         map[string]bool
		fields         map[string]*fieldDisclosure
		generic        *fieldDisclosure
	}
	// entryRecord keeps the provenance identity keys beside
	// the display entry: aggregation and ordering use the
	// keys, rendering uses the display forms.
	type entryRecord struct {
		entry     *Entry
		sourceKey string
		usingKey  string
	}
	disclosed := map[string]*disclosure{}
	entries := map[string]*entryRecord{}

	for _, ex := range exchanges {
		identity := normalizeLabel(ex.IdentityLabel)
		key := identityKey(ex.IdentityLabel)
		// Uses are checked against disclosures from earlier
		// exchanges only, so an identity is never chained to
		// its own response in the same exchange. One value
		// sent under several spellings of one namespace in
		// one exchange is one use of that entry.
		counted := map[string]bool{}
		for value, useFields := range usedValues(ex) {
			d, ok := disclosed[value]
			if !ok {
				continue
			}
			// A specific field names the namespace; a
			// field-less or generic spelling of the same
			// value in the same exchange adds nothing.
			hasSpecific := false
			for _, f := range useFields {
				if f != "" && !genericField(f) {
					hasSpecific = true
				}
			}
			for _, useField := range useFields {
				if hasSpecific && (useField == "" || genericField(useField)) {
					continue
				}
				source, sourceKey, field := d.firstSource, d.firstSourceKey, d.field
				if useField != "" && !genericField(useField) {
					// Namespace-checked use: it chains
					// only to a disclosure in the same
					// namespace (or a generic one) that
					// the caller was never shown there.
					fd := d.fields[fieldKey(useField)]
					if fd == nil {
						fd = d.generic
					}
					if fd == nil || fd.seenBy[key] ||
						(d.generic != nil && d.generic.seenBy[key]) {
						continue
					}
					source, sourceKey, field = fd.source, fd.sourceKey, fd.field
				} else if d.seenBy[key] {
					continue
				}
				template := templateOfValue(ex.URL, value)
				// An identity label embedding the value itself,
				// in any spelling, must not print it.
				using := identity
				if containsValueVariant(source, value) {
					source = "{redacted}"
				}
				if containsValueVariant(using, value) {
					using = "{redacted}"
				}
				entryKey := strings.Join([]string{sourceKey, key, template, field}, "\x00")
				if counted[value+"\x00"+entryKey] {
					continue
				}
				counted[value+"\x00"+entryKey] = true
				record, exists := entries[entryKey]
				if !exists {
					record = &entryRecord{
						entry:     &Entry{SourceIdentity: source, UsingIdentity: using, Template: template, Field: field},
						sourceKey: sourceKey,
						usingKey:  key,
					}
					entries[entryKey] = record
				}
				entry := record.entry
				entry.Uses++
				switch {
				case ex.Status >= 200 && ex.Status < 300:
					entry.Served++
				case ex.Status == 401 || ex.Status == 403 || ex.Status == 404:
					entry.Refused++
				}
			}
		}
		if ex.Status >= 200 && ex.Status < 300 {
			if fields, ok := parseBody(ex.ResponseBody); ok {
				// Deterministic field order for first disclosure.
				names := make([]string, 0, len(fields))
				for name := range fields {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, field := range names {
					for _, value := range fields[field] {
						d, exists := disclosed[value]
						if !exists {
							d = &disclosure{firstSource: identity, firstSourceKey: key, field: sanitizeField(field, value), seenBy: map[string]bool{}, fields: map[string]*fieldDisclosure{}}
							disclosed[value] = d
						}
						d.seenBy[key] = true
						fk := fieldKey(field)
						fd, exists := d.fields[fk]
						if !exists {
							fd = &fieldDisclosure{source: identity, sourceKey: key, field: sanitizeField(field, value), seenBy: map[string]bool{}}
							d.fields[fk] = fd
							if genericField(field) && d.generic == nil {
								d.generic = fd
							}
						}
						fd.seenBy[key] = true
					}
				}
			}
		}
	}

	records := []*entryRecord{}
	for _, record := range entries {
		entry := record.entry
		switch {
		case entry.Served > 0:
			entry.Verdict = VerdictServed
		case entry.Refused == entry.Uses:
			entry.Verdict = VerdictRefused
		default:
			entry.Verdict = VerdictInconclusive
		}
		records = append(records, record)
	}
	severity := map[string]int{VerdictServed: 0, VerdictInconclusive: 1, VerdictRefused: 2}
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i].entry, records[j].entry
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.UsingIdentity != b.UsingIdentity {
			return a.UsingIdentity < b.UsingIdentity
		}
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.SourceIdentity != b.SourceIdentity {
			return a.SourceIdentity < b.SourceIdentity
		}
		if records[i].usingKey != records[j].usingKey {
			return records[i].usingKey < records[j].usingKey
		}
		return records[i].sourceKey < records[j].sourceKey
	})
	out := []Entry{}
	for _, record := range records {
		out = append(out, *record.entry)
	}
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "", "_", "", ".", "")
