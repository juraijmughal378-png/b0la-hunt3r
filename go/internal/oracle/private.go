package oracle

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// ExtractPrivateValues pulls owner-only distinctive values
// out of the owner's own recorded response body so the
// replay CLI can judge cross-identity responses against
// them. Found live 2026-12-16 on crAPI: bob received
// alice's vehicle location and email, but the CLI never
// populated PrivateValues, so only canary markers could
// confirm and a real BOLA judged NOT_CONFIRMED.
//
// Extraction is conservative (false positives are worse
// than misses): a value counts only when it sits in a
// sensitive-named JSON field, or is a whole-value
// email-shaped string, is at least MinPrivateValueLen
// long, and does not appear in the request (URL/body)
// where reflection could explain it. An email embedded
// in free text ("contact alice@lab.local please") is
// NOT extracted: only a value that is exactly an email
// counts. The oracle's baseline/reflection/public
// controls still apply on top.
//
// Hardening caps (2026-12-16 FP-killer wave): bodies
// over MaxExtractBodyBytes yield nothing rather than
// being parsed unbounded; at most MaxPrivateValues
// values are returned (deterministic order: sorted
// object keys, array order — later values are dropped,
// a miss, never a false positive); values over
// MaxPrivateValueLen, placeholder values (one repeated
// rune, a strictly sequential digit run), and values
// containing a canary marker (the canary path, with its
// registry owner check, must decide those) are rejected.
// Nesting depth and total walked nodes are bounded so a
// hostile or pathological body cannot blow the stack or
// burn unbounded CPU.
//
// Numeric JSON values are extracted ONLY for coordinate
// fields (lat/latitude/lng/longitude/long) and only
// when the literal is distinctive: in range, non-zero,
// at least five fractional digits, at least
// MinPrivateValueLen long. The raw literal is kept, so
// it substring-matches the same serialisation in the
// replayed body (a trailing-zero variant still matches
// as a prefix; a re-rounded variant is a miss). Numeric
// phone/account/id values are never extracted: JSON
// numbers lose leading zeros and formatting, and short
// integers collide with ordinary content.
const (
	// MaxPrivateValues caps how many private values one
	// body contributes to a judgement.
	MaxPrivateValues = 64
	// MaxPrivateValueLen caps one value's length; longer
	// strings are unwieldy evidence and costly to search.
	MaxPrivateValueLen = 512
	// MaxExtractBodyBytes caps the owner body size that
	// extraction will parse at all.
	MaxExtractBodyBytes = 1 << 20
	maxExtractDepth     = 64
	maxExtractNodes     = 100000
)

// sensitiveFields are normalised field names (lowercase,
// separators stripped) whose string values are treated
// as owner-private. Generic names (name, id, code,
// status, type) are deliberately absent: their values
// are routinely shared or public.
var sensitiveFields = map[string]bool{
	"email": true, "emailaddress": true, "owneremail": true,
	"useremail": true, "contactemail": true,
	"phone": true, "phonenumber": true, "mobile": true,
	"mobilenumber": true, "telephone": true, "tel": true,
	"ownerphone": true, "number": true,
	"latitude": true, "longitude": true, "lat": true,
	"lng": true, "long": true,
	"vin": true, "pincode": true, "zipcode": true,
	"postalcode": true,
	"address":    true, "streetaddress": true,
	"homeaddress": true, "billingaddress": true,
	"shippingaddress": true,
	"ssn":             true, "passport": true, "passportnumber": true,
	"iban": true, "accountnumber": true, "bankaccount": true,
	"routingnumber": true, "cardnumber": true,
	"creditcard": true, "taxid": true,
	"fullname": true, "firstname": true, "lastname": true,
	"surname": true, "username": true,
	"dateofbirth": true, "dob": true,
}

// sensitiveTokens match one token of a compound field
// name (primary_email, contactPhone, home_address) so
// spelling variants do not need enumerating. A deny
// qualifier token anywhere in the name vetoes the match:
// email_domain / phone_type / email_verified describe
// metadata about a value, and their values ("lab.local",
// "mobile", "true"-shaped strings) are shared content.
var sensitiveTokens = map[string]bool{
	"email": true, "phone": true, "telephone": true,
	"mobile": true, "latitude": true, "longitude": true,
	"lat": true, "lng": true, "vin": true, "ssn": true,
	"passport": true, "iban": true, "address": true,
	"pincode": true,
}

var denyQualifierTokens = map[string]bool{
	"verified": true, "domain": true, "type": true,
	"status": true, "count": true, "exists": true,
	"visible": true, "public": true, "format": true,
	"length": true, "provider": true, "carrier": true,
	"country": true, "code": true, "hash": true,
	"masked": true, "hint": true,
}

var coordinateFields = map[string]bool{
	"latitude": true, "longitude": true, "lat": true,
	"lng": true, "long": true,
}

var emailShape = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)

// normaliseField lowercases and strips separators:
// owner_email / ownerEmail / owner-email -> owneremail.
func normaliseField(field string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "", ".", "").
		Replace(strings.ToLower(field))
}

// fieldTokens splits a field name on separators and
// camelCase humps: contactPhoneNumber -> contact phone
// number; owner_email -> owner email. An acronym run
// ends before its last capital when a lowercase follows:
// SSNNumber -> ssn number, IPAddress -> ip address.
func fieldTokens(field string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(field)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		case unicode.IsUpper(r) && len(cur) > 0 && !unicode.IsUpper(runes[i-1]):
			flush()
			cur = append(cur, r)
		case unicode.IsUpper(r) && len(cur) > 1 && unicode.IsUpper(runes[i-1]) &&
			i+1 < len(runes) && unicode.IsLower(runes[i+1]):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return tokens
}

// isSensitiveField reports whether values under this
// field name count as owner-private.
func isSensitiveField(field string) bool {
	if sensitiveFields[normaliseField(field)] {
		return true
	}
	tokens := fieldTokens(field)
	hit := false
	for _, tok := range tokens {
		if denyQualifierTokens[tok] {
			return false
		}
		if sensitiveTokens[tok] {
			hit = true
		}
	}
	// full_name / owner_full_name tokenise to full+name,
	// neither sensitive alone.
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "full" && tokens[i+1] == "name" {
			hit = true
		}
	}
	return hit
}

// hasNonCoordinateSensitiveToken reports whether a
// compound field name carries a sensitive token other
// than its coordinate token (latAddress, longPhone).
func hasNonCoordinateSensitiveToken(field string) bool {
	tokens := fieldTokens(field)
	hit := false
	for _, tok := range tokens {
		if denyQualifierTokens[tok] {
			return false
		}
		if sensitiveTokens[tok] && !coordinateFields[tok] {
			hit = true
		}
	}
	return hit
}

func isCoordinateField(field string) bool {
	if coordinateFields[normaliseField(field)] {
		return true
	}
	for _, tok := range fieldTokens(field) {
		if coordinateFields[tok] {
			return true
		}
	}
	return false
}

// coordinateOK validates a coordinate literal (string or
// raw JSON number): parseable, in range for its axis,
// non-zero, and precise enough to be distinctive (at
// least five fractional digits, ~1m). A coarse or zero
// coordinate is shared content, not proof.
func coordinateOK(field, literal string) bool {
	if len(literal) < MinPrivateValueLen {
		return false
	}
	dot := strings.IndexByte(literal, '.')
	if dot < 0 {
		return false
	}
	frac := literal[dot+1:]
	// Strip an exponent tail before counting precision;
	// exponent-form coordinates are not distinctive
	// serialisations and never substring-match reliably.
	if strings.ContainsAny(frac, "eE") {
		return false
	}
	if len(frac) < 5 {
		return false
	}
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil || f == 0 {
		return false
	}
	norm := normaliseField(field)
	isLat := norm == "lat" || norm == "latitude" ||
		hasToken(field, "lat") || hasToken(field, "latitude")
	if isLat {
		return f >= -90 && f <= 90
	}
	return f >= -180 && f <= 180
}

// numericish reports whether a string is spelled like a
// number (digits, sign, decimal point/comma, exponent),
// however coarse.
func numericish(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if unicode.IsDigit(r) || strings.ContainsRune(".,eE", r) {
			continue
		}
		// A sign only leads or follows an exponent; an
		// internal '-' is a phone/date separator.
		if (r == '+' || r == '-') && (i == 0 || s[i-1] == 'e' || s[i-1] == 'E') {
			continue
		}
		return false
	}
	return true
}

func hasToken(field, want string) bool {
	for _, tok := range fieldTokens(field) {
		if tok == want {
			return true
		}
	}
	return false
}

// placeholderValue rejects values that look like filler
// rather than a person's data: one repeated rune
// ("aaaaaaaa", "00000000") or a strictly sequential
// digit run ("12345678", "87654321").
func placeholderValue(v string) bool {
	runes := []rune(v)
	same := true
	for _, r := range runes[1:] {
		if r != runes[0] {
			same = false
			break
		}
	}
	if same {
		return true
	}
	// Separator-spelled filler ("111-111-1111",
	// "000 000 0000") is the same placeholder.
	var alnum []rune
	for _, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alnum = append(alnum, r)
		}
	}
	if len(alnum) >= 8 {
		same = true
		for _, r := range alnum[1:] {
			if r != alnum[0] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	asc, desc := true, true
	for i, r := range runes {
		if r < '0' || r > '9' {
			return false
		}
		if i > 0 {
			if r != runes[i-1]+1 {
				asc = false
			}
			if r != runes[i-1]-1 {
				desc = false
			}
		}
	}
	return asc || desc
}

// ExtractPrivateValues returns deduplicated private
// values from a JSON response body, capped as documented
// above. exclude holds request-side strings (URL,
// request body); values found there — raw, URL-decoded,
// or case-insensitively — are dropped, since reflection
// could explain them. Non-JSON and over-cap bodies yield
// nothing.
// weakValueShape reports whether a value is filler rather
// than a person's data: a placeholder (placeholderValue),
// a periodic repetition ("abcabcabcabc", "ababababab"),
// or so few distinct runes that ordinary content collides
// with it. Extraction and Judge share this bar, so a
// value cannot confirm by being supplied directly that
// extraction would have rejected.
func weakValueShape(v string) bool {
	if placeholderValue(v) {
		return true
	}
	runes := []rune(v)
	distinct := map[rune]bool{}
	for _, r := range runes {
		distinct[r] = true
	}
	if len(runes) >= MinPrivateValueLen && len(distinct) <= 3 {
		return true
	}
	for period := 1; period*2 <= len(runes); period++ {
		periodic := true
		for i := period; i < len(runes); i++ {
			if runes[i] != runes[i%period] {
				periodic = false
				break
			}
		}
		if periodic {
			return true
		}
	}
	return false
}

func ExtractPrivateValues(body string, exclude ...string) []PrivateValue {
	if len(body) > MaxExtractBodyBytes {
		return nil
	}
	// Duplicate keys: which value is the owner's depends
	// on the reader (first-wins vs last-wins), so no
	// value in the body is extracted as owner-private
	// proof (lane V second pass, 2026-12-29).
	if jsonAmbiguousBody(body) {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(stripJSONBOM(body)))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil
	}
	// Exactly one document: trailing data means the body
	// is not the JSON it claims to be, and extracting from
	// its first document could bind values the owner never
	// actually returned together.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}
	// Pre-expand exclusions: raw + URL-decoded forms,
	// lowercased for case-insensitive comparison (a
	// server may normalise case when reflecting).
	var excludes []string
	for _, ex := range exclude {
		if ex == "" {
			continue
		}
		excludes = append(excludes, strings.ToLower(ex))
		if un, err := url.QueryUnescape(ex); err == nil && un != ex {
			excludes = append(excludes, strings.ToLower(un))
		}
		if un, err := url.PathUnescape(ex); err == nil && un != ex {
			excludes = append(excludes, strings.ToLower(un))
		}
	}
	seen := map[string]bool{}
	var out []PrivateValue
	nodes := 0
	accept := func(field, value string) {
		if len(out) >= MaxPrivateValues {
			return
		}
		value = strings.TrimSpace(value)
		if len(value) < MinPrivateValueLen || len(value) > MaxPrivateValueLen {
			return
		}
		if seen[value] || weakValueShape(value) {
			return
		}
		if len(canary.FindMarkers(value)) > 0 {
			return
		}
		lower := strings.ToLower(value)
		for _, ex := range excludes {
			if strings.Contains(ex, lower) {
				return
			}
		}
		seen[value] = true
		out = append(out, PrivateValue{Field: field, Value: value})
	}
	var walk func(field string, v any, depth int)
	walk = func(field string, v any, depth int) {
		nodes++
		if nodes > maxExtractNodes || depth > maxExtractDepth ||
			len(out) >= MaxPrivateValues {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(k, t[k], depth+1)
			}
		case []any:
			for _, e := range t {
				walk(field, e, depth+1)
			}
		case string:
			trimmed := strings.TrimSpace(t)
			sensitive := isSensitiveField(field)
			if isCoordinateField(field) {
				if coordinateOK(field, trimmed) {
					accept(field, trimmed)
					return
				}
				if numericish(trimmed) {
					// A coarse coordinate must not slip
					// in via the sensitive-field path
					// (lat/lng are sensitive names too).
					return
				}
				// Non-coordinate value under a
				// coordinate-ish name (an email in
				// longDescription): fall through, but
				// the coordinate name alone is not
				// sensitivity (latitude:"north-side"
				// is not private data).
				sensitive = hasNonCoordinateSensitiveToken(field)
			}
			if !sensitive && !emailShape.MatchString(trimmed) {
				return
			}
			accept(field, trimmed)
		case json.Number:
			if isCoordinateField(field) && coordinateOK(field, t.String()) {
				accept(field, t.String())
			}
		}
	}
	walk("", root, 0)
	return out
}
