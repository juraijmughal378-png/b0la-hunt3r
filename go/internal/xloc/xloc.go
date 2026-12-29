// Package xloc is the identifier-conflict inventory over recorded
// traffic: the HTTP Parameter Pollution (HPP) sibling for
// access control.
//
// HPP is usually told as a WAF story — duplicate query parameters
// resolve differently at every layer (PHP last-wins, ASP.NET joins,
// Express arrays, Flask/Java first-wins), so the layer that checks
// a value is not the layer that uses it. The access-control form
// needs no WAF and no duplicates in one location: the same
// identifier carried in two locations with two values — path vs
// query, query vs JSON body, aliased body keys — creates the same
// check-vs-use gap inside one application whenever the
// authorisation check reads one location and the data layer
// another. Practitioner checklists test `?id=VICTIM&id=OWN` and
// role duplication for exactly this reason, and the FireCompass
// BOLA guide (updated 2026-12-02) tells testers to try identifiers
// "in path, query, body, headers and nested objects, including
// batch endpoints that accept arrays of IDs".
//
// This package inventories that ambiguity offline, from the
// recordings the tool already has. Per exchange it collects every
// ID-shaped parameter — path segments, query parameters, JSON body
// fields (and form-encoded bodies) — normalises the names
// (`user_id`, `userId` and `UserID` are one parameter; the path
// segment before an ID is its resource name, so `/orders/1043`
// and `order_id` are one parameter too; JSON, form-encoded,
// XML and multipart bodies are all read) and flags three shapes:
//
//   - cross-location: one parameter with different values in two
//     or more locations (path vs query, query vs body, path vs
//     body). The auth check may read one value while the data
//     layer acts on the other.
//   - duplicate-param: one parameter repeated in one location
//     (query, form body, or a duplicated JSON object key) with
//     different values — the classic HPP shape
//     (`?user_id=123&user_id=456`, `{"user_id":1,"user_id":2}`).
//   - array-id: an ID parameter whose JSON value is an array of
//     more than one distinct ID (`{"user_id": [42, 99]}`) — the
//     batch shape: the check may see one element while the action
//     uses another.
//
// A flag is a signal, not a finding — exactly the authasym rule.
// It proves ambiguity, never access: only the Week 4 oracle can
// confirm that a conflicting value actually reaches another
// user's object. Its job is to tell the replay engine (Week 3,
// when it opens) which exchanges to mutate first, and to tell
// the analyst which endpoints canonicalise their identifiers
// before authorisation and which do not.
//
// Guardrails: header values are not judged here (exports
// never carry auth material), so header-vs-query conflicts stay
// out of reach, the same boundary the tenant/header analysis hit
// in round 2. Only ID-shaped names and identifier-shaped values
// (integer, UUID, ObjectId, or a short slug) are collected — a
// session/token-shaped name in any location or spelling (token,
// csrfToken, access_token, a /sessions/<uuid> path, a bare id
// nested under a session object) is never an observation, and a
// value that is not identifier-shaped (controls, a JWT, an
// over-long token) is never collected, so no auth material can
// land in a report. Values shown are object IDs from the
// operator's own recordings, the same as `analyze` and `ids`
// already print. The same identifier spelled differently (UUID
// hex case, leading-zero integers, a JSON 42.0) is one value.
package xloc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	camelSplit = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

// Locations, in the order conflicts are reported.
var locationOrder = []string{"path", "query", "body"}

// Conflict kinds.
const (
	KindCrossLocation  = "cross-location"
	KindDuplicateParam = "duplicate-param"
	KindArrayID        = "array-id"
)

// Conflict is one identifier ambiguity found in one recorded
// exchange. Locations maps each location that carried the
// parameter to its distinct values there, sorted. A conflict is
// a signal, never a finding.
type Conflict struct {
	ExchangeIndex int
	IdentityLabel string
	Method        string
	// URL is the exchange URL rendered safe to print
	// (safeURL over models.RedactURL): token-shaped and
	// sensitive-resource path segments fold to
	// "{redacted}", matrix parameters and query/fragment/
	// userinfo are dropped. The conflicting values
	// themselves are in Locations. IdentityLabel and
	// Method are sanitised/normalised for output.
	URL string
	// Parameter is the canonical parameter key that conflicted.
	Parameter string
	Kind      string
	Locations map[string][]string
}

// Detail explains the conflict in one sentence.
func (c Conflict) Detail() string {
	// Hand-built conflicts are scrubbed first
	// (2026-12-23 review): a parameter or value carrying
	// a newline or a secret shape never prints. Real
	// conflicts already carry a canonical parameter and
	// collectable values, so they render unchanged.
	parameter := c.Parameter
	if parameter == "" || len(parameter) > 64 ||
		strings.IndexFunc(parameter, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) >= 0 {
		parameter = "{redacted}"
	}
	c.Parameter = parameter
	parts := make([]string, 0, len(locationOrder))
	for _, loc := range locationOrder {
		if values, ok := c.Locations[loc]; ok {
			shown := make([]string, 0, len(values))
			seenShown := map[string]bool{}
			for _, v := range values {
				if seenShown[v] {
					continue
				}
				seenShown[v] = true
				if isCollectableValue(v) {
					shown = append(shown, normaliseValue(v))
				} else {
					shown = append(shown, "{redacted}")
				}
				if len(shown) >= maxDistinctValues {
					break
				}
			}
			parts = append(parts, fmt.Sprintf("%s: %s", loc, strings.Join(shown, ", ")))
		}
	}
	joined := strings.Join(parts, "; ")
	switch c.Kind {
	case KindCrossLocation:
		return fmt.Sprintf("parameter %q carries different values by location (%s) — the check may read one value while the data layer acts on the other", c.Parameter, joined)
	case KindDuplicateParam:
		loc := ""
		for _, l := range locationOrder {
			if _, ok := c.Locations[l]; ok {
				loc = l
			}
		}
		return fmt.Sprintf("parameter %q repeats in the %s with different values (%s) — the check may read one occurrence while the data layer acts on another", c.Parameter, loc, joined)
	case KindArrayID:
		n := 0
		if values, ok := c.Locations["body"]; ok {
			n = len(distinct(values))
		}
		return fmt.Sprintf("parameter %q carries an array of %d distinct IDs in the body (%s) — a batch shape: the check may see one element while the action uses another", c.Parameter, n, joined)
	default:
		return fmt.Sprintf("parameter %q carries an unjudged identifier signal (%s) — no conflict kind is claimed", c.Parameter, joined)
	}
}

// observation is one sighting of an ID-shaped parameter in one
// location of one exchange. Keys holds the canonical key the
// sighting matches under. A bare `id` sighting is resolved in
// FindConflicts: nested under a named object it names that
// object's resource ({"user":{"id":…}} is the user parameter),
// at the top level it names the innermost path resource.
type observation struct {
	keys      []string
	location  string
	fieldPath string // JSON field path (body) or raw name (query) or segment (path)
	scope     string // containing scope for duplicate judgement (body parent path)
	values    []string
	isArray   bool
	bareID    bool   // the parameter name was a bare id/ids
	parentKey string // JSON key of the containing object, if any
	listScope string // identity of the containing list element, if any
	fromPath  bool
	pathLast  bool // the innermost ID segment of the path
}

// sensitiveParts are name parts that mark session/auth material,
// never an identifier observation: a UUID under `session` or
// `csrfToken` is a credential, not an object id. Matching is by
// name part, so `author_id` (parts author, id) stays collectable
// while `auth_token` and `accessToken` do not.
var sensitiveParts = map[string]bool{
	"token": true, "session": true, "csrf": true, "auth": true,
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"credential": true, "credentials": true,
	// One-time codes, cookies and nonces are credential
	// material under an _id name just as tokens are: the
	// value itself may be the code, not a record id.
	"otp": true, "totp": true, "passcode": true,
	"cookie": true, "nonce": true, "bearer": true,
	// sid is the session-id abbreviation (connect.sid,
	// a bare sid parameter) and jwt names the credential
	// itself (2026-12-23 review).
	"sid": true, "jwt": true,
	// An authorization/authentication value is the
	// grant itself, not an object id (2026-12-25 lane AI).
	"authorization": true, "authentication": true,
	"authz": true,
}

// sensitiveCompounds are glued spellings whose parts do not split.
var sensitiveCompounds = map[string]bool{
	"sessionid": true, "authtoken": true, "csrftoken": true,
	"accesstoken": true, "refreshtoken": true, "apikey": true,
	"accesskey": true, "privatekey": true, "secretkey": true,
	// Well-known session cookie names whose glued form
	// does not end in a sensitive stem: PHPSESSID
	// strips to "phpsess", not "session".
	"phpsessid": true, "sessid": true, "connectsid": true,
	"jsessionid": true,
}

// isFormatRune reports zero-width/format characters that can be
// smuggled inside a name or value to split a spelling
// ("sess\u200bion_id") without changing how a human reads it.
func isFormatRune(r rune) bool {
	// All of Unicode Cf (tag characters included), not
	// an enumerated subset: an invisible tag glued to a
	// label or name split one spelling in two
	// (2026-12-25 lane AI; secondpath precedent).
	return unicode.Is(unicode.Cf, r) ||
		r == 0x034f || r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef
}

// widthFold folds fullwidth ASCII spellings (ｔｏｋｅｎ,
// ｕｓｅｒ＿ｉｄ, ４２) to plain ASCII.
func widthFold(r rune) rune {
	if r >= 0xff01 && r <= 0xff5e {
		return r - 0xfee0
	}
	if r == 0x3000 {
		return ' '
	}
	return r
}

// extraLetterFold folds math-bold/circled/small-cap
// spellings to plain letters (2026-12-26 review), so a
// disguised parameter name aggregates with its plain
// spelling and a disguised sensitive name stays sensitive.
func extraLetterFold(r rune) rune {
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6
	}
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'},
		{0x1d44e, 'a'}, {0x1d468, 'A'}, {0x1d482, 'a'},
		{0x1d49c, 'A'}, {0x1d4b6, 'a'}, {0x1d4d0, 'A'},
		{0x1d4ea, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'},
		{0x1d586, 'a'}, {0x1d5a0, 'A'}, {0x1d5ba, 'a'},
		{0x1d5d4, 'A'}, {0x1d5ee, 'a'}, {0x1d608, 'A'},
		{0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + r - block.start
		}
	}
	if folded, ok := smallCaps[r]; ok {
		return folded
	}
	return r
}

var smallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e',
	'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j',
	'ᵏ': 'k', 'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n', 'ᵒ': 'o',
	'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u',
	'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y', 'ᶻ': 'z',
}

// nameFold additionally folds accented letters and common
// Cyrillic/Greek homoglyphs in parameter names, so an obfuscated
// sensitive name (tökén, tоken with a Cyrillic о) is still
// recognised as sensitive and an obfuscated ID name still
// aggregates with its plain spelling.
func nameFold(r rune) rune {
	r = extraLetterFold(r)
	r = widthFold(r)
	switch {
	case r >= 'à' && r <= 'å' || r >= 'À' && r <= 'Å':
		return 'a'
	case r >= 'è' && r <= 'ë' || r >= 'È' && r <= 'Ë':
		return 'e'
	case r >= 'ì' && r <= 'ï' || r >= 'Ì' && r <= 'Ï':
		return 'i'
	case r >= 'ò' && r <= 'ö' || r >= 'Ò' && r <= 'Ö':
		return 'o'
	case r >= 'ù' && r <= 'ü' || r >= 'Ù' && r <= 'Ü':
		return 'u'
	case r == 'ý' || r == 'ÿ' || r == 'Ý':
		return 'y'
	case r == 'ñ' || r == 'Ñ':
		return 'n'
	case r == 'ç' || r == 'Ç':
		return 'c'
	}
	switch r {
	case 'а', 'А', 'α': // Cyrillic/Greek a
		return 'a'
	case 'е', 'Е': // Cyrillic e
		return 'e'
	case 'о', 'О', 'ο': // Cyrillic/Greek o
		return 'o'
	case 'р', 'Р': // Cyrillic r (looks like p)
		return 'p'
	case 'с', 'С': // Cyrillic s (looks like c)
		return 'c'
	case 'х', 'Х': // Cyrillic kh (looks like x)
		return 'x'
	case 'і', 'І', 'ı': // Cyrillic/dotless i
		return 'i'
	case 'ѕ', 'Ѕ': // Cyrillic dze (looks like s)
		return 's'
	case 'һ', 'Һ': // Cyrillic shha (looks like h)
		return 'h'
	case 'ј', 'Ј': // Cyrillic je (looks like j)
		return 'j'
	}
	return r
}

// foldNameString normalises a parameter/resource name for
// matching: fullwidth/accent/homoglyph folding, and format or
// control characters dropped wherever they were smuggled in.
func foldNameString(name string) string {
	var out strings.Builder
	for _, r := range name {
		if isFormatRune(r) || r < 0x20 || r == 0x7f || r >= 0x0300 && r <= 0x036f {
			continue
		}
		out.WriteRune(nameFold(r))
	}
	return out.String()
}

// foldValueString normalises an identifier value for matching:
// surrounding padding trimmed, fullwidth spellings folded and
// format characters dropped.
func foldValueString(value string) string {
	var out strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if isFormatRune(r) {
			continue
		}
		out.WriteRune(widthFold(r))
	}
	return out.String()
}

// nameParts splits a parameter name into lowercase parts on
// separators and camelCase/acronym boundaries.
func nameParts(name string) []string {
	runes := []rune(foldNameString(name))
	parts := []string{}
	var part strings.Builder
	flush := func() {
		if part.Len() > 0 {
			parts = append(parts, strings.ToLower(part.String()))
			part.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		case r >= 'A' && r <= 'Z' && i > 0 &&
			((runes[i-1] >= 'a' && runes[i-1] <= 'z') ||
				(runes[i-1] >= '0' && runes[i-1] <= '9') ||
				(runes[i-1] >= 'A' && runes[i-1] <= 'Z' &&
					i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z')):
			flush()
			part.WriteRune(r)
		default:
			part.WriteRune(r)
		}
	}
	flush()
	return parts
}

// isSensitiveName reports whether a parameter or resource name
// names session/auth material in any spelling.
func isSensitiveName(name string) bool {
	// Leet spellings of a sensitive stem (t0ken_id,
	// sessi0n_id) name the same credential material;
	// fold digit-for-letter substitutions inside the
	// name before judging (2026-12-25 lane AI).
	name = strings.Map(func(r rune) rune {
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
	}, name)
	parts := nameParts(name)
	for i, part := range parts {
		if sensitiveParts[part] || sensitiveParts[singularise(part)] ||
			sensitiveCompounds[part] {
			return true
		}
		if part == "key" && i > 0 {
			switch parts[i-1] {
			case "api", "access", "private", "secret":
				return true
			}
		}
	}
	if sensitiveCompounds[strings.Join(parts, "")] {
		return true
	}
	// Glued spellings whose parts never split: tokenid,
	// sessiontoken, usertoken, apikeyid, authid. Strip a
	// trailing id/ids/uuid, then a sensitive stem at the end
	// of the glued name marks credential material. Suffix
	// matching keeps lookalikes collectable: author (auth is
	// only a prefix), tokenizer, secretary.
	stem := gluedName(name)
	for _, suffix := range []string{"uuid", "ids", "id"} {
		if strings.HasSuffix(stem, suffix) && len(stem) > len(suffix) {
			stem = stem[:len(stem)-len(suffix)]
			break
		}
	}
	for _, word := range []string{
		"token", "session", "csrf", "password", "passwd", "pwd",
		"secret", "credential", "credentials", "apikey",
		"accesskey", "privatekey", "secretkey", "auth",
		"otp", "totp", "passcode", "cookie", "nonce", "bearer",
		"jwt",
	} {
		if stem == word || strings.HasSuffix(stem, word) {
			return true
		}
	}
	return false
}

// snake normalises a parameter name the way ownership normalises
// volatile keys: camelCase is split, then everything is lowered.
func snake(name string) string {
	return strings.ToLower(camelSplit.ReplaceAllString(foldNameString(name), "${1}_${2}"))
}

// gluedName reduces a name to its lowercase alphanumeric form.
func gluedName(name string) string {
	s := snake(name)
	var out strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// nonIDWords end in the letters "id" without naming an
// identifier (valid, paid, grid, android, hybrid).
var nonIDWords = map[string]bool{
	"valid": true, "invalid": true, "paid": true, "prepaid": true,
	"grid": true, "grids": true, "android": true, "hybrid": true,
	"rapid": true, "fluid": true, "liquid": true, "solid": true,
	"pyramid": true, "squid": true, "candid": true, "vivid": true,
	"morbid": true, "orchid": true, "splendid": true, "intrepid": true,
}

// canonicalKey reduces a parameter name to its matching key:
// separators stripped, a trailing "id"/"ids" removed ("user_id",
// "userId" and "userIds" all become "user"), the bare name "id"
// staying "id". A resource name from a path segment ("orders",
// "companies") is singularised lightly ("order", "company") so
// it matches the parameter form.
func canonicalKey(name string) string {
	s := gluedName(name)
	if s == "id" || s == "ids" || s == "uuid" || s == "guid" ||
		s == "uuids" || s == "guids" {
		return "id"
	}
	if nonIDWords[s] || nonIDWords[singularise(s)] {
		// "pyramids" is the plural of a non-ID word, not
		// "pyram" + ids; it must match "pyramid_id".
		return singularise(s)
	}
	// A trailing uuid/guid is the same identifier marker
	// as id (isIDName already treats it so): user_uuid
	// and user_guid are the user parameter, not "useruu" /
	// "usergu" (2026-12-28 review).
	for _, suffix := range []string{"uuids", "guids", "uuid", "guid", "ids", "id"} {
		if strings.HasSuffix(s, suffix) && len(s) > len(suffix) {
			s = s[:len(s)-len(suffix)]
			break
		}
	}
	if s == "" {
		return "id"
	}
	return singularise(s)
}

// singularise lightly singularises a resource name, guarded so
// "address", "status", "class", "news" and "series" survive.
func singularise(s string) string {
	switch s {
	case "news", "series", "species":
		return s
	}
	if strings.HasSuffix(s, "ies") && len(s) > 4 {
		return s[:len(s)-3] + "y"
	}
	for _, suffix := range []string{"sses", "xes", "zes", "ches", "shes"} {
		if strings.HasSuffix(s, suffix) {
			return s[:len(s)-2]
		}
	}
	if strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") &&
		!strings.HasSuffix(s, "us") && !strings.HasSuffix(s, "is") && len(s) > 2 {
		return s[:len(s)-1]
	}
	return s
}

// isIDName reports whether a parameter name marks an identifier:
// the bare "id"/"ids", or a name ending in "id"/"ids"/"uuid"
// after normalisation, minus words that merely end in "id".
func isIDName(name string) bool {
	s := gluedName(name)
	if nonIDWords[s] || nonIDWords[singularise(s)] {
		return false
	}
	return s == "id" || s == "ids" || strings.HasSuffix(s, "id") ||
		strings.HasSuffix(s, "ids") || strings.HasSuffix(s, "uuid")
}

var (
	slugRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	signedNumRe = regexp.MustCompile(`^[+-]?\d+$`)
	hex32Re     = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	decimalRe   = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)
	integerCap  = 64 // digits; a longer numeric run is a token shape
)

// isOpaqueShaped reports whether a value is a UUID (braced or
// not) or a 24-hex ObjectId — an opaque ID under any name.
func isOpaqueShaped(value string) bool {
	v := foldValueString(value)
	if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
		v = v[1 : len(v)-1]
	}
	return uuidRe.MatchString(v) || objectIDRe.MatchString(v)
}

// integerDecimal renders an integer-valued decimal spelling
// (42, 42.0, 4.2e1, +42) as the integer, rejecting fractional
// values and exponents large enough to amplify a short input
// into a giant printed integer (1e100000).
func integerDecimal(value string) (string, bool) {
	if len(value) > 200 || !decimalRe.MatchString(value) {
		return "", false
	}
	mantissa := value
	if i := strings.IndexAny(value, "eE"); i >= 0 {
		mantissa = value[:i]
		zero := true
		for _, r := range mantissa {
			if r >= '1' && r <= '9' {
				zero = false
			}
		}
		if zero {
			return "0", true
		}
		exp := strings.TrimLeft(strings.TrimLeft(value[i+1:], "+-"), "0")
		if len(exp) > 3 {
			return "", false
		}
		n := 0
		for _, r := range exp {
			n = n*10 + int(r-'0')
		}
		if n > 200 {
			return "", false
		}
	}
	if rat, ok := new(big.Rat).SetString(value); ok && rat.IsInt() {
		return rat.Num().String(), true
	}
	return "", false
}

// isIDShaped reports whether a value looks like an object ID:
// an integer, a UUID, or a 24-hex ObjectId — the ownership
// module's rule. An over-long numeric run is a token shape,
// not an ID, however many leading zeros it hides behind the
// value itself is what is capped.
func isIDShaped(value string) bool {
	v := foldValueString(value)
	if isOpaqueShaped(v) {
		return true
	}
	if signedNumRe.MatchString(v) {
		return len(strings.TrimLeft(strings.TrimLeft(v, "+-"), "0")) <= integerCap
	}
	return false
}

// isSecretShapedValue reports whether a value is
// credential material wearing an ID name: user_id=<
// provider key> was collected and printed verbatim in
// Locations/Detail because a hyphenated slug is
// collectable by shape (2026-12-25 lane AI).
func isSecretShapedValue(v string) bool {
	lower := strings.ToLower(foldValueString(v))
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "npm_", "pypi-",
		"dop_v1_", "hf_", "-----begin", "whsec_", "xoxe-",
		"password=", "passwd=", "token=", "secret=", "api_key=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	// Cloud access-key shapes: AKIA/ASIA + 16, AIza + 35.
	upper := strings.ToUpper(foldValueString(v))
	if (strings.HasPrefix(upper, "AKIA") || strings.HasPrefix(upper, "ASIA")) &&
		len(upper) >= 20 {
		return true
	}
	if strings.HasPrefix(foldValueString(v), "AIza") && len(v) >= 30 {
		return true
	}
	return false
}

// isCollectableValue reports whether a value is identifier-shaped
// enough to collect and print: an integer, UUID, ObjectId, or a
// short slug. Controls, internal whitespace, a JWT shape and
// over-long opaque tokens under an id name are not collected.
// Padding around the value is trimmed before judging.
func isCollectableValue(value string) bool {
	v := foldValueString(value)
	if isSecretShapedValue(v) {
		return false
	}
	if isIDShaped(v) {
		return true
	}
	if n, ok := integerDecimal(v); ok {
		return len(strings.TrimLeft(n, "-")) <= integerCap
	}
	if len(v) == 0 || len(v) > 64 || !slugRe.MatchString(v) {
		return false
	}
	if strings.Count(v, ".") == 2 && len(v) > 40 {
		return false // JWT-shaped
	}
	// A long separator-free alphanumeric run is a token/hash
	// shape, not a slug (nanoid/cuid/ULID stay under the cap).
	if len(v) > 32 && !strings.ContainsAny(v, "-_.~") {
		return false
	}
	return true
}

// normaliseValue folds spellings of the same identifier: padding
// and fullwidth forms, UUID/ObjectId/32-hex case and braces,
// signed and leading-zero integers, and integer-valued decimal
// spellings (42.0 is 42, as a JSON number already was).
func normaliseValue(value string) string {
	v := foldValueString(value)
	if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") &&
		uuidRe.MatchString(v[1:len(v)-1]) {
		return strings.ToLower(v[1 : len(v)-1])
	}
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) || hex32Re.MatchString(v) {
		return strings.ToLower(v)
	}
	if signedNumRe.MatchString(v) {
		trimmed := strings.TrimLeft(strings.TrimLeft(v, "+-"), "0")
		if trimmed == "" {
			return "0"
		}
		if strings.HasPrefix(v, "-") {
			return "-" + trimmed
		}
		return trimmed
	}
	if n, ok := integerDecimal(v); ok {
		return n
	}
	return v
}

// collectableValues filters and normalises raw values.
func collectableValues(values []string) []string {
	out := []string{}
	for _, v := range values {
		if isCollectableValue(v) {
			out = append(out, normaliseValue(v))
		}
	}
	return distinct(out)
}

// maxDistinctValues bounds one printed value set: a
// conflict needs the distinct values, not ten thousand
// of them in a report line.
const maxDistinctValues = 128

// distinct returns the values deduplicated, in sorted
// order, capped at maxDistinctValues.
func distinct(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	if len(out) > maxDistinctValues {
		out = out[:maxDistinctValues]
	}
	return out
}

// scalarID renders a JSON scalar as an ID candidate when it is a
// string or an integer.
func scalarID(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		// Integer-valued numbers in any spelling (42, 42.0,
		// 4.2e1, a beyond-int64 snowflake) are the integer;
		// a fractional value is not an identifier, and a
		// huge exponent must not amplify into a giant
		// integer (integerDecimal bounds it).
		if len(v.String()) > 100 {
			return "", false
		}
		return integerDecimal(v.String())
	default:
		return "", false
	}
}

// normaliseURLString folds URL spellings that browsers and many
// servers treat as the same URL but url.Parse rejects or splits
// differently: tab/CR/LF anywhere are stripped (the WHATWG URL
// rule), surrounding padding is trimmed, and backslashes before
// the query/fragment act as slashes (authority and path).
func normaliseURLString(raw string) string {
	s := wsStripReplacer.Replace(raw)
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	cut := len(s)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		cut = i
	}
	return strings.ReplaceAll(s[:cut], `\`, "/") + s[cut:]
}

// pathSegments splits an escaped URL path into segment
// cores: matrix parameters ("1043;jsessionid=…") are
// stripped so the ID is seen and the matrix value never
// is, each segment is percent-decoded on its own (so an
// encoded %2F stays data inside one segment instead of
// forging a nested resource path), and dot segments are
// resolved the way servers resolve them.
func pathSegments(path string) []string {
	segments := []string{}
	for _, seg := range strings.Split(path, "/") {
		core := seg
		if i := strings.Index(core, ";"); i >= 0 {
			core = core[:i]
		}
		if decoded, err := url.PathUnescape(core); err == nil {
			core = decoded
		}
		switch core {
		case "":
			continue
		case ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, core)
	}
	return segments
}

// safeURL renders an exchange URL safe to print in a conflict:
// models.RedactURL drops query/fragment/userinfo and folds
// token-shaped segments, and on top of that a segment under a
// sensitive resource ("/sessions/<uuid>"), a matrix parameter
// value, an over-long segment and a JWT-shaped segment are
// redacted here, so credential material in the path cannot
// leak through a conflict triggered elsewhere. An unparseable
// URL renders empty rather than echoing the raw string.
// maxURLScan bounds one recorded URL scanned/rendered;
// maxBodyScan bounds one request body. Recordings past
// these are not identifier inventories, they are blobs.
const (
	maxURLScan  = 64 << 10
	maxBodyScan = 4 << 20
)

func safeURL(rawURL string) string {
	if len(rawURL) > maxURLScan {
		return ""
	}
	parsed, err := url.Parse(normaliseURLString(rawURL))
	if err != nil {
		return ""
	}
	if parsed.Path != "" {
		// Split the escaped path: parsed.Path is decoded,
		// so a %2F inside one segment printed as a forged
		// nested route (2026-12-23 review).
		parts := strings.Split(parsed.EscapedPath(), "/")
		prev := ""
		for i, seg := range parts {
			core := seg
			if j := strings.Index(core, ";"); j >= 0 {
				core = core[:j]
			}
			if decoded, err := url.PathUnescape(core); err == nil {
				core = decoded
			}
			redact := core != "" && (isSensitiveName(prev) ||
				isSecretShapedValue(core) ||
				len(core) > 64 ||
				strings.ContainsAny(core, `/\`) ||
				strings.Count(core, ".") == 2 && len(core) > 40)
			if j := strings.Index(core, "="); j > 0 && isSensitiveName(core[:j]) {
				redact = true
			}
			if redact {
				parts[i] = "{redacted}"
			} else {
				parts[i] = core
			}
			prev = core
		}
		parsed.Path = strings.Join(parts, "/")
		parsed.RawPath = ""
	}
	out := models.RedactURL(parsed.String())
	out = strings.ReplaceAll(out, "%7Bredacted%7D", "{redacted}")
	out = strings.ReplaceAll(out, "%7bredacted%7d", "{redacted}")
	return out
}

// observePath collects ID-shaped URL path segments. The parameter
// name is the preceding segment ("/api/orders/1043" -> "orders");
// a leading ID with no preceding segment is named "id". An ID
// under a session/token resource segment is credential material,
// never an observation. Only the innermost ID segment is marked
// pathLast: a bare `id` elsewhere names that resource, not every
// resource in a nested path.
var prefixedIDRe = regexp.MustCompile(`^[A-Za-z]{2,}[-_]\d+$`)

// pathIDValue judges one path segment as an object ID
// and returns its value: numeric/UUID/ObjectId, 32-hex,
// prefixed sequential (doc-42), and an ID carrying a
// .json extension or :action suffix. Pagination
// prefixes (page-2) are not objects (2026-12-25 lane
// AI: /documents/doc-42 vs ?document_id=doc-99 was
// invisible while the same values in query/body counted).
func pathIDValue(seg string) (string, bool) {
	if isIDShaped(seg) || hex32Re.MatchString(seg) {
		return normaliseValue(seg), true
	}
	if prefixedIDRe.MatchString(seg) {
		prefix := seg[:strings.IndexAny(seg, "-_")]
		if strings.EqualFold(prefix, "page") ||
			strings.EqualFold(prefix, "pagination") {
			return "", false
		}
		return seg, true
	}
	for _, sep := range []string{":", "."} {
		if i := strings.LastIndex(seg, sep); i > 0 {
			head, tail := seg[:i], seg[i+1:]
			if tail != "" && strings.IndexFunc(tail, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
			}) < 0 {
				if v, ok := pathIDValue(head); ok {
					return v, true
				}
			}
		}
	}
	return "", false
}

func observePath(rawURL string, out *[]observation) {
	if len(rawURL) > maxURLScan {
		return
	}
	parsed, err := url.Parse(normaliseURLString(rawURL))
	if err != nil {
		return
	}
	segments := pathSegments(parsed.EscapedPath())
	lastID := -1
	for i, seg := range segments {
		if _, ok := pathIDValue(seg); ok {
			lastID = i
		}
	}
	for i, seg := range segments {
		value, ok := pathIDValue(seg)
		if !ok {
			continue
		}
		name := "id"
		if i > 0 {
			name = segments[i-1]
		}
		if isSensitiveName(name) {
			continue
		}
		*out = append(*out, observation{
			keys:      []string{canonicalKey(name)},
			location:  "path",
			fieldPath: "/" + name + "/" + seg,
			values:    []string{value},
			fromPath:  true,
			pathLast:  i == lastID,
		})
	}
}

// normaliseParamName folds bracket parameter spellings:
// user_id[] and user_id[0] are user_id, user[id] is user_id.
// A nested wrapper around an identifier field names that
// field, exactly as the JSON wrapper spelling does:
// data[user_id] and payload[user][id] are user_id, and a
// bare id under a wrapper envelope (data[id]) is the bare
// id itself — gluing the wrapper on (data_user_id)
// canonicalised it to a different parameter and hid the
// conflict (2026-12-29b). The dot-wrapper spelling of the
// same nested binding (data.user_id, payload.user.id,
// data.id) names the same field (2026-12-29c). A sensitive
// segment anywhere in the spelling keeps the glued form,
// so the sensitive check still sees it and nothing is
// collected.
func normaliseParamName(name string) string {
	name = strings.TrimSpace(foldNameString(name))
	var outer string
	inners := []string{}
	if open := strings.Index(name, "["); open >= 0 {
		outer = name[:open]
		rest := name[open:]
		for strings.HasPrefix(rest, "[") {
			close := strings.Index(rest, "]")
			if close < 0 {
				break
			}
			inners = append(inners, rest[1:close])
			rest = rest[close+1:]
		}
	} else if strings.Contains(name, ".") {
		parts := strings.Split(name, ".")
		outer, inners = parts[0], parts[1:]
	} else {
		return name
	}
	parts := []string{}
	for _, inner := range inners {
		if inner == "" || numericRe.MatchString(inner) {
			continue
		}
		parts = append(parts, inner)
	}
	if len(parts) > 0 && !isSensitiveName(outer) {
		sensitive := false
		for _, part := range parts[:len(parts)-1] {
			if isSensitiveName(part) {
				sensitive = true
			}
		}
		last := parts[len(parts)-1]
		switch {
		case sensitive:
		case isIDName(last) && canonicalKey(last) != "id":
			// data[user_id], order[user_id]: the inner
			// field names its own resource.
			return last
		case canonicalKey(last) == "id" && len(parts) > 1:
			// payload[user][id]: resource + bare id.
			return parts[len(parts)-2] + "_" + last
		case canonicalKey(last) == "id" &&
			wrapperParents[canonicalKey(outer)]:
			// data[id]: the envelope's bare id.
			return last
		}
	}
	for _, inner := range parts {
		outer += "_" + inner
	}
	return outer
}

// parsePairs parses query/form pairs tolerantly: ';' separates
// pairs as '&' does, and one malformed pair (a bad escape) does
// not discard the rest.
func parsePairs(raw string) map[string][]string {
	pairs, _ := url.ParseQuery(strings.ReplaceAll(raw, ";", "&"))
	return pairs
}

// observePairs collects ID-shaped parameters from parsed
// query/form pairs, keeping duplicate occurrences.
func observePairs(pairs map[string][]string, location string, out *[]observation) {
	names := make([]string, 0, len(pairs))
	for name := range pairs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, rawName := range names {
		if len(rawName) > 512 {
			continue // no benign parameter name is this long
		}
		name := normaliseParamName(rawName)
		if isSensitiveName(name) {
			continue
		}
		rawValues := pairs[rawName]
		// An ID parameter is one whose name marks an identifier,
		// or whose values are ID-shaped (opaque IDs travel under
		// arbitrary names). Bare numerics under a non-ID name
		// (page=2, limit=10) are pagination, not identifiers.
		shaped := false
		for _, v := range rawValues {
			if isOpaqueShaped(v) {
				shaped = true
			}
		}
		if !isIDName(name) && !shaped {
			continue
		}
		// A comma list under an ID name is a list of
		// IDs (user_id=42,99), exactly as secondpath
		// reads it; as one slug it was uncollectable
		// and the ambiguity was invisible.
		if isIDName(name) {
			split := []string{}
			for _, v := range rawValues {
				split = append(split, strings.Split(v, ",")...)
			}
			rawValues = split
		}
		values := collectableValues(rawValues)
		if len(values) == 0 {
			continue
		}
		key := canonicalKey(name)
		*out = append(*out, observation{
			keys:      []string{key},
			location:  location,
			fieldPath: rawName,
			values:    values,
			bareID:    key == "id",
		})
	}
}

// observeQuery collects ID-shaped query parameters,
// including matrix parameters (;order_id=1044 on a path
// segment), which carry an identifier from the client
// exactly like the query string and were invisible here
// while tenantid already inventoried them
// (2026-12-23 review). Matrix pairs are reported under
// the query location. In a matrix parameter '+' is a
// literal plus, not a space, so pairs are decoded with
// PathUnescape rather than ParseQuery.
func observeQuery(rawURL string, out *[]observation) {
	if len(rawURL) > maxURLScan {
		return
	}
	parsed, err := url.Parse(normaliseURLString(rawURL))
	if err != nil {
		return
	}
	observePairs(parsePairs(parsed.RawQuery), "query", out)
	matrix := map[string][]string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		i := strings.Index(seg, ";")
		if i < 0 {
			continue
		}
		for _, pair := range strings.FieldsFunc(seg[i+1:], func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			name, err1 := url.PathUnescape(name)
			value, err2 := url.PathUnescape(value)
			if err1 != nil || err2 != nil {
				continue
			}
			matrix[name] = append(matrix[name], value)
		}
	}
	if len(matrix) > 0 {
		observePairs(matrix, "query", out)
	}
}

// observeJSONField records one JSON object field as an
// observation when it is ID-shaped. An array value under
// an ID-like key — or an array of opaque IDs under any
// key, the scalar rule — with more than one distinct ID
// is kept as an array observation (the batch shape);
// nested arrays flatten, so [[1,2]] is the same batch.
// A sensitive key is never an observation, and neither
// is a bare id nested under a sensitive parent object.
func observeJSONField(key string, item any, path, parentKey, listScope string, out *[]observation) {
	ckey := canonicalKey(key)
	if isSensitiveName(key) || ckey == "id" && isSensitiveName(parentKey) {
		return
	}
	childPath := key
	if path != "" {
		childPath = path + "." + key
	}
	if arr, ok := item.([]any); ok {
		ids, opaque := collectArrayIDs(arr, 0)
		if len(distinct(ids)) > 1 && (isIDName(key) || opaque) {
			*out = append(*out, observation{
				keys:      []string{ckey},
				location:  "body",
				fieldPath: childPath,
				scope:     path,
				values:    distinct(ids),
				isArray:   true,
				bareID:    ckey == "id",
				parentKey: parentKey,
				listScope: listScope,
			})
		}
		return
	}
	if value, ok := scalarID(item); ok && isCollectableValue(value) {
		// A UUID/ObjectId-shaped string under any name
		// is an opaque ID; a plain value needs an
		// ID-shaped name.
		if isIDName(key) || isOpaqueShaped(value) {
			*out = append(*out, observation{
				keys:      []string{ckey},
				location:  "body",
				fieldPath: childPath,
				scope:     path,
				values:    []string{normaliseValue(value)},
				bareID:    ckey == "id",
				parentKey: parentKey,
				listScope: listScope,
			})
		}
	}
}

// collectArrayIDs flattens nested arrays collecting
// collectable scalar IDs, reporting whether every ID
// collected is opaque-shaped (UUID/ObjectId). The scan
// is element-capped: a batch shape needs two distinct
// IDs, not a million.
func collectArrayIDs(arr []any, depth int) ([]string, bool) {
	ids := []string{}
	opaque := true
	seen := 0
	var walk func(items []any, depth int)
	walk = func(items []any, depth int) {
		for _, elem := range items {
			if seen >= 4096 || depth > 512 {
				return
			}
			seen++
			if nested, ok := elem.([]any); ok {
				walk(nested, depth+1)
				continue
			}
			if value, ok := scalarID(elem); ok && isCollectableValue(value) {
				if !isOpaqueShaped(value) {
					opaque = false
				}
				ids = append(ids, normaliseValue(value))
			}
		}
	}
	walk(arr, depth)
	return ids, opaque && len(ids) > 0
}

// jsonScanner walks a validated JSON body preserving
// duplicate object keys: {"user_id":1,"user_id":2} is
// the JSON form of parameter pollution (first-wins and
// last-wins parsers disagree), and a map-based parse
// silently keeps only one value. List items share the
// list's field path but each element carries its own
// listScope, so a list of objects each with its own id
// is not a duplicate.
type jsonScanner struct {
	s   string
	i   int
	out *[]observation
}

func (sc *jsonScanner) skipWS() {
	for sc.i < len(sc.s) {
		switch sc.s[sc.i] {
		case ' ', '\t', '\n', '\r':
			sc.i++
		default:
			return
		}
	}
}

// value consumes one JSON value, recording observations
// inside it, and returns a scalar/array representation
// of it for the containing field (nil for objects,
// booleans and null).
func (sc *jsonScanner) value(path, parentKey, listScope string) any {
	sc.skipWS()
	if sc.i >= len(sc.s) {
		return nil
	}
	switch c := sc.s[sc.i]; {
	case c == '{':
		sc.object(path, parentKey, listScope)
		return nil
	case c == '[':
		sc.i++
		elems := []any{}
		for index := 0; ; index++ {
			sc.skipWS()
			if sc.i >= len(sc.s) {
				return elems
			}
			if sc.s[sc.i] == ']' {
				sc.i++
				return elems
			}
			elemScope := fmt.Sprintf("%s/%s[%d]", listScope, path, index)
			elems = append(elems, sc.value(path, parentKey, elemScope))
			sc.skipWS()
			if sc.i < len(sc.s) && sc.s[sc.i] == ',' {
				sc.i++
			}
		}
	case c == '"':
		return sc.str()
	case c == 't':
		sc.literal("true")
		return true
	case c == 'f':
		sc.literal("false")
		return false
	case c == 'n':
		sc.literal("null")
		return nil
	default:
		start := sc.i
		for sc.i < len(sc.s) &&
			strings.ContainsRune("-+0123456789.eE", rune(sc.s[sc.i])) {
			sc.i++
		}
		if sc.i == start {
			sc.i++ // never stall on unexpected input
			return nil
		}
		return json.Number(sc.s[start:sc.i])
	}
}

func (sc *jsonScanner) object(path, parentKey, listScope string) {
	sc.i++ // consume '{'
	for {
		sc.skipWS()
		if sc.i >= len(sc.s) {
			return
		}
		if sc.s[sc.i] == '}' {
			sc.i++
			return
		}
		if sc.s[sc.i] != '"' {
			sc.i++ // never stall on unexpected input
			continue
		}
		key := sc.str()
		sc.skipWS()
		if sc.i < len(sc.s) && sc.s[sc.i] == ':' {
			sc.i++
		}
		childPath := key
		if path != "" {
			childPath = path + "." + key
		}
		// A wrapper envelope inside a sensitive object
		// does not rename whose id it carries:
		// {"session":{"data":{"id":…}}} is still the
		// session id, so the sensitive parent sticks
		// through wrapper keys (2026-12-28c review). A
		// named resource key does rename it
		// ({"session":{"user":{"id":…}}} is the user's).
		childParent := key
		if wrapperParents[canonicalKey(key)] && isSensitiveName(parentKey) {
			childParent = parentKey
		}
		item := sc.value(childPath, childParent, listScope)
		observeJSONField(key, item, path, parentKey, listScope, sc.out)
		sc.skipWS()
		if sc.i < len(sc.s) && sc.s[sc.i] == ',' {
			sc.i++
		}
	}
}

// str consumes one JSON string and returns its decoded
// value, so "user_id" and "user\u005fid" are the same key.
func (sc *jsonScanner) str() string {
	start := sc.i
	sc.i++ // consume opening quote
	for sc.i < len(sc.s) {
		switch sc.s[sc.i] {
		case '\\':
			sc.i += 2
		case '"':
			sc.i++
			var decoded string
			if err := json.Unmarshal([]byte(sc.s[start:sc.i]), &decoded); err == nil {
				return decoded
			}
			return sc.s[start+1 : sc.i-1]
		default:
			sc.i++
		}
	}
	return sc.s[start+1:]
}

func (sc *jsonScanner) literal(word string) {
	if strings.HasPrefix(sc.s[sc.i:], word) {
		sc.i += len(word)
	} else {
		sc.i++
	}
}

// jsonTooDeep reports whether a JSON body nests deeper than any
// benign recording, scanned without parsing so neither the
// parser nor the walker recurses without bound on hostile input.
func jsonTooDeep(body string) bool {
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > 512 {
				return true
			}
		case '}', ']':
			depth--
		}
	}
	return false
}

var (
	xmlFieldRe      = regexp.MustCompile(`<(?:[A-Za-z][A-Za-z0-9_.\-]*:)?([A-Za-z][A-Za-z0-9_.\-]*)(?:\s[^>]*)?>(?:<!\[CDATA\[)?([^<]*?)(?:\]\]>)?</(?:[A-Za-z][A-Za-z0-9_.\-]*:)?[A-Za-z][^>]*>`)
	xmlAttrRe       = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.\-]*(?::[A-Za-z][A-Za-z0-9_.\-]*)?)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	multipartNameRe = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*?\bname=(?:"([^"]*)"|'([^']*)'|([^;\r\n]+))`)
)

// observeXMLBody collects ID-shaped parameters from an
// XML body: element text (<user_id>99</user_id>,
// namespaced and CDATA spellings included) and
// attribute carriers (<order user_id="99"/>), the same
// carriers webhook reads (2026-12-29).
func observeXMLBody(body string, out *[]observation) {
	pairs := map[string][]string{}
	for _, m := range xmlFieldRe.FindAllStringSubmatch(body, -1) {
		value := html.UnescapeString(strings.TrimSpace(
			strings.TrimSuffix(strings.TrimSpace(m[2]), "]]>")))
		pairs[m[1]] = append(pairs[m[1]], value)
	}
	for _, m := range xmlAttrRe.FindAllStringSubmatch(body, -1) {
		name := m[1]
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[i+1:]
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		pairs[name] = append(pairs[name],
			html.UnescapeString(strings.TrimSpace(value)))
	}
	observePairs(pairs, "body", out)
}

// observeMultipartBody collects ID-shaped parameters
// from a multipart/form-data body: each part's field
// name and text value. File parts are skipped — an
// upload's content is not a field value (2026-12-29).
func observeMultipartBody(body string, out *[]observation) {
	pairs := map[string][]string{}
	for _, loc := range multipartNameRe.FindAllStringSubmatchIndex(body, -1) {
		lineEnd := strings.IndexAny(body[loc[0]:], "\r\n")
		if lineEnd < 0 {
			continue
		}
		if strings.Contains(
			strings.ToLower(body[loc[0]:loc[0]+lineEnd]), "filename=") {
			continue
		}
		rest := body[loc[1]:]
		blank := strings.Index(rest, "\r\n\r\n")
		skip := 4
		if blank < 0 {
			blank, skip = strings.Index(rest, "\n\n"), 2
		}
		if blank < 0 {
			continue
		}
		value := rest[blank+skip:]
		if i := strings.Index(value, "\r\n--"); i >= 0 {
			value = value[:i]
		} else if i := strings.Index(value, "\n--"); i >= 0 {
			value = value[:i]
		}
		name := ""
		for g := 1; g <= 3; g++ {
			if loc[2*g] >= 0 {
				name = strings.TrimSpace(body[loc[2*g]:loc[2*g+1]])
			}
		}
		pairs[name] = append(pairs[name], strings.TrimSpace(value))
	}
	observePairs(pairs, "body", out)
}

// observeBody collects ID-shaped parameters from the request
// body: JSON bodies are walked, XML and multipart bodies
// are read by field, and anything else that parses as
// form-encoded pairs is treated as a form body. A body that is
// none of those yields nothing.
func observeBody(body string, out *[]observation) {
	if len(body) > maxBodyScan {
		return
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if jsonTooDeep(trimmed) {
			return
		}
		if _, err := jsonx.Parse([]byte(trimmed)); err != nil {
			return
		}
		// The body is valid JSON; walk the raw text so
		// duplicate object keys survive as observations.
		scanner := &jsonScanner{s: trimmed, out: out}
		scanner.value("", "", "")
		return
	}
	if strings.HasPrefix(trimmed, "<") {
		observeXMLBody(trimmed, out)
		return
	}
	if strings.Contains(strings.ToLower(trimmed), "content-disposition:") {
		observeMultipartBody(trimmed, out)
		return
	}
	observePairs(parsePairs(trimmed), "body", out)
}

// observeExchange collects every ID-shaped parameter sighting in
// one exchange, in location order (path, query, body).
func observeExchange(exchange models.Exchange) []observation {
	observations := []observation{}
	observePath(exchange.URL, &observations)
	observeQuery(exchange.URL, &observations)
	observeBody(exchange.RequestBody, &observations)
	return observations
}

// wrapperParents are JSON wrapper keys whose bare id is the
// resource id itself ({"data":{"id":…}}), not a "data" resource.
var wrapperParents = map[string]bool{
	"data": true, "result": true, "item": true, "record": true,
	"object": true, "response": true, "payload": true, "entry": true,
	// GraphQL envelopes: {"variables":{"id":…}} and
	// {"input":{"id":…}} carry the resource id itself.
	// Keys are canonical forms ("variables" -> "variable").
	"variable": true, "input": true,
}

// cleanLabel sanitises an identity label for output:
// padding trimmed, whitespace runs (including newlines)
// collapsed to one space, format and control characters
// (an ANSI escape above all) dropped, and length capped,
// so a padded or hostile label cannot inject extra
// report lines or terminal escapes.
func cleanLabel(label string) string {
	var b strings.Builder
	for _, r := range label {
		switch {
		case isFormatRune(r):
			continue
		case r < 0x20 || r >= 0x7f && r <= 0x9f:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	joined := strings.Join(strings.Fields(b.String()), " ")
	if runes := []rune(joined); len(runes) > 128 {
		joined = strings.TrimSpace(string(runes[:128]))
	}
	return joined
}

// cleanIdentityLabel is cleanLabel plus redaction: an
// email-, secret- or token-shaped or oversized identity
// label never prints, redacting with a hash suffix so
// distinct labels stay distinct (2026-12-23 review;
// tenantid wave5A precedent).
func cleanIdentityLabel(label string) string {
	joined := cleanLabel(label)
	lower := strings.ToLower(joined)
	secret := strings.ContainsAny(joined, ",;@=") ||
		models.IsTokenPathSegment(joined) ||
		len([]rune(joined)) > 64
	if !secret {
		for _, prefix := range []string{
			"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
			"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
			"xoxp-", "xoxa-", "xoxr-", "xoxs-", "npm_", "pypi-",
			"dop_v1_", "hf_", "-----begin", "whsec_", "xoxe-",
			"password=", "passwd=", "token=", "secret=", "api_key=",
		} {
			if strings.Contains(lower, prefix) {
				secret = true
				break
			}
		}
	}
	if isSecretShapedValue(joined) {
		secret = true
	}
	if secret {
		sum := sha256.Sum256([]byte(lower))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return joined
}

// cleanMethod normalises an HTTP method for output: the
// first whitespace-delimited token, token characters
// only, upper-cased and capped (" get\nFAKE" is GET, a
// control glued inside the token ends it).
func cleanMethod(method string) string {
	fields := strings.Fields(cleanLabel(method))
	if len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range fields[0] {
		r = nameFold(r)
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", r):
			b.WriteRune(r)
		default:
			// A non-token character ends the method.
			if b.Len() > 0 {
				return capMethod(b.String())
			}
		}
	}
	return capMethod(b.String())
}

func capMethod(method string) string {
	if len(method) > 32 {
		return method[:32]
	}
	return method
}

// conflictSignature identifies a conflict by everything it
// prints, for deduplication and deterministic ordering.
func conflictSignature(c Conflict) string {
	parts := []string{c.Kind, c.Parameter}
	for _, loc := range locationOrder {
		if values, ok := c.Locations[loc]; ok {
			parts = append(parts, loc+"="+strings.Join(values, ","))
		}
	}
	return strings.Join(parts, "|")
}

// FindConflicts inventories identifier conflicts across the
// exchanges, in exchange order, then by kind (cross-location,
// duplicate-param, array-id) and parameter name. Exchanges with
// no ID-shaped parameters produce nothing.
func FindConflicts(exchanges []models.Exchange) []Conflict {
	conflicts := []Conflict{}
	kindRank := map[string]int{
		KindCrossLocation:  0,
		KindDuplicateParam: 1,
		KindArrayID:        2,
	}
	for i, exchange := range exchanges {
		observations := observeExchange(exchange)
		if len(observations) == 0 {
			continue
		}
		identity := cleanIdentityLabel(exchange.IdentityLabel)
		method := cleanMethod(exchange.Method)
		safe := safeURL(exchange.URL)
		// Resolve bare id sightings to the resource they name:
		// nested under a named object, that object
		// ({"user":{"id":…}} is the user parameter, so it
		// neither matches an order path nor duplicates an
		// order id); at the top level or under a wrapper,
		// the innermost path resource. Grouping the path ID
		// under both its resource and "id" instead reported
		// one ambiguity twice and matched a bare id against
		// every nested path resource.
		lastPathKey := ""
		for _, obs := range observations {
			if obs.pathLast {
				lastPathKey = obs.keys[0]
			}
		}
		effectiveKey := func(obs observation) string {
			if !obs.bareID {
				return obs.keys[0]
			}
			if obs.parentKey != "" &&
				!wrapperParents[canonicalKey(obs.parentKey)] {
				return canonicalKey(obs.parentKey)
			}
			if lastPathKey != "" {
				return lastPathKey
			}
			return "id"
		}
		// Group observations by canonical key.
		byKey := map[string][]observation{}
		keyOrder := []string{}
		for _, obs := range observations {
			key := effectiveKey(obs)
			if _, ok := byKey[key]; !ok {
				keyOrder = append(keyOrder, key)
			}
			byKey[key] = append(byKey[key], obs)
		}
		sort.Strings(keyOrder)
		found := []Conflict{}
		for _, key := range keyOrder {
			obs := byKey[key]
			// Per-location values for this key.
			byLocation := map[string][]string{}
			for _, o := range obs {
				byLocation[o.location] = append(byLocation[o.location], o.values...)
			}
			for loc := range byLocation {
				byLocation[loc] = distinct(byLocation[loc])
			}
			// Array shape first: any array observation with
			// more than one distinct ID.
			for _, o := range obs {
				if o.isArray && len(o.values) > 1 {
					found = append(found, Conflict{
						ExchangeIndex: i,
						IdentityLabel: identity,
						Method:        method,
						URL:           safe,
						Parameter:     key,
						Kind:          KindArrayID,
						Locations:     map[string][]string{"body": o.values},
					})
				}
			}
			// Duplicate shape: the query or body carrying more
			// than one distinct value for the key. The path is
			// excluded — a nested path carries two resource ids
			// by design — a bare body "id" with no resource
			// identity is judged within its parent object, and
			// each list element is its own object, so
			// {"items":[{"id":1},{"id":2}]} is two records, not
			// a duplicate. Aliased named keys at any body level
			// outside a list still count.
			for _, loc := range []string{"query", "body"} {
				groups := map[string][]string{}
				groupOrder := []string{}
				for _, o := range obs {
					if o.location != loc {
						continue
					}
					scope := o.listScope
					if loc == "body" && o.bareID && key == "id" {
						scope += "|" + o.scope
					}
					if _, ok := groups[scope]; !ok {
						groupOrder = append(groupOrder, scope)
					}
					groups[scope] = append(groups[scope], o.values...)
				}
				sort.Strings(groupOrder)
				for _, scope := range groupOrder {
					values := distinct(groups[scope])
					if len(values) <= 1 {
						continue
					}
					// An array observation already reported
					// this location's multiplicity; do not
					// double-report it.
					arrayReported := false
					for _, o := range obs {
						if o.isArray && o.location == loc {
							arrayReported = true
						}
					}
					if arrayReported {
						continue
					}
					found = append(found, Conflict{
						ExchangeIndex: i,
						IdentityLabel: identity,
						Method:        method,
						URL:           safe,
						Parameter:     key,
						Kind:          KindDuplicateParam,
						Locations:     map[string][]string{loc: values},
					})
				}
			}
			// Cross-location shape: two or more locations with
			// values that are not all the same single value.
			if len(byLocation) >= 2 {
				all := []string{}
				for _, values := range byLocation {
					all = append(all, values...)
				}
				if len(distinct(all)) > 1 {
					locations := map[string][]string{}
					for loc, values := range byLocation {
						locations[loc] = values
					}
					found = append(found, Conflict{
						ExchangeIndex: i,
						IdentityLabel: identity,
						Method:        method,
						URL:           safe,
						Parameter:     key,
						Kind:          KindCrossLocation,
						Locations:     locations,
					})
				}
			}
		}
		// Identical conflicts (the same ambiguity spelled
		// through aliased keys or repeated list elements) are
		// one signal, and ordering must not depend on input
		// key/query order: sort by kind, parameter, then the
		// full printed signature.
		seen := map[string]bool{}
		deduped := found[:0]
		for _, c := range found {
			sig := conflictSignature(c)
			if !seen[sig] {
				seen[sig] = true
				deduped = append(deduped, c)
			}
		}
		found = deduped
		sort.SliceStable(found, func(a, b int) bool {
			if kindRank[found[a].Kind] != kindRank[found[b].Kind] {
				return kindRank[found[a].Kind] < kindRank[found[b].Kind]
			}
			if found[a].Parameter != found[b].Parameter {
				return found[a].Parameter < found[b].Parameter
			}
			return conflictSignature(found[a]) < conflictSignature(found[b])
		})
		conflicts = append(conflicts, found...)
	}
	return conflicts
}
