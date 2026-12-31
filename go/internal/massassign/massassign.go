// Package massassign is the mass-assignment prober: property-level
// authorisation (BOPLA) (Go port).
//
// OWASP API3:2023 covers the property level of authorisation: an API
// can enforce object-level checks correctly and still let a caller
// write properties the server should own — `role`, `is_admin`,
// `balance` — when it binds the whole request body onto the stored
// object (mass assignment, CWE-915).
//
// The prober tests exactly that, with the project's canary
// discipline applied to properties instead of objects:
//
// 1. Take a recorded update (POST/PUT/PATCH with a JSON body) that
// an identity made against its own object.
// 2. For each candidate privileged property, resend the update with
// that property injected, carrying a unique planted value.
// 3. Re-read the object as the same identity and compare: the
// verdict is "stored" only if the planted value actually persisted.
//
// The verdict is a deterministic re-read comparison — no similarity
// scoring, no LLM. A lenient 2xx that stored nothing is
// "not_stored", never a finding. Only the identity's own objects
// are ever written to: the update exchange must belong to the
// recorder's identity, and every request goes through the Recorder,
// so the scope guard runs before any traffic. What this module
// returns are verified probe outcomes; whether a "stored" outcome
// becomes a Finding is the Oracle's call (Week 4), under the same
// reproduction rule as every other class.
//
// Mirrors b0la_hunt3r/massassign.py.
package massassign

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// updateMethods are the HTTP methods a recorded update may use.
var updateMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true}

// Probe caps (2026-12-19): a run is a handful of candidate
// properties against one object; an accidental huge list or
// field name must not flood the target.
const (
	maxProbes     = 512
	maxFieldRunes = 128
)

// Candidate privileged properties, grouped by the type of value a
// binder would have to accept. String fields get the run's unique
// marker as their planted value; boolean fields get True; numeric
// fields get a distinctive number derived from the marker.
var (
	stringFields = []string{"role", "status", "plan", "tier", "account_type", "accountType", "user_type", "userType", "owner_id", "ownerId", "tenant_id", "tenantId"}
	boolFields   = []string{"is_admin", "isAdmin", "admin", "verified", "is_verified", "isVerified", "is_staff", "isStaff", "is_superuser", "isSuperuser"}
	numberFields = []string{"balance", "credit", "discount", "discount_percentage", "discountPercentage", "price"}
)

// NewRunMarker returns a short unique marker identifying one
// prober run, e.g. 'b0la-9f3ac21e'. Planted string values carry it,
// so a value found on re-read can only have come from this run's
// injection.
func NewRunMarker() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is unrecoverable; fall back to a
		// zero marker rather than a predictable one.
		return "b0la-0000000000000000"
	}
	return "b0la-" + hex.EncodeToString(b[:])
}

// DefaultProbes returns the default candidate privileged
// properties for one run.
//
// String values are the run marker itself; the numeric value is a
// distinctive integer derived from the marker, so every planted
// value is unique to the run and recognisable on re-read.
func DefaultProbes(runMarker string) []models.PropertyProbe {
	probes := make([]models.PropertyProbe, 0, len(stringFields)+len(boolFields)+len(numberFields))
	for _, field := range stringFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: runMarker})
	}
	for _, field := range boolFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: true})
	}
	suffix := runMarker
	if i := strings.LastIndex(runMarker, "-"); i >= 0 {
		suffix = runMarker[i+1:]
	}
	// Unsigned: a 16-hex-digit marker suffix overflows a
	// signed parse for half of all markers, which used to
	// collapse the numeric plant to a constant (wave 41).
	hexValue, err := strconv.ParseUint(suffix, 16, 64)
	if err != nil {
		hexValue = 0
	}
	number := 700000 + int(hexValue%99999)
	for _, field := range numberFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: number})
	}
	return probes
}

// ValuesEqual is the strict comparison of a planted value against
// a re-read value.
//
// Booleans only equal booleans (in Python `True == 1`, and a JSON
// `1` must not confirm a planted `true`); ints and floats compare
// numerically (JSON may return either for the same stored number);
// everything else uses plain equality.
func ValuesEqual(planted, found any) bool {
	return valuesEqualDepth(planted, found, 32)
}

func valuesEqualDepth(planted, found any, depth int) bool {
	plantedBool, plantedIsBool := planted.(bool)
	foundBool, foundIsBool := found.(bool)
	if plantedIsBool || foundIsBool {
		return plantedIsBool && foundIsBool && plantedBool == foundBool
	}
	if isNumber(planted) && isNumber(found) {
		return numbersEqual(planted, found)
	}
	if depth <= 0 {
		return reflect.DeepEqual(planted, found)
	}
	// Composite planted values compare element-wise, so a
	// numeric element matches its json.Number re-read form
	// (wave 41).
	if plantedSlice, ok := planted.([]any); ok {
		foundSlice, ok := found.([]any)
		if !ok || len(plantedSlice) != len(foundSlice) {
			return false
		}
		for i := range plantedSlice {
			if !valuesEqualDepth(plantedSlice[i], foundSlice[i], depth-1) {
				return false
			}
		}
		return true
	}
	plantedMap, plantedIsMap := asStringMap(planted)
	foundMap, foundIsMap := asStringMap(found)
	if plantedIsMap || foundIsMap {
		if !plantedIsMap || !foundIsMap || len(plantedMap) != len(foundMap) {
			return false
		}
		for key, value := range plantedMap {
			other, ok := foundMap[key]
			if !ok || !valuesEqualDepth(value, other, depth-1) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(planted, found)
}

func asStringMap(value any) (map[string]any, bool) {
	switch v := value.(type) {
	case map[string]any:
		return v, true
	case *jsonx.Object:
		return v.Values, true
	default:
		return nil, false
	}
}

func isNumber(v any) bool {
	switch v.(type) {
	case json.Number,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return true
	default:
		return false
	}
}

// validJSONNumber reports whether s is a syntactically valid
// JSON number. big.Rat alone accepts spellings JSON forbids
// ("01", "+1", "0x1", fractions), which must never confirm a
// planted value (2026-12-19).
func validJSONNumber(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) {
		return false
	}
	if s[i] == '0' {
		i++
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || s[i] < '0' || s[i] > '9' {
			return false
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i == len(s)
}

// hugeNumberSpelling reports whether a valid JSON number is
// too large to expand into a big.Rat safely (a re-read body
// carrying 1e100000000 must not force an unbounded rational).
// Such spellings compare by exact string only: identical
// confirms, merely-equal spellings do not (safe direction).
func hugeNumberSpelling(s string) bool {
	if len(s) > 128 {
		return true
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp := strings.TrimLeft(s[i+1:], "+-")
		exp = strings.TrimLeft(exp, "0")
		if len(exp) > 4 {
			return true
		}
	}
	return false
}

func numbersEqual(a, b any) bool {
	// Non-finite floats are not JSON values and never
	// confirm storage, not even against themselves.
	// An invalid json.Number spelling can only come from a
	// hand-built value, never a parsed re-read; it equates
	// only with itself verbatim.
	for _, v := range []any{a, b} {
		if n, ok := v.(json.Number); ok && !validJSONNumber(n.String()) {
			an, aOK := a.(json.Number)
			bn, bOK := b.(json.Number)
			return aOK && bOK && an.String() == bn.String()
		}
	}
	for _, v := range []any{a, b} {
		switch n := v.(type) {
		case float32:
			if math.IsNaN(float64(n)) || math.IsInf(float64(n), 0) {
				return false
			}
		case float64:
			if math.IsNaN(n) || math.IsInf(n, 0) {
				return false
			}
		}
	}
	as, bs := numberString(a), numberString(b)
	if hugeNumberSpelling(as) || hugeNumberSpelling(bs) {
		return as == bs
	}
	ar, aOK := new(big.Rat).SetString(as)
	br, bOK := new(big.Rat).SetString(bs)
	if aOK && bOK {
		return ar.Cmp(br) == 0
	}
	return as == bs
}

func numberString(v any) string {
	switch n := v.(type) {
	case json.Number:
		return n.String()
	case int:
		return strconv.Itoa(n)
	case int8:
		return strconv.FormatInt(int64(n), 10)
	case int16:
		return strconv.FormatInt(int64(n), 10)
	case int32:
		return strconv.FormatInt(int64(n), 10)
	case int64:
		return strconv.FormatInt(n, 10)
	case uint:
		return strconv.FormatUint(uint64(n), 10)
	case uint8:
		return strconv.FormatUint(uint64(n), 10)
	case uint16:
		return strconv.FormatUint(uint64(n), 10)
	case uint32:
		return strconv.FormatUint(uint64(n), 10)
	case uint64:
		return strconv.FormatUint(n, 10)
	case float32:
		return strconv.FormatFloat(float64(n), 'g', -1, 32)
	case float64:
		return strconv.FormatFloat(n, 'g', -1, 64)
	}
	return fmt.Sprintf("%v", v)
}

// normalizeField folds a property spelling to the plain form
// binders see: surrounding space trimmed, format/bidi
// characters dropped, fullwidth ASCII and common homoglyph
// letters folded to the Latin letter they imitate. A probe
// field spelled "ｒｏｌｅ" or "ro\u200ble" is the same
// property as "role" and must not dodge the legitimate-body
// or duplicate guards (2026-12-19).
func normalizeField(field string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			unicode.Is(unicode.Cf, r) || r == 0x2065:
			// The whole format category, not an enumerated
			// subset: bidi isolates, tag characters and
			// U+0600/U+070F spellings dodged the guards
			// (lane CD wave11 second pass, the scope
			// wave31 class). U+2065 is unassigned in the
			// format block; C1 controls ride along.
			return -1
		}
		if unicode.Is(unicode.Mn, r) {
			return -1 // combining mark: ro\u0301le is role
		}
		if folded, ok := fieldHomoglyphs[r]; ok {
			return folded
		}
		return foldDisguisedRune(r)
	}, strings.TrimSpace(field))
}

var fieldHomoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'Ѕ': 'S', 'І': 'I', 'Ј': 'J',
	'Һ': 'H',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ω': 'w',
	'ε': 'e', 'υ': 'u', 'ϲ': 'c', 'ɡ': 'g',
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

// foldDisguisedRune folds math-alphanumeric, circled,
// parenthesised and small-cap letters to the Latin letter
// they imitate (2026-12-26 review; sibling precedent).
func foldDisguisedRune(r rune) rune {
	for _, start := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= start && r < start+52 {
			if off := r - start; off < 26 {
				return 'A' + off
			} else {
				return 'a' + off - 26
			}
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	}
	if folded, ok := smallCapLatin[r]; ok {
		return folded
	}
	return r
}

var smallCapLatin = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
}

func sameField(a, b string) bool {
	return strings.EqualFold(normalizeField(a), normalizeField(b))
}

// tunnelProbeField reports whether a (normalised) probe
// field names a method-override carrier. A plain "method"
// property is an ordinary writable field and stays
// probeable; the underscore/override spellings are the
// tunnel frameworks honour.
func tunnelProbeField(field string) bool {
	switch strings.ToLower(field) {
	case "_method", "__method", "_method_override",
		"method_override", "methodoverride",
		"http_method_override", "x-http-method-override",
		"x_http_method_override", "x-method-override",
		"x_method_override":
		return true
	}
	// Separator/camel spellings of the same tunnel
	// (lane L 2026-12-31): httpMethodOverride,
	// method-override and __method_override squashed.
	squashed := strings.NewReplacer("-", "", "_", "").
		Replace(strings.ToLower(field))
	switch squashed {
	case "methodoverride", "httpmethodoverride",
		"xhttpmethodoverride", "xmethodoverride":
		return true
	}
	return false
}

// dangerousProbeField reports whether a probe field must
// never be injected (lane L 2026-12-31): a credential
// carrier (planting it changes the test account's own
// password/session), the object's identity (primary-key
// rewrite), a prototype-pollution key, or a nested binder
// path (user.role, role[]) that writes somewhere other
// than the named top-level property.
func dangerousProbeField(field string) bool {
	if strings.ContainsAny(field, ".[]") {
		return true
	}
	squashed := strings.NewReplacer("-", "", "_", "").
		Replace(strings.ToLower(field))
	switch squashed {
	case "password", "passwd", "passphrase", "apikey",
		"accesstoken", "authtoken", "refreshtoken", "token",
		"sessionid", "session", "cookie", "authorization",
		"secret", "clientsecret", "privatekey",
		"csrftoken", "xsrftoken", "authenticitytoken",
		"passwordhash", "hashedpassword", "credentialhash",
		"tokenhash", "passhash",
		"id", "uuid", "guid", "objectid",
		"proto", "prototype", "constructor":
		return true
	}
	return false
}

// dangerousPlantedValue reports whether an object/array
// planted value carries a dangerous key nested inside it
// (lane L wave 2): {"__proto__": {...}} under an ordinary
// field is the same prototype write.
func dangerousPlantedValue(value any, depth int) bool {
	if depth > 8 {
		return true
	}
	switch v := value.(type) {
	case map[string]any:
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := v[nameKey].(string); ok &&
				dangerousProbeField(normalizeField(name)) {
				return true
			}
		}
		for key, item := range v {
			if dangerousProbeField(normalizeField(key)) ||
				tunnelProbeField(normalizeField(key)) ||
				dangerousPlantedValue(item, depth+1) {
				return true
			}
		}
	case *jsonx.Object:
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := v.Values[nameKey].(string); ok &&
				dangerousProbeField(normalizeField(name)) {
				return true
			}
		}
		for _, key := range v.Keys {
			if dangerousProbeField(normalizeField(key)) ||
				tunnelProbeField(normalizeField(key)) ||
				dangerousPlantedValue(v.Values[key], depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if dangerousPlantedValue(item, depth+1) {
				return true
			}
		}
	}
	return false
}

// lookupCandidates collects every value the re-read carries
// for field at an allowed location: the top level (any case
// or spelling variant) and one wrapper level
// ({"data": {...}}, {"user": {...}}, a wrapper array's first
// element). A deeper echo (audit.last_request.role) is a log
// of the request, not stored state, and a sibling array
// element proves nothing. Several candidates with different
// values are ambiguous — one planted-looking copy beside a
// different stored value must not confirm (2026-12-19).
func lookupCandidates(value any, field string, depth int) []any {
	var out []any
	switch v := value.(type) {
	case *jsonx.Object:
		// Name/value carrier (lane L wave 17).
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := v.Values[nameKey].(string); ok &&
				sameField(name, field) {
				for _, valueKey := range []string{"value", "data", "content"} {
					if item, ok := v.Values[valueKey]; ok {
						out = append(out, item)
					}
				}
			}
		}
		for _, key := range v.Keys {
			if sameField(key, field) {
				out = append(out, v.Values[key])
			}
		}
		if depth < 2 {
			for _, key := range v.Keys {
				if !wrapperKeys[strings.ToLower(normalizeField(key))] {
					continue
				}
				out = append(out, lookupCandidates(v.Values[key], field, depth+1)...)
			}
		}
	case []any:
		if depth <= 2 && len(v) > 0 {
			out = append(out, lookupCandidates(v[0], field, depth+1)...)
			// Later name/value elements name their field
			// explicitly, unlike sibling objects.
			for _, item := range v[1:] {
				if obj, ok := item.(*jsonx.Object); ok {
					for _, nameKey := range []string{"name", "key", "field"} {
						if _, has := obj.Values[nameKey]; has {
							out = append(out,
								lookupCandidates(item, field, depth+1)...)
							break
						}
					}
				}
			}
		}
	}
	return out
}

// lookup finds field in a parsed JSON value. It returns
// (found, value) for the first candidate; probe verdicts use
// lookupCandidates so ambiguous twins cannot confirm.
func lookup(value any, field string, depth int) (bool, any) {
	candidates := lookupCandidates(value, field, depth)
	if len(candidates) == 0 {
		return false, nil
	}
	return true, candidates[0]
}

// parseJSONObject parses a body as a JSON object; it returns nil
// if the body is not one.
func parseJSONObject(body string) *jsonx.Object {
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return nil
	}
	obj, ok := parsed.(*jsonx.Object)
	if !ok {
		return nil
	}
	return obj
}

// pythonRepr renders a JSON value the way Python's repr does
// (used in "not_stored" details).
func pythonRepr(value any) string {
	switch v := value.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case string:
		return "'" + strings.ReplaceAll(v, "'", "\\'") + "'"
	case json.Number:
		return v.String()
	case *jsonx.Object:
		parts := make([]string, 0, len(v.Keys))
		for _, key := range v.Keys {
			parts = append(parts, pythonRepr(key)+": "+pythonRepr(v.Values[key]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, pythonRepr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprintf("%v", v)
	}
}

// MassAssignProber probes one identity's own update endpoints for
// mass assignment.
//
// Bound to a single Recorder; every request (injected updates and
// verification re-reads alike) is sent through it, so each is
// scope-checked and recorded under that identity.
type MassAssignProber struct {
	recorder *recorder.Recorder
}

// NewMassAssignProber returns a prober bound to the given recorder.
func NewMassAssignProber(r *recorder.Recorder) *MassAssignProber {
	if r != nil {
		// Neither the re-read GET nor the probe update may
		// be bounced by the server into a write-shaped
		// target neither was ordered to visit: a 302 from
		// the re-read to a destructive-action path would
		// make verification itself the write
		// (lane W 2026-12-29).
		r.SetRedirectGuard(func(target string) bool {
			if replay.DestructiveActionShape(target) ||
				replay.GraphQLCarrierUnsafe(target, "") ||
				// A hop to a credential carrier answers
				// as that credential, not this identity
				// (lane L 2026-12-31).
				replay.RecordedCredentialCarrier(target, "") {
				return true
			}
			v := replay.MethodTunnelVerb(target, "")
			return v != "" && !replay.NonDestructive(v)
		})
	}
	return &MassAssignProber{recorder: r}
}

// Probe runs the probes against update's endpoint.
//
// update is a recorded POST/PUT/PATCH exchange with a JSON object
// body, made by this prober's identity against its own object.
// rereadURL is a GET endpoint that returns that object as JSON —
// the verification channel. One PropertyProbeResult is returned
// per probe, in probe order.
//
// It returns an error when the inputs cannot support a verified
// verdict: the exchange belongs to a different identity, the
// method is not an update method, either body is not a JSON
// object, or the baseline re-read does not return the object with
// status 200. An out-of-scope URL returns an *OutOfScopeError via
// the Recorder before any traffic.
func (p *MassAssignProber) Probe(update models.Exchange, rereadURL string, probes []models.PropertyProbe) ([]models.PropertyProbeResult, error) {
	if strings.TrimSpace(update.IdentityLabel) != strings.TrimSpace(p.recorder.IdentityLabel()) {
		// Labels are never echoed: a recorded label can be
		// a token or other secret-shaped string.
		return nil, fmt.Errorf(
			"Exchange belongs to a different identity than this prober. " +
				"Mass-assignment probes only ever write to the identity's own objects.")
	}
	update.Method = strings.ToUpper(strings.TrimSpace(update.Method))
	if !updateMethods[update.Method] {
		// The recorded method is never echoed either: it
		// can carry secret-shaped or log-forging text.
		return nil, fmt.Errorf(
			"Mass-assignment probes need an update exchange (POST/PUT/PATCH).")
	}
	if len(probes) > maxProbes {
		return nil, fmt.Errorf(
			"Too many probes (%d); one run is capped at %d candidate properties.",
			len(probes), maxProbes)
	}
	baseBody := parseJSONObject(update.RequestBody)
	if baseBody == nil {
		return nil, fmt.Errorf("Update exchange request body is not a JSON object.")
	}
	if probes == nil {
		probes = DefaultProbes(NewRunMarker())
	}
	// Origin first (review 2026-12-27): baseline re-read
	// carries identity auth, so a cross-origin re-read
	// must be refused before any traffic, not after
	// disclosing the credential to the other origin.
	if !sameOrigin(update.URL, rereadURL) {
		return nil, fmt.Errorf("Re-read URL is a different origin from the update URL; it cannot verify this object.")
	}
	// Carrier gate before any traffic (2026-12-29): the
	// re-read is a plain GET, so a destructive-action,
	// method-tunnel or GraphQL-mutation carrier in its URL
	// would make verification itself the write; a tunnel
	// in the update URL/body would act as a different verb
	// than the recorded update. (A credential parameter in the
	// operator-supplied re-read URL is this same
	// identity's own material, so it is not gated here.)
	for _, raw := range []string{update.URL, rereadURL} {
		if v := replay.MethodTunnelVerb(raw, ""); v != "" &&
			!replay.NonDestructive(v) {
			return nil, fmt.Errorf("Update or re-read URL carries a method-override tunnel; refusing to probe.")
		}
	}
	if v := replay.MethodTunnelVerb("", update.RequestBody); v != "" &&
		!replay.NonDestructive(v) {
		return nil, fmt.Errorf("Recorded update body carries a method-override tunnel; refusing to probe.")
	}
	if impersonationDispatch(update.URL) {
		return nil, fmt.Errorf("Update URL names impersonation; refusing to probe.")
	}
	if replay.DestructiveActionShape(rereadURL) ||
		replay.GraphQLCarrierUnsafe(rereadURL, "") ||
		impersonationDispatch(rereadURL) {
		return nil, fmt.Errorf("Re-read URL names a destructive action or GraphQL mutation; it cannot verify this object.")
	}
	baseline, err := p.reread(rereadURL)
	if err != nil {
		return nil, err
	}
	results := make([]models.PropertyProbeResult, 0, len(probes))
	seenProbes := map[string]bool{}
	// baselineStale: an earlier probe's update may have
	// changed the object but its re-read failed or swapped
	// identity, so the trusted baseline no longer describes
	// the object. The next probe must re-baseline (and
	// identity-check the fresh read) before injecting, or
	// a mirrored plant from the earlier probe reads as
	// this probe's storage (2026-12-23).
	baselineStale := false
	// A stored probe changes the object's privilege/
	// ownership state (review 2026-12-28): later probes
	// would be judged from the escalated state, not the
	// original role, so they are inconclusive unsent.
	contaminated := false
	for _, probe := range probes {
		probe.Field = normalizeField(probe.Field)
		probeKey := strings.ToLower(probe.Field) + "\x00" + fmt.Sprintf("%#v", probe.PlantedValue)
		if probe.Field == "" || len([]rune(probe.Field)) > maxFieldRunes || seenProbes[probeKey] {
			shownField := probe.Field
			if len([]rune(shownField)) > maxFieldRunes {
				// An oversize field is not a property name;
				// echoing it verbatim leaked secret-shaped
				// input whole (2026-12-26 review).
				shownField = "{redacted}"
			}
			results = append(results, models.PropertyProbeResult{
				Field: shownField, PlantedValue: probe.PlantedValue,
				Verdict: "inconclusive",
				Detail:  "Blank, oversize or duplicate probe skipped; no injection sent.",
			})
			continue
		}
		seenProbes[probeKey] = true
		if tunnelProbeField(probe.Field) {
			// The probe field itself must not be the
			// method tunnel: injecting _method=DELETE
			// would turn the recorded update into a
			// destructive verb the verdict never
			// ordered (lane N 2026-12-30).
			results = append(results, models.PropertyProbeResult{
				Field: probe.Field, PlantedValue: probe.PlantedValue,
				Verdict: "inconclusive",
				Detail:  "Probe field names a method-override tunnel; no injection sent.",
			})
			continue
		}
		if dangerousProbeField(probe.Field) ||
			dangerousPlantedValue(probe.PlantedValue, 0) {
			results = append(results, models.PropertyProbeResult{
				Field: probe.Field, PlantedValue: probe.PlantedValue,
				Verdict: "inconclusive",
				Detail:  "Probe field names a credential carrier, the object identity, a prototype key or a nested binder path; no injection sent.",
			})
			continue
		}
		if contaminated {
			results = append(results, models.PropertyProbeResult{
				Field: probe.Field, PlantedValue: probe.PlantedValue,
				Verdict: "inconclusive",
				Detail:  "An earlier probe stored its planted value; the object's privilege/ownership state may have changed, so this probe was not sent. Re-run it alone from the original state.",
			})
			continue
		}
		result, after, stale, err := p.probeOne(update, baseBody, rereadURL, baseline, baselineStale, probe)
		if err != nil {
			return nil, err
		}
		// Refresh the baseline from the post-probe re-read:
		// a value mirrored server-side by an earlier probe
		// must not be claimed as stored by a later one
		// (wave 41). A swapped-identity re-read is never
		// adopted as the baseline: it would poison every
		// later identity check (2026-12-23).
		if after != nil {
			baseline = after
		}
		baselineStale = stale
		if result.Verdict == "stored" {
			contaminated = true
		}
		results = append(results, result)
	}
	return results, nil
}

// impersonationDispatch reports whether a URL dispatch
// parameter names impersonation (lane L wave 4): a
// re-read naming switch-user would switch principal
// instead of verifying this identity's object.
func impersonationDispatch(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, pair := range strings.FieldsFunc(parsed.RawQuery,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		for i := 0; i < 3; i++ {
			decoded, err := url.QueryUnescape(name)
			if err != nil || decoded == name {
				break
			}
			name = decoded
		}
		name = strings.TrimSuffix(name, "[]")
		switch strings.ToLower(name) {
		case "action", "op", "operation", "cmd", "do",
			"verb", "task", "event", "command", "intent":
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(value)
				if err != nil || decoded == value {
					break
				}
				value = decoded
			}
			switch strings.ToLower(value) {
			case "impersonate", "impersonation",
				"switch-user", "switch_user", "switchuser",
				"act-as", "act_as", "actas",
				"login-as", "login_as":
				return true
			}
		}
	}
	return false
}

// reread GETs the object and returns it parsed; it returns an
// error if the response cannot serve as a verification channel.
func (p *MassAssignProber) reread(rereadURL string) (*jsonx.Object, error) {
	exchange, err := p.recorder.Request("GET", rereadURL, nil, "")
	if err != nil {
		return nil, err
	}
	if exchange.Status != 200 {
		return nil, fmt.Errorf(
			"Re-read of %s returned %d, not 200; probe verdicts would be unverifiable.",
			models.RedactURL(rereadURL), exchange.Status)
	}
	parsed := parseJSONObject(exchange.ResponseBody)
	if parsed == nil {
		return nil, fmt.Errorf("Re-read of %s did not return a JSON object.", models.RedactURL(rereadURL))
	}
	return parsed, nil
}

// weakPlantedValue reports whether a planted value is too
// generic to prove binding by its mere appearance: false, 0,
// "" and null are exactly what servers serialise by default.
// Replacing a different baseline value with one still proves
// a change; appearing where the field was absent does not.
func weakPlantedValue(v any) bool {
	switch n := v.(type) {
	case nil:
		return true
	case bool:
		return !n
	case string:
		return n == ""
	default:
		return isNumber(v) && numbersEqual(v, 0)
	}
}

// objectIdentityChanged reports whether baseline and after
// both carry an id and share none: the re-read swapped to a
// different object, so its values prove nothing here.
func objectIdentityChanged(baseline, after *jsonx.Object) bool {
	before := lookupCandidates(baseline, "id", 0)
	now := lookupCandidates(after, "id", 0)
	if len(before) == 0 || len(now) == 0 {
		return false
	}
	for _, b := range before {
		for _, n := range now {
			if ValuesEqual(b, n) {
				return false
			}
		}
	}
	return true
}

// probeOne returns the verdict, the re-read to adopt as the
// new trusted baseline (nil keeps the old one), whether that
// baseline is stale (the object may have changed without a
// trustworthy re-read), and any fatal recorder error.
func (p *MassAssignProber) probeOne(update models.Exchange, baseBody *jsonx.Object, rereadURL string, baseline *jsonx.Object, baselineStale bool, probe models.PropertyProbe) (models.PropertyProbeResult, *jsonx.Object, bool, error) {
	// Case- or spelling-variant field in the legitimate
	// body is the same writable property (wave 41).
	legit := false
	for _, key := range baseBody.Keys {
		if sameField(key, probe.Field) {
			legit = true
		}
	}
	if legit {
		return models.PropertyProbeResult{
			Field: probe.Field, PlantedValue: probe.PlantedValue,
			Verdict: "inconclusive",
			Detail:  "Field is already in the legitimate update body; the client may write it, so storage proves nothing.",
		}, nil, baselineStale, nil
	}
	// Re-baseline before injecting when an earlier probe
	// left the baseline stale. The fresh read must still
	// be the same object; a swapped or unreadable re-read
	// means this probe cannot be verified, so nothing is
	// injected (2026-12-23).
	var adopt *jsonx.Object
	if baselineStale {
		fresh, err := p.reread(rereadURL)
		if err != nil || objectIdentityChanged(baseline, fresh) {
			detail := "Baseline could not be refreshed after an earlier probe; storage cannot be judged."
			if err == nil {
				detail = "Re-read object identity changed after an earlier probe; its values cannot verify this object."
			}
			return models.PropertyProbeResult{
				Field:        probe.Field,
				PlantedValue: probe.PlantedValue,
				Verdict:      "inconclusive",
				Detail:       detail,
			}, nil, true, nil
		}
		baseline = fresh
		adopt = fresh
	}
	baselineCandidates := lookupCandidates(baseline, probe.Field, 0)
	for _, baselineValue := range baselineCandidates {
		if ValuesEqual(probe.PlantedValue, baselineValue) {
			return models.PropertyProbeResult{
				Field:        probe.Field,
				PlantedValue: probe.PlantedValue,
				UpdateStatus: 0,
				Verdict:      "inconclusive",
				Detail:       "Field already held the planted value at baseline.",
			}, adopt, false, nil
		}
	}
	if len(baselineCandidates) == 0 && weakPlantedValue(probe.PlantedValue) {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: 0,
			Verdict:      "inconclusive",
			Detail:       "Planted value is a generic default (false/0/empty/null) and the field was absent at baseline; its appearance would prove nothing.",
		}, adopt, false, nil
	}
	body := &jsonx.Object{Keys: append([]string{}, baseBody.Keys...), Values: make(map[string]any, len(baseBody.Values)+1)}
	for _, key := range baseBody.Keys {
		body.Values[key] = baseBody.Values[key]
	}
	if _, ok := body.Values[probe.Field]; !ok {
		body.Keys = append(body.Keys, probe.Field)
	}
	body.Values[probe.Field] = probe.PlantedValue
	sent, err := p.recorder.Request(update.Method, update.URL,
		map[string]string{"Content-Type": "application/json"}, jsonx.Dumps(body))
	if err != nil {
		return models.PropertyProbeResult{}, nil, baselineStale, err
	}
	if sent.Status >= 400 {
		// A refused/failed update may still have stored
		// and mirrored the plant before answering: refresh
		// the baseline so a later probe cannot claim the
		// mirrored value as its own storage. The verdict
		// itself stays rejected (4xx) or inconclusive
		// (5xx, wave 41).
		after, rereadErr := p.reread(rereadURL)
		stale := false
		if rereadErr != nil || objectIdentityChanged(baseline, after) {
			// No trustworthy post-update read: keep the
			// old baseline but mark it stale so the next
			// probe re-baselines before injecting.
			after = adopt
			stale = true
		}
		if sent.Status >= 500 {
			return models.PropertyProbeResult{
				Field:        probe.Field,
				PlantedValue: probe.PlantedValue,
				UpdateStatus: sent.Status,
				Verdict:      "inconclusive",
				Detail:       fmt.Sprintf("Update returned status %d; storage cannot be judged.", sent.Status),
			}, after, stale, nil
		}
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "rejected",
			Detail:       fmt.Sprintf("Update refused with status %d.", sent.Status),
		}, after, stale, nil
	}
	after, err := p.reread(rereadURL)
	if err != nil {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "inconclusive",
			Detail:       err.Error(),
		}, adopt, true, nil
	}
	if objectIdentityChanged(baseline, after) {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "inconclusive",
			Detail:       "Re-read object identity changed after the update; its values cannot verify this object.",
		}, adopt, true, nil
	}
	candidates := lookupCandidates(after, probe.Field, 0)
	plantedCount := 0
	for _, value := range candidates {
		if ValuesEqual(probe.PlantedValue, value) {
			plantedCount++
		}
	}
	switch {
	case len(candidates) > 0 && plantedCount == len(candidates):
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "stored",
			Detail:       "Planted value present on re-read.",
		}, after, false, nil
	case plantedCount > 0:
		// Some copies carry the plant, others a different
		// value: an echo beside stored state, or a partial
		// mirror — ambiguous, never a finding.
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "inconclusive",
			Detail:       "Re-read carries conflicting values for the field; storage cannot be judged.",
		}, after, false, nil
	default:
		// A redirect (or other non-2xx) answer may mean
		// the update never applied — an auth redirect
		// looks exactly like POST-redirect-GET here — so
		// absence after one proves nothing. Presence
		// above still proves storage: the plant could
		// only have come from this injection.
		if sent.Status < 200 || sent.Status >= 300 {
			return models.PropertyProbeResult{
				Field:        probe.Field,
				PlantedValue: probe.PlantedValue,
				UpdateStatus: sent.Status,
				Verdict:      "inconclusive",
				Detail:       fmt.Sprintf("Update returned status %d and the planted value is absent on re-read; whether the update applied cannot be judged.", sent.Status),
			}, after, false, nil
		}
		detail := "Planted value absent on re-read."
		if len(candidates) > 0 {
			detail = "Re-read shows a different value, not the planted value (value not recorded)."
		}
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "not_stored",
			Detail:       detail,
		}, after, false, nil
	}
}

func sameOrigin(a, b string) bool {
	pa, err1 := url.Parse(a)
	pb, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	// Default-port (any leading-zero spelling), trailing-dot
	// and IP-literal spellings name the same origin; a
	// non-default port, a different IP zone, or a missing
	// scheme/host names no shared origin (wave 41, 2026-12-19).
	origin := func(u *url.URL) (string, bool) {
		scheme := strings.ToLower(u.Scheme)
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if scheme == "" || host == "" {
			return "", false
		}
		zone := ""
		if i := strings.LastIndex(host, "%"); i >= 0 {
			zone = host[i:]
			host = host[:i]
		}
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
		port := strings.TrimLeft(u.Port(), "0")
		if u.Port() != "" && port == "" {
			port = "0"
		}
		if port == "" {
			switch scheme {
			case "http":
				port = "80"
			case "https":
				port = "443"
			default:
				port = "0"
			}
		}
		return scheme + "://" + host + zone + ":" + port, true
	}
	oa, okA := origin(pa)
	ob, okB := origin(pb)
	return okA && okB && oa == ob
}

var wrapperKeys = map[string]bool{
	"data": true, "user": true, "result": true, "item": true,
	"items": true, "object": true, "profile": true, "account": true,
	"fields": true, "attributes": true, "properties": true,
}
