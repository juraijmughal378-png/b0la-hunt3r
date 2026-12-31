// Package sessionvalues is session-value extraction &
// substitution (the Auth Analyzer technique), as a pure,
// deterministic component (Go port).
//
// 1. SessionValueStore.Observe scans an identity's recorded
// exchanges (JSON bodies and HTML forms/meta tags) for
// session-bound fields and remembers the latest value of each,
// with its source endpoint.
// 2. SessionValueStore.Substitute rewrites a recorded exchange —
// URL query, JSON body or form-encoded body — replacing every
// session-bound field's stale value with the store's current one,
// matched by field name. The result is an exchange whose only
// remaining reason to fail is authorisation, which is exactly the
// signal the replay engine (Week 3) needs.
//
// Everything here is pure: no network I/O, no mutation of inputs,
// no LLM. Field-name matching is deliberately conservative — names
// are normalised (lowercased, non-alphanumerics stripped) and must
// contain a known session marker (csrf, xsrf, nonce, …). A bare
// `token` never matches: bearer/auth tokens are identity material
// owned by the identity engine, not session parameters to be
// refreshed.
//
// Mirrors b0la_hunt3r/sessionvalues.py.
package sessionvalues

import (
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// maxLookupDepth bounds how deep session-field extraction and
// substitution descend into nested JSON.
const maxLookupDepth = 4

// Normalised names (lowercase, non-alphanumerics removed)
// containing any of these markers are session-bound. "token" alone
// is absent on purpose — see the package docstring.
var sessionMarkers = []string{"csrf", "xsrf", "nonce"}

var sessionExactNames = map[string]bool{
	"authenticitytoken":        true,
	"requestverificationtoken": true,
	"verificationtoken":        true,
	"formtoken":                true,
	"sessiontoken":             true,
	"anticsrf":                 true,
	"antiforgerytoken":         true,
	"viewstate":                true,
	"eventvalidation":          true,
	"formkey":                  true,
	"synchronizertoken":        true,
	"onetimepasswordtoken":     true,
	// Framework fields (2026-12-29b): JSF view state,
	// Drupal form_build_id, Struts token.
	"javaxfacesviewstate": true,
	"formbuildid":         true,
	"strutstoken":         true,
	// Forum fields (2026-12-29c): vBulletin/Discuz.
	"securitytoken": true,
	"formhash":      true,
}

var nonAlnumRe = regexp.MustCompile(`[^a-z0-9]`)

// maxSessionValueLen bounds a learned value: session
// tokens are short; an oversized field is page content,
// not a token to replay into other requests.
const maxSessionValueLen = 16384

// maxDistinctFields bounds the store: a recording minting
// unbounded distinct session-field names cannot grow it
// without limit. Known fields still refresh at the cap.
const maxDistinctFields = 1024

// maxFieldNameLen bounds a learned field name; a giant
// name is page content, not a form field.
const maxFieldNameLen = 256

// learnableValue reports whether an extracted value may
// be learned: non-empty (an empty placeholder filled by
// script must never overwrite a real token), bounded, and
// free of control/format characters (a real token carries
// none; CR/LF or bidi bytes would ride into reports and
// every substituted request).
func learnableValue(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(value) > maxSessionValueLen {
		return false
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' ||
			r >= '\ufe00' && r <= '\ufe0f' ||
			r >= '\U000e0100' && r <= '\U000e01ef' {
			// Variation selectors are invisible format
			// characters too (the versiondrift class).
			return false
		}
	}
	return true
}

// nameLookalikes folds letters that imitate ASCII ones
// (Cyrillic/Greek homoglyphs, accented Latin) to the
// letter they imitate, so a session field cannot hide
// behind a swapped code point.
var nameLookalikes = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'ο': 'o', 'ν': 'v', 'κ': 'k', 'ι': 'i', 'ω': 'w', 'χ': 'x',
	'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
}

// normaliseName lowercases a field name and strips
// non-alphanumerics.
func normaliseName(name string) string {
	// Laravel's CSRF field is _token: the underscore is
	// what distinguishes it from the bare token that never
	// matches, so it keeps its own key (review 2026-12-28).
	if strings.EqualFold(strings.TrimSpace(name), "_token") {
		return "_token"
	}
	name = strings.Map(func(r rune) rune {
		r = foldExtraLetter(r)
		if folded, ok := nameLookalikes[r]; ok {
			return folded
		}
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		}
		return r
	}, name)
	return nonAlnumRe.ReplaceAllString(strings.ToLower(name), "")
}

// IsSessionField reports whether a field name marks a session-bound
// value (CSRF token, nonce, …) under the module's conservative
// matching rules.
func IsSessionField(name string) bool {
	normalised := normaliseName(name)
	if normalised == "_token" {
		return true
	}
	if normalised == "" {
		return false
	}
	for _, marker := range sessionMarkers {
		if strings.Contains(normalised, marker) {
			return true
		}
	}
	// Long exact names with a suffix ("session_token_value",
	// "request_verification_token_field") are the same
	// session field (2026-12-25); short names stay exact
	// so a bare "token" still never matches.
	for _, marker := range []string{
		"authenticitytoken", "requestverificationtoken",
		"antiforgerytoken", "synchronizertoken",
		"sessiontoken", "verificationtoken",
	} {
		if strings.Contains(normalised, marker) {
			return true
		}
	}
	return sessionExactNames[normalised]
}

// scalarToStr renders a JSON value as a session value: strings and
// integers travel as strings; everything else (bools, nulls,
// floats, containers) is rejected.
func scalarToStr(value any) (string, bool) {
	switch v := value.(type) {
	case bool:
		return "", false
	case string:
		return v, true
	case json.Number:
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return v.String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// foundValue is one extracted session value: (name as seen, value),
// keyed by normalised field name.
type foundValue struct {
	name  string
	value string
}

// foundSet collects extracted values in first-seen order; a later
// sighting of the same normalised name replaces the value in
// place, keeping the first-seen position (Python dict semantics).
type foundSet struct {
	order []string
	byKey map[string]*foundValue
}

func newFoundSet() *foundSet {
	return &foundSet{byKey: make(map[string]*foundValue)}
}

func (f *foundSet) set(normalised, name, value string) {
	if len(name) > maxFieldNameLen {
		return
	}
	if existing, ok := f.byKey[normalised]; ok {
		existing.name = name
		existing.value = value
		return
	}
	if len(f.order) >= maxDistinctFields {
		return
	}
	f.order = append(f.order, normalised)
	f.byKey[normalised] = &foundValue{name: name, value: value}
}

func (f *foundSet) items() []foundValue {
	out := make([]foundValue, 0, len(f.order))
	for _, key := range f.order {
		out = append(out, *f.byKey[key])
	}
	return out
}

func extractFromJSON(value any, found *foundSet, depth int) {
	extractJSONValue(value, found, depth, "")
}

// extractJSONValue is extractFromJSON plus the session
// field whose array value is being walked: an
// array-wrapped value ({"csrf_token":["..."]}) is the
// same session value (review 2026-12-29). Objects inside
// the array reset the inheritance — their own keys are
// judged, never the wrapper's name.
func extractJSONValue(value any, found *foundSet, depth int, inherited string) {
	switch v := value.(type) {
	case *jsonx.Object:
		// Name/value carrier (lane L wave 15).
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := v.Values[nameKey].(string); ok &&
				IsSessionField(name) {
				for _, valueKey := range []string{"value", "data", "content"} {
					if text, ok := scalarToStr(v.Values[valueKey]); ok &&
						learnableValue(text) {
						found.set(normaliseName(name), name,
							strings.TrimSpace(text))
					}
				}
			}
		}
		for _, key := range v.Keys {
			item := v.Values[key]
			if IsSessionField(key) {
				if text, ok := scalarToStr(item); ok && learnableValue(text) {
					found.set(normaliseName(key), key, strings.TrimSpace(text))
				}
			}
			if depth < maxLookupDepth {
				child := ""
				if IsSessionField(key) {
					child = key
				}
				extractJSONValue(item, found, depth+1, child)
			}
		}
	case []any:
		for _, item := range v {
			if inherited != "" {
				if text, ok := scalarToStr(item); ok && learnableValue(text) {
					found.set(normaliseName(inherited), inherited,
						strings.TrimSpace(text))
				}
			}
			if depth < maxLookupDepth {
				child := inherited
				if _, isObject := item.(*jsonx.Object); isObject {
					child = ""
				}
				extractJSONValue(item, found, depth+1, child)
			}
		}
	}
}

// extractFromHTML harvests <input> and <meta> tags whose name is a
// session field. Inputs contribute their `value`, meta tags their
// `content` (the `csrf-token` meta convention). Only real
// elements count (see htmlscan.go): comments, templates,
// script strings and title/data-* lookalikes are inert,
// duplicate attributes keep the first value, and values
// are entity-decoded as a browser reads them.
func extractFromHTML(body string, found *foundSet) {
	scanTags(body, func(tag htmlTag) {
		if tag.name != "input" && tag.name != "meta" {
			return
		}
		name := tag.attrs["name"]
		if tag.name == "meta" && !IsSessionField(name) {
			// A meta may carry an unrelated name beside a
			// session property (the csrf-token convention).
			if prop := tag.attrs["property"]; IsSessionField(prop) {
				name = prop
			}
		}
		if name == "" || !IsSessionField(name) {
			return
		}
		// Attribute roles are strict: an input's value is
		// its value attribute, a meta's is content. The
		// other attribute is inert markup, not a token.
		attr := "value"
		if tag.name == "meta" {
			attr = "content"
		}
		value, ok := tag.attrs[attr]
		if ok && learnableValue(value) {
			found.set(normaliseName(name), name, strings.TrimSpace(value))
		}
	})
}

// extractFromExchange returns all session values in one exchange's
// response body, in first-seen order.
func extractFromExchange(exchange models.Exchange) []foundValue {
	found := newFoundSet()
	body := strings.TrimPrefix(exchange.ResponseBody, "\ufeff")
	if body == "" {
		return nil
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err == nil {
		// A JSON body is JSON even when scalar: a string
		// body containing an <input> tag teaches nothing.
		switch parsed.(type) {
		case *jsonx.Object, []any:
			extractFromJSON(parsed, found, 0)
		}
		return found.items()
	}
	extractFromHTML(body, found)
	extractFromXMLYAML(body, found)
	return found.items()
}

// XML/YAML session carriers (lane L 2026-12-31): an XML
// element or attribute, or a YAML mapping line, naming a
// session field carries the same value as the JSON member
// or HTML input spelling.
var (
	xmlSessionElementRe = regexp.MustCompile(
		`(?is)(<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_-]+)(?:\s[^>]*)?>)(?:<!\[CDATA\[([^\]]*)\]\]>|([^<]*))(</(?:[A-Za-z0-9_-]+:)?[A-Za-z0-9_-]+\s*>)`)
	xmlSessionAttrRe = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_-]+)\s*=\s*("[^"]*"|'[^']*')`)
	xmlNameValueRe = regexp.MustCompile(
		`(?is)(<([A-Za-z][A-Za-z0-9_-]*)\b[^>]*\bname\s*=\s*["']([A-Za-z0-9_-]+)["'][^>]*\bvalue\s*=\s*["'])([^"']*)(["'])`)
	xmlValueNameRe = regexp.MustCompile(
		`(?is)(<([A-Za-z][A-Za-z0-9_-]*)\b[^>]*\bvalue\s*=\s*["'])([^"']*)(["'][^>]*\bname\s*=\s*["']([A-Za-z0-9_-]+)["'])`)
	xmlEntryKeyRe = regexp.MustCompile(
		`(?is)(<[^>]*\b(?:key|name|field)\s*=\s*["']([A-Za-z0-9_-]+)["'][^>]*>)(?:<!\[CDATA\[([^\]]*)\]\]>|([^<]*))(</[^>]+>)`)
	yamlNameValueRe = regexp.MustCompile(
		`(?im)^([ \t]*-?[ \t]*name[ \t]*:[ \t]*["']?([A-Za-z0-9_-]+)["']?[ \t]*\r?\n[ \t]*value[ \t]*:[ \t]*)([^\s\r\n]+)`)
	yamlSessionLineRe = regexp.MustCompile(
		`(?m)^([ \t]*-?[ \t]*\{?[ \t]*["']?([A-Za-z0-9_-]+)["']?[ \t]*:[ \t]*(?:&[A-Za-z0-9_-]+[ \t]+|!![A-Za-z]+[ \t]+)?)("[^"\r\n]*"|'[^'\r\n]*'|[^\s\r\n,}]+)([ \t]*(?:,.*|#.*)?)$`)
)

// inertXMLRe matches comment and raw-text blocks whose
// session-shaped text is a lookalike, never a carrier
// (lane L wave 2).
var inertXMLRe = regexp.MustCompile(
	`(?is)<!--.*?-->|<(script|style|template|textarea|title|xmp|iframe|noembed|noframes|svg|math)\b[^>]*>.*?</(script|style|template|textarea|title|xmp|iframe|noembed|noframes|svg|math)\s*>`)

func extractFromXMLYAML(body string, found *foundSet) {
	body = inertXMLRe.ReplaceAllString(body, " ")
	for _, m := range xmlSessionElementRe.FindAllStringSubmatch(body, -1) {
		value := m[3]
		if value == "" {
			value = m[4]
		}
		value = html.UnescapeString(value)
		if IsSessionField(m[2]) && learnableValue(value) {
			found.set(normaliseName(m[2]), m[2], strings.TrimSpace(value))
		}
	}
	for _, m := range xmlNameValueRe.FindAllStringSubmatch(body, -1) {
		// input/meta are judged by the HTML scanner with
		// strict attribute roles; a name/value lookalike
		// inside their other attributes is inert.
		if strings.EqualFold(m[2], "input") || strings.EqualFold(m[2], "meta") {
			continue
		}
		value := html.UnescapeString(m[4])
		if IsSessionField(m[3]) && learnableValue(value) {
			found.set(normaliseName(m[3]), m[3], strings.TrimSpace(value))
		}
	}
	for _, m := range xmlValueNameRe.FindAllStringSubmatch(body, -1) {
		if strings.EqualFold(m[2], "input") || strings.EqualFold(m[2], "meta") {
			continue
		}
		value := html.UnescapeString(m[3])
		if IsSessionField(m[5]) && learnableValue(value) {
			found.set(normaliseName(m[5]), m[5], strings.TrimSpace(value))
		}
	}
	for _, m := range xmlEntryKeyRe.FindAllStringSubmatch(body, -1) {
		rawValue := m[3]
		if rawValue == "" {
			rawValue = m[4]
		}
		value := html.UnescapeString(rawValue)
		if IsSessionField(m[2]) && learnableValue(value) {
			found.set(normaliseName(m[2]), m[2], strings.TrimSpace(value))
		}
	}
	for _, m := range xmlSessionAttrRe.FindAllStringSubmatch(body, -1) {
		value := html.UnescapeString(strings.Trim(m[2], "\"'"))
		if IsSessionField(m[1]) && learnableValue(value) {
			found.set(normaliseName(m[1]), m[1], strings.TrimSpace(value))
		}
	}
	// Form-encoded body (lane L wave 8): only a body
	// shaped as a pair list, never prose or markup.
	if trimmed := strings.TrimSpace(body); !strings.ContainsAny(trimmed, "<> \t\r\n") &&
		strings.Contains(trimmed, "=") {
		carrierName := ""
		for _, pair := range strings.FieldsFunc(trimmed,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(repeatedlyQueryUnescape(name)) {
			case "name", "key", "field":
				if candidate := repeatedlyQueryUnescape(value); IsSessionField(candidate) {
					carrierName = candidate
				}
			}
		}
		for _, pair := range strings.FieldsFunc(trimmed,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			name = repeatedlyQueryUnescape(name)
			if open := strings.IndexByte(name, '['); open >= 0 &&
				strings.HasSuffix(name, "]") && len(name) > open+2 {
				name = name[open+1 : len(name)-1]
			}
			if decoded, err := url.QueryUnescape(value); err == nil {
				value = decoded
			}
			if IsSessionField(name) && learnableValue(value) {
				found.set(normaliseName(name), name, strings.TrimSpace(value))
			}
			if carrierName != "" && learnableValue(value) {
				switch strings.ToLower(name) {
				case "value", "data", "content":
					found.set(normaliseName(carrierName), carrierName,
						strings.TrimSpace(value))
				}
			}
		}
	}
	for _, m := range yamlNameValueRe.FindAllStringSubmatch(body, -1) {
		value := strings.Trim(m[3], "\"'")
		if IsSessionField(m[2]) && learnableValue(value) {
			found.set(normaliseName(m[2]), m[2], strings.TrimSpace(value))
		}
	}
	for _, m := range yamlSessionLineRe.FindAllStringSubmatch(body, -1) {
		value := strings.Trim(m[3], "\"'")
		if IsSessionField(m[2]) && learnableValue(value) {
			found.set(normaliseName(m[2]), m[2], strings.TrimSpace(value))
		}
	}
}

// xmlEscapeValue escapes a learned value for XML
// element/attribute content (lane L wave 3).
func xmlEscapeValue(v string) string {
	return strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;",
		`"`, "&quot;", "'", "&apos;").Replace(v)
}

// substituteXMLYAML refreshes session fields carried as
// XML elements/attributes or YAML mapping lines,
// preserving every other byte.
func (s *SessionValueStore) substituteXMLYAML(body string) (string, bool) {
	// Substitute only outside inert comment/script
	// blocks: planting the fresh token inside one leaks
	// it into the sent body (lane L wave 2).
	var out strings.Builder
	changed := false
	last := 0
	for _, loc := range inertXMLRe.FindAllStringIndex(body, -1) {
		segment, segChanged := s.substituteXMLYAMLSegment(body[last:loc[0]])
		out.WriteString(segment)
		out.WriteString(body[loc[0]:loc[1]])
		changed = changed || segChanged
		last = loc[1]
	}
	segment, segChanged := s.substituteXMLYAMLSegment(body[last:])
	out.WriteString(segment)
	return out.String(), changed || segChanged
}

func (s *SessionValueStore) substituteXMLYAMLSegment(body string) (string, bool) {
	changed := false
	out := xmlSessionElementRe.ReplaceAllStringFunc(body, func(match string) string {
		m := xmlSessionElementRe.FindStringSubmatch(match)
		sv, ok := s.values[normaliseName(m[2])]
		if !ok {
			return match
		}
		changed = true
		return m[1] + xmlEscapeValue(sv.Value) + m[5]
	})
	out = xmlNameValueRe.ReplaceAllStringFunc(out, func(match string) string {
		m := xmlNameValueRe.FindStringSubmatch(match)
		if strings.EqualFold(m[2], "input") || strings.EqualFold(m[2], "meta") {
			return match
		}
		sv, ok := s.values[normaliseName(m[3])]
		if !ok {
			return match
		}
		changed = true
		return m[1] + xmlEscapeValue(sv.Value) + m[5]
	})
	out = xmlValueNameRe.ReplaceAllStringFunc(out, func(match string) string {
		m := xmlValueNameRe.FindStringSubmatch(match)
		if strings.EqualFold(m[2], "input") || strings.EqualFold(m[2], "meta") {
			return match
		}
		sv, ok := s.values[normaliseName(m[5])]
		if !ok {
			return match
		}
		changed = true
		return m[1] + xmlEscapeValue(sv.Value) + m[4]
	})
	out = xmlEntryKeyRe.ReplaceAllStringFunc(out, func(match string) string {
		m := xmlEntryKeyRe.FindStringSubmatch(match)
		sv, ok := s.values[normaliseName(m[2])]
		if !ok {
			return match
		}
		changed = true
		return m[1] + xmlEscapeValue(sv.Value) + m[5]
	})
	out = xmlSessionAttrRe.ReplaceAllStringFunc(out, func(match string) string {
		m := xmlSessionAttrRe.FindStringSubmatch(match)
		sv, ok := s.values[normaliseName(m[1])]
		if !ok {
			return match
		}
		changed = true
		quote := m[2][:1]
		return m[1] + "=" + quote + xmlEscapeValue(sv.Value) + quote
	})
	out = yamlNameValueRe.ReplaceAllStringFunc(out, func(match string) string {
		m := yamlNameValueRe.FindStringSubmatch(match)
		sv, ok := s.values[normaliseName(m[2])]
		if !ok {
			return match
		}
		changed = true
		return m[1] + sv.Value
	})
	out = yamlSessionLineRe.ReplaceAllStringFunc(out, func(match string) string {
		m := yamlSessionLineRe.FindStringSubmatch(match)
		sv, ok := s.values[normaliseName(m[2])]
		if !ok {
			return match
		}
		changed = true
		value := sv.Value
		if strings.HasPrefix(m[3], "\"") || strings.HasPrefix(m[3], "'") {
			quote := m[3][:1]
			if quote == "'" {
				value = strings.ReplaceAll(value, "'", "''")
			} else {
				value = strings.NewReplacer(
					`\`, `\\`, `"`, `\"`).Replace(value)
			}
			value = quote + value + quote
		} else if strings.ContainsAny(value, " \t:#&*?|<>=!%@`\"'") ||
			value == "" {
			// A plain YAML scalar cannot carry these
			// bytes without changing the mapping.
			value = "'" + strings.ReplaceAll(value, "'", "''") + "'"
		}
		return m[1] + value + m[4]
	})
	return out, changed
}

// SessionValueStore is the latest session-bound values of one
// identity.
//
// One store serves one identity's session: values are refreshed by
// observing that identity's newer exchanges and are only ever
// substituted into that same identity's replays. Mixing stores
// across identities would plant one session's tokens into
// another's requests — the exact confusion this module exists to
// remove.
type SessionValueStore struct {
	mu     sync.RWMutex
	values map[string]models.SessionValue
	order  []string
}

// NewSessionValueStore returns an empty store.
func NewSessionValueStore() *SessionValueStore {
	return &SessionValueStore{values: make(map[string]models.SessionValue)}
}

// String renders the store count-only (2026-12-25):
// default struct formatting would print every learned
// session value into a log line.
func (s *SessionValueStore) String() string {
	if s == nil {
		return "SessionValueStore{nil}"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fmt.Sprintf("SessionValueStore{Fields:%d}", len(s.values))
}

// GoString keeps %#v formatting count-only too.
func (s *SessionValueStore) GoString() string { return s.String() }

// MarshalJSON exports the store count-only; learned
// values are session material, never export payload.
func (s *SessionValueStore) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(struct {
		Fields int `json:"fields"`
	}{Fields: len(s.values)})
}

// MarshalText renders the store count-only as a scalar.
func (s *SessionValueStore) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// LogValue is the structured-logging form: count-only.
func (s *SessionValueStore) LogValue() slog.Value {
	if s == nil {
		return slog.StringValue("SessionValueStore{nil}")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slog.GroupValue(slog.Int("fields", len(s.values)))
}

// Observe learns from one recorded exchange's response.
//
// It returns the SessionValues this call newly learned or changed,
// in first-seen order; a value re-observed unchanged is not
// returned again. When a field's value rotates, the store keeps
// the newest and reports the change.
func (s *SessionValueStore) Observe(exchange models.Exchange) []models.SessionValue {
	learned := []models.SessionValue{}
	source := sourceEndpoint(exchange)
	items := extractFromExchange(exchange)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		// A zero-value store (no constructor) is usable.
		s.values = make(map[string]models.SessionValue)
	}
	for _, item := range items {
		key := normaliseName(item.name)
		if current, ok := s.values[key]; ok && current.Value == item.value {
			continue
		}
		name := item.name
		if containsSecretShape(name) {
			// The stored name prints in reports; a
			// secret-shaped field name is tracked by its
			// normalised key, never echoed (2026-12-26).
			name = "{redacted}"
		}
		sv := models.SessionValue{
			Name:           name,
			Value:          item.value,
			SourceEndpoint: source,
		}
		if _, ok := s.values[key]; !ok {
			if len(s.order) >= maxDistinctFields {
				continue
			}
			s.order = append(s.order, key)
		}
		s.values[key] = sv
		learned = append(learned, sv)
	}
	return learned
}

// Learn observes a whole recording, in order. It returns every
// value newly learned or changed across the batch.
func (s *SessionValueStore) Learn(exchanges []models.Exchange) []models.SessionValue {
	learned := []models.SessionValue{}
	for _, exchange := range exchanges {
		learned = append(learned, s.Observe(exchange)...)
	}
	return learned
}

// ValueOf returns the current value for a field name (matched
// normalised, so `CSRF-Token` finds a value learned as
// `csrf_token`), or "" if the store never saw the field.
func (s *SessionValueStore) ValueOf(name string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sv, ok := s.values[normaliseName(name)]; ok {
		return sv.Value
	}
	return ""
}

// Has reports whether the store holds a value for a field name.
func (s *SessionValueStore) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.values[normaliseName(name)]
	return ok
}

// All returns every stored value, in first-seen order.
func (s *SessionValueStore) All() []models.SessionValue {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.SessionValue, 0, len(s.order))
	for _, key := range s.order {
		out = append(out, s.values[key])
	}
	return out
}

// Substitute returns a copy of exchange with session-bound fields
// in its URL query and request body refreshed from this store.
//
// Fields are matched by normalised name against the store; fields
// the store never saw, and everything that is not a session field,
// pass through untouched. The input exchange is never mutated.
// The copy keeps the input's identity label, method, status and
// response body — labelling and sending are the replay engine's
// job; this only refreshes the values.
func (s *SessionValueStore) Substitute(exchange models.Exchange) models.Exchange {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.values) == 0 {
		return exchange
	}
	out := exchange
	out.URL = s.substituteURL(exchange.URL)
	out.RequestBody = s.substituteBody(exchange.RequestBody)
	return out
}

func (s *SessionValueStore) substituteURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	changed := false
	if parsed.RawQuery != "" {
		refreshed, queryChanged := s.substitutePairs(parsed.RawQuery)
		if queryChanged {
			parsed.RawQuery = refreshed
			changed = true
		}
	}
	// Matrix parameters in the path carry session fields
	// too (/submit;csrf_token=...): refresh them in place,
	// preserving the route and unrelated parameters
	// (review 2026-12-26).
	if strings.Contains(parsed.EscapedPath(), ";") {
		segments := strings.Split(parsed.EscapedPath(), "/")
		for i, segment := range segments {
			head, matrix, found := strings.Cut(segment, ";")
			if !found {
				continue
			}
			refreshed, matrixChanged := s.substitutePairs(matrix)
			if matrixChanged {
				segments[i] = head + ";" + refreshed
				changed = true
			}
		}
		if changed {
			escaped := strings.Join(segments, "/")
			if decoded, derr := url.PathUnescape(escaped); derr == nil {
				parsed.Path = decoded
				parsed.RawPath = escaped
			}
		}
	}
	if !changed {
		return rawURL
	}
	return parsed.String()
}

// repeatedlyQueryUnescape decodes a pair name
// repeatedly (bounded), so a double-encoded spelling
// is judged as the name a twice-decoding server reads.
// "+" means space only on the first pass; a malformed
// later pass keeps the last good decoding.
func repeatedlyQueryUnescape(s string) string {
	for i := 0; i < 4; i++ {
		raw := s
		if i == 0 {
			raw = strings.ReplaceAll(raw, "+", " ")
		}
		decoded, err := url.QueryUnescape(raw)
		if err != nil || decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// substitutePairs refreshes session fields in a query /
// form string chunk by chunk. Chunks that are not
// refreshed — flag parameters without "=", undecodable
// pairs, unrelated fields — are preserved verbatim
// instead of being dropped by a parse/re-encode round
// trip.
func (s *SessionValueStore) substitutePairs(raw string) (string, bool) {
	// Both "&" and ";" separate pairs (frameworks accept
	// either); the separator itself is preserved, so
	// refreshing one pair never swallows the next.
	chunks := []string{}
	seps := []string{}
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '&' || raw[i] == ';' {
			chunks = append(chunks, raw[start:i])
			seps = append(seps, raw[i:i+1])
			start = i + 1
		}
	}
	chunks = append(chunks, raw[start:])
	// Name/value split carrier (lane L wave 19).
	carrierValue := ""
	for _, chunk := range chunks {
		name, value, ok := strings.Cut(chunk, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(repeatedlyQueryUnescape(name)) {
		case "name", "key", "field":
			if sv, ok := s.values[normaliseName(
				repeatedlyQueryUnescape(value))]; ok {
				carrierValue = sv.Value
			}
		}
	}
	changed := false
	for i, chunk := range chunks {
		eq := strings.Index(chunk, "=")
		if eq < 0 {
			continue
		}
		name, err := url.QueryUnescape(chunk[:eq])
		if err != nil {
			continue
		}
		value, err := url.QueryUnescape(chunk[eq+1:])
		if err != nil {
			continue
		}
		var replacement string
		// A double-encoded name (%2563srf_token) is the
		// same field to a twice-decoding server, so the
		// store lookup decodes repeatedly (review
		// 2026-12-29); the recorded name spelling is
		// preserved verbatim in the replacement.
		lookup := repeatedlyQueryUnescape(chunk[:eq])
		// Bracket-nested form name (user[csrf_token]):
		// the inner name is the session field (lane L
		// wave 5); the recorded spelling is preserved.
		if open := strings.IndexByte(lookup, '['); open >= 0 &&
			strings.HasSuffix(lookup, "]") && len(lookup) > open+2 {
			lookup = lookup[open+1 : len(lookup)-1]
		}
		if carrierValue != "" {
			switch strings.ToLower(lookup) {
			case "value", "data", "content":
				replacement = chunk[:eq] + "=" +
					url.QueryEscape(carrierValue)
				if replacement != chunk {
					changed = true
				}
				chunks[i] = replacement
				continue
			}
		}
		if sv, ok := s.values[normaliseName(lookup)]; ok {
			replacement = chunk[:eq] + "=" +
				url.QueryEscape(sv.Value)
			if replacement != chunk {
				changed = true
			}
		} else {
			// Decodable unrelated pairs keep the historic
			// re-encoded form.
			replacement = url.QueryEscape(name) + "=" +
				url.QueryEscape(value)
		}
		chunks[i] = replacement
	}
	var out strings.Builder
	for i, chunk := range chunks {
		if i > 0 {
			out.WriteString(seps[i-1])
		}
		out.WriteString(chunk)
	}
	return out.String(), changed
}

func (s *SessionValueStore) substituteBody(body string) string {
	trimmed := strings.TrimPrefix(body, "\ufeff")
	if trimmed == "" {
		return body
	}
	parsed, err := jsonx.Parse([]byte(trimmed))
	if err == nil {
		// A JSON scalar body is not a form to pair-rewrite.
		switch parsed.(type) {
		case *jsonx.Object, []any:
			refreshed, changed := s.refreshJSON(parsed, 0)
			if !changed {
				return body
			}
			return jsonx.Dumps(refreshed)
		}
		return body
	}
	// A multipart body carries its session fields as
	// parts, not pairs (review 2026-12-28 second pass).
	if refreshed, isMultipart := s.substituteMultipart(trimmed); isMultipart {
		return refreshed
	}
	if refreshed, changed := s.substituteXMLYAML(trimmed); changed {
		return refreshed
	}
	if refreshed, changed := s.substitutePairs(trimmed); changed {
		return refreshed
	}
	return body
}

// refreshJSON rebuilds a parsed JSON value with session fields
// refreshed. It reports whether anything changed, so callers can
// tell a no-op from a rewrite (Python: the same object is
// returned when nothing changed).
func (s *SessionValueStore) refreshJSON(value any, depth int) (any, bool) {
	switch v := value.(type) {
	case *jsonx.Object:
		changed := false
		refreshed := &jsonx.Object{Keys: append([]string{}, v.Keys...), Values: make(map[string]any, len(v.Values))}
		carrierValue := ""
		for _, nameKey := range []string{"name", "key", "field"} {
			if name, ok := v.Values[nameKey].(string); ok {
				if sv, ok := s.values[normaliseName(name)]; ok {
					carrierValue = sv.Value
				}
			}
		}
		for _, key := range v.Keys {
			item := v.Values[key]
			if carrierValue != "" {
				switch key {
				case "value", "data", "content":
					if current, isScalar := scalarToStr(item); !isScalar ||
						current != carrierValue {
						changed = true
					}
					refreshed.Values[key] = carrierValue
					continue
				}
			}
			keyNorm := normaliseName(key)
			if sv, ok := s.values[keyNorm]; ok {
				if arr, isArray := item.([]any); isArray {
					// Array-wrapped values refresh element
					// by element (review 2026-12-29).
					newItem, itemChanged := s.refreshSessionArray(arr, sv.Value, depth)
					refreshed.Values[key] = newItem
					changed = changed || itemChanged
					continue
				}
				// A null/bool/float placeholder is a stale
				// value like any other; containers recurse.
				switch item.(type) {
				case nil, bool:
					refreshed.Values[key] = sv.Value
					changed = true
					continue
				case json.Number:
					if _, isScalar := scalarToStr(item); !isScalar {
						refreshed.Values[key] = sv.Value
						changed = true
						continue
					}
				}
				if current, isScalar := scalarToStr(item); isScalar {
					// A numeric field stays numeric when
					// the learned value is an integer.
					if _, isNumber := item.(json.Number); isNumber {
						if isCanonicalInt(sv.Value) {
							refreshed.Values[key] = json.Number(sv.Value)
						} else {
							refreshed.Values[key] = sv.Value
						}
					} else {
						refreshed.Values[key] = sv.Value
					}
					if sv.Value != current {
						changed = true
					}
					continue
				}
			}
			if depth < maxLookupDepth {
				switch item.(type) {
				case *jsonx.Object, []any:
					newItem, itemChanged := s.refreshJSON(item, depth+1)
					refreshed.Values[key] = newItem
					changed = changed || itemChanged
					continue
				}
			}
			refreshed.Values[key] = item
		}
		if !changed {
			return value, false
		}
		return refreshed, true
	case []any:
		if depth < maxLookupDepth {
			changed := false
			refreshed := make([]any, len(v))
			for i, item := range v {
				newItem, itemChanged := s.refreshJSON(item, depth+1)
				refreshed[i] = newItem
				changed = changed || itemChanged
			}
			if !changed {
				return value, false
			}
			return refreshed, true
		}
		return value, false
	default:
		return value, false
	}
}

// refreshSessionArray refreshes the scalar elements of
// an array-wrapped session value; nested arrays recurse
// (bounded), objects refresh by their own field names.
func (s *SessionValueStore) refreshSessionArray(arr []any, value string, depth int) (any, bool) {
	changed := false
	refreshed := make([]any, len(arr))
	for i, item := range arr {
		switch element := item.(type) {
		case []any:
			if depth < maxLookupDepth {
				newItem, itemChanged := s.refreshSessionArray(element, value, depth+1)
				refreshed[i] = newItem
				changed = changed || itemChanged
			} else {
				refreshed[i] = item
			}
		case *jsonx.Object:
			if depth < maxLookupDepth {
				newItem, itemChanged := s.refreshJSON(item, depth+1)
				refreshed[i] = newItem
				changed = changed || itemChanged
			} else {
				refreshed[i] = item
			}
		default:
			if current, isScalar := scalarToStr(item); isScalar {
				if _, isNumber := item.(json.Number); isNumber &&
					isCanonicalInt(value) {
					refreshed[i] = json.Number(value)
				} else {
					refreshed[i] = value
				}
				if value != current {
					changed = true
				}
			} else {
				// Null/bool/float placeholders are stale
				// values like any other.
				refreshed[i] = value
				changed = true
			}
		}
	}
	if !changed {
		return arr, false
	}
	return refreshed, true
}

// parseQSL parses a query string or form body the way Python's
// parse_qsl(keep_blank_values=True) does: "&"-separated chunks,
// each split on the first "="; chunks without "=" are dropped;
// names and values are percent-decoded ("+" decodes to a space).
// Order and duplicates are preserved.
func parseQSL(s string) [][2]string {
	pairs := [][2]string{}
	if s == "" {
		return pairs
	}
	for _, chunk := range strings.Split(s, "&") {
		i := strings.Index(chunk, "=")
		if i < 0 {
			continue
		}
		name, err1 := url.QueryUnescape(chunk[:i])
		value, err2 := url.QueryUnescape(chunk[i+1:])
		if err1 != nil || err2 != nil {
			continue
		}
		pairs = append(pairs, [2]string{name, value})
	}
	return pairs
}

func pairsEqual(a, b [][2]string) bool {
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

func allChunksHaveEquals(body string) bool {
	for _, chunk := range strings.Split(body, "&") {
		if !strings.Contains(chunk, "=") {
			return false
		}
	}
	return true
}

// ExtractSessionValues is an offline convenience: learn a whole
// recording and return the final value of every session field it
// contained.
func ExtractSessionValues(exchanges []models.Exchange) []models.SessionValue {
	store := NewSessionValueStore()
	store.Learn(exchanges)
	return store.All()
}

// isCanonicalInt reports whether s is a canonical JSON
// integer spelling ("0", "123", "-45"): learned values
// like "0123" or "+123" must stay strings, or the
// substituted body would carry invalid/lossy JSON.
func isCanonicalInt(s string) bool {
	if s == "" {
		return false
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || len(digits) > 1 && digits[0] == '0' {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

// sourceEndpoint renders where a value was learned
// without leaking the URL's secrets: method normalised,
// userinfo/query/fragment dropped, ID/token-shaped path
// segments folded.
func sourceEndpoint(exchange models.Exchange) string {
	method := displayMethod(exchange.Method)
	parsed, err := url.Parse(exchange.URL)
	if err != nil || parsed.Host == "" {
		return method + " /"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = stripFormatChars(seg)
		// Matrix parameters ride after ";": the route is
		// the part before it, the parameters may carry a
		// session id and never print.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		segments = append(segments, displaySegment(seg))
	}
	return method + " " + parsed.Scheme + "://" +
		displayHost(parsed.Host) +
		"/" + strings.Join(segments, "/")
}

// stripFormatChars drops control and format/bidi
// characters that would spoof a printed report line.
func stripFormatChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, s)
}

var secretPrefixes = []string{
	"sk-", "sk_", "ghp_", "gho_", "ghu_", "github_pat_", "akia", "asia",
	"xoxb-", "xoxp-", "xoxe-", "aiza", "glpat-", "bearer", "basic",
	"whsec_", "npm_", "hf_", "rk_live_", "sk_live", "pypi-", "dop_v1_",
}

func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return models.IsTokenPathSegment(s)
}

// displayMethod renders a recorded method only when it is
// shaped like one; a credential recorded as the method
// never prints.
func displayMethod(raw string) string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	})
	if len(fields) == 0 {
		return "GET"
	}
	method := strings.ToUpper(stripFormatChars(fields[0]))
	if len(method) > 32 || containsSecretShape(method) {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// displayHost folds secret-shaped host labels (a token
// subdomain) while ordinary hosts stay readable.
func displayHost(host string) string {
	// Fold fullwidth/lookalike spellings first: a
	// secret-shaped label in fullwidth letters is still
	// the secret once rendered, and an ordinary
	// fullwidth host reads as its ASCII spelling.
	host = strings.Map(func(r rune) rune {
		if folded, ok := nameLookalikes[r]; ok {
			return folded
		}
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		}
		return r
	}, host)
	host = stripFormatChars(host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		// A port rides on the last label; judge the
		// label without it.
		name := label
		if j := strings.LastIndex(label, ":"); j >= 0 &&
			!strings.Contains(label, "]") {
			name = label[:j]
		}
		if containsSecretShape(name) {
			labels[i] = "{redacted}" + label[len(name):]
		}
	}
	return strings.Join(labels, ".")
}

// displaySegment folds ID/token segments and
// credential-shaped glued segments (user:secret,
// password=secret, email addresses).
func displaySegment(seg string) string {
	// A percent-encoded spelling is judged decoded
	// (2026-12-25): "alice%3Ahunter2" is the same
	// credential-bearing segment as "alice:hunter2".
	if decoded, err := url.PathUnescape(seg); err == nil &&
		decoded != seg && displaySegment(decoded) == "{redacted}" {
		return "{redacted}"
	}
	if isIDSegment(seg) {
		return "{id}"
	}
	if folded := models.FoldPathSegment(seg); folded != seg {
		return folded
	}
	if containsSecretShape(seg) {
		return "{redacted}"
	}
	if strings.Contains(seg, "@") {
		return "{redacted}" // email-shaped, dotless included
	}
	for _, sep := range []string{":", "="} {
		if i := strings.Index(seg, sep); i > 0 {
			name, value := seg[:i], seg[i+1:]
			if credentialName(name) || len(value) >= 4 ||
				models.IsTokenPathSegment(value) {
				return "{redacted}"
			}
		}
	}
	return seg
}

func credentialName(name string) bool {
	normalised := normaliseName(name)
	for _, marker := range []string{
		"password", "passwd", "pwd", "secret", "token",
		"session", "auth", "credential", "apikey", "user",
		"username", "root", "admin",
	} {
		if normalised == marker {
			return true
		}
	}
	return false
}

func isIDSegment(seg string) bool {
	digits := seg != ""
	for _, r := range seg {
		if r < '0' || r > '9' {
			digits = false
			break
		}
	}
	if digits {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
				r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}
