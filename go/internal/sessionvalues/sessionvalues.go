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
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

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
}

var nonAlnumRe = regexp.MustCompile(`[^a-z0-9]`)

// maxSessionValueLen bounds a learned value: session
// tokens are short; an oversized field is page content,
// not a token to replay into other requests.
const maxSessionValueLen = 16384

// learnableValue reports whether an extracted value may
// be learned: non-empty (an empty placeholder filled by
// script must never overwrite a real token) and bounded.
func learnableValue(value string) bool {
	return value != "" && len(value) <= maxSessionValueLen
}

// normaliseName lowercases a field name and strips
// non-alphanumerics.
func normaliseName(name string) string {
	return nonAlnumRe.ReplaceAllString(strings.ToLower(name), "")
}

// IsSessionField reports whether a field name marks a session-bound
// value (CSRF token, nonce, …) under the module's conservative
// matching rules.
func IsSessionField(name string) bool {
	normalised := normaliseName(name)
	if normalised == "" {
		return false
	}
	for _, marker := range sessionMarkers {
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
	if existing, ok := f.byKey[normalised]; ok {
		existing.name = name
		existing.value = value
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
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			if IsSessionField(key) {
				if text, ok := scalarToStr(item); ok && learnableValue(text) {
					found.set(normaliseName(key), key, text)
				}
			}
			if depth < maxLookupDepth {
				extractFromJSON(item, found, depth+1)
			}
		}
	case []any:
		if depth < maxLookupDepth {
			for _, item := range v {
				extractFromJSON(item, found, depth+1)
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
		if name == "" || !IsSessionField(name) {
			return
		}
		value, ok := tag.attrs["value"]
		if !ok {
			value, ok = tag.attrs["content"]
		}
		if ok && learnableValue(value) {
			found.set(normaliseName(name), name, value)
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
		switch parsed.(type) {
		case *jsonx.Object, []any:
			extractFromJSON(parsed, found, 0)
			return found.items()
		}
	}
	extractFromHTML(body, found)
	return found.items()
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

// Observe learns from one recorded exchange's response.
//
// It returns the SessionValues this call newly learned or changed,
// in first-seen order; a value re-observed unchanged is not
// returned again. When a field's value rotates, the store keeps
// the newest and reports the change.
func (s *SessionValueStore) Observe(exchange models.Exchange) []models.SessionValue {
	learned := []models.SessionValue{}
	source := exchange.Method + " " + exchange.URL
	items := extractFromExchange(exchange)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		key := normaliseName(item.name)
		if current, ok := s.values[key]; ok && current.Value == item.value {
			continue
		}
		sv := models.SessionValue{
			Name:           item.name,
			Value:          item.value,
			SourceEndpoint: source,
		}
		if _, ok := s.values[key]; !ok {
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
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	pairs := parseQSL(parsed.RawQuery)
	refreshed := make([][2]string, 0, len(pairs))
	for _, pair := range pairs {
		if sv, ok := s.values[normaliseName(pair[0])]; ok {
			refreshed = append(refreshed, [2]string{pair[0], sv.Value})
		} else {
			refreshed = append(refreshed, pair)
		}
	}
	if pairsEqual(refreshed, pairs) {
		return rawURL
	}
	parsed.RawQuery = encodePairs(refreshed)
	return parsed.String()
}

func (s *SessionValueStore) substituteBody(body string) string {
	body = strings.TrimPrefix(body, "\ufeff")
	if body == "" {
		return body
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err == nil {
		switch parsed.(type) {
		case *jsonx.Object, []any:
			refreshed, changed := s.refreshJSON(parsed, 0)
			if !changed {
				return body
			}
			return jsonx.Dumps(refreshed)
		}
	}
	pairs := parseQSL(body)
	if len(pairs) > 0 && allChunksHaveEquals(body) {
		refreshed := make([][2]string, 0, len(pairs))
		for _, pair := range pairs {
			if sv, ok := s.values[normaliseName(pair[0])]; ok {
				refreshed = append(refreshed, [2]string{pair[0], sv.Value})
			} else {
				refreshed = append(refreshed, pair)
			}
		}
		if !pairsEqual(refreshed, pairs) {
			return encodePairs(refreshed)
		}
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
		for _, key := range v.Keys {
			item := v.Values[key]
			keyNorm := normaliseName(key)
			if sv, ok := s.values[keyNorm]; ok {
				if current, isScalar := scalarToStr(item); isScalar {
					// A numeric field stays numeric when
					// the learned value is an integer.
					if _, isNumber := item.(json.Number); isNumber {
						if _, err := strconv.ParseInt(sv.Value, 10, 64); err == nil {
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

// encodePairs renders pairs the way Python's urlencode does:
// order preserved, names/values percent-encoded with "+" for
// spaces.
func encodePairs(pairs [][2]string) string {
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, url.QueryEscape(pair[0])+"="+url.QueryEscape(pair[1]))
	}
	return strings.Join(parts, "&")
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
