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
// and `order_id` are one parameter too) and flags three shapes:
//
//   - cross-location: one parameter with different values in two
//     or more locations (path vs query, query vs body, path vs
//     body). The auth check may read one value while the data
//     layer acts on the other.
//   - duplicate-param: one parameter repeated in one location
//     (query or form body) with different values — the classic
//     HPP shape (`?user_id=123&user_id=456`).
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
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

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
	// (models.RedactURL, wave 9): token-shaped path
	// segments fold to "{redacted}", query/fragment/
	// userinfo are dropped. The conflicting values
	// themselves are in Locations.
	URL string
	// Parameter is the canonical parameter key that conflicted.
	Parameter string
	Kind      string
	Locations map[string][]string
}

// Detail explains the conflict in one sentence.
func (c Conflict) Detail() string {
	parts := make([]string, 0, len(locationOrder))
	for _, loc := range locationOrder {
		if values, ok := c.Locations[loc]; ok {
			parts = append(parts, fmt.Sprintf("%s: %s", loc, strings.Join(values, ", ")))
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
	default: // KindArrayID
		n := 0
		if values, ok := c.Locations["body"]; ok {
			n = len(values)
		}
		return fmt.Sprintf("parameter %q carries an array of %d distinct IDs in the body (%s) — a batch shape: the check may see one element while the action uses another", c.Parameter, n, joined)
	}
}

// observation is one sighting of an ID-shaped parameter in one
// location of one exchange. Keys holds the canonical keys the
// sighting matches under: the resource key, plus "id" for a path
// segment (the path ID is the resource's id, so a bare `id` in
// the query or body names the same parameter).
type observation struct {
	keys      []string
	location  string
	fieldPath string // JSON field path (body) or raw name (query) or segment (path)
	scope     string // containing scope for duplicate judgement (body parent path)
	values    []string
	isArray   bool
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
}

// sensitiveCompounds are glued spellings whose parts do not split.
var sensitiveCompounds = map[string]bool{
	"sessionid": true, "authtoken": true, "csrftoken": true,
	"accesstoken": true, "refreshtoken": true, "apikey": true,
	"accesskey": true, "privatekey": true, "secretkey": true,
}

// nameParts splits a parameter name into lowercase parts on
// separators and camelCase/acronym boundaries.
func nameParts(name string) []string {
	runes := []rune(name)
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
	return sensitiveCompounds[strings.Join(parts, "")]
}

// snake normalises a parameter name the way ownership normalises
// volatile keys: camelCase is split, then everything is lowered.
func snake(name string) string {
	return strings.ToLower(camelSplit.ReplaceAllString(name, "${1}_${2}"))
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
}

// canonicalKey reduces a parameter name to its matching key:
// separators stripped, a trailing "id"/"ids" removed ("user_id",
// "userId" and "userIds" all become "user"), the bare name "id"
// staying "id". A resource name from a path segment ("orders",
// "companies") is singularised lightly ("order", "company") so
// it matches the parameter form.
func canonicalKey(name string) string {
	s := gluedName(name)
	if s == "id" || s == "ids" {
		return "id"
	}
	if strings.HasSuffix(s, "ids") && !nonIDWords[s] {
		s = s[:len(s)-3]
	} else if strings.HasSuffix(s, "id") && !nonIDWords[s] {
		s = s[:len(s)-2]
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
	if nonIDWords[s] {
		return false
	}
	return s == "id" || s == "ids" || strings.HasSuffix(s, "id") ||
		strings.HasSuffix(s, "ids") || strings.HasSuffix(s, "uuid")
}

// isIDShaped reports whether a value looks like an object ID:
// an integer, a UUID, or a 24-hex ObjectId — the ownership
// module's rule.
func isIDShaped(value string) bool {
	return numericRe.MatchString(value) ||
		uuidRe.MatchString(value) ||
		objectIDRe.MatchString(value)
}

var slugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*$`)

// isCollectableValue reports whether a value is identifier-shaped
// enough to collect and print: an integer, UUID, ObjectId, or a
// short slug. Controls, whitespace, a JWT shape and over-long
// opaque tokens under an id name are not collected.
func isCollectableValue(value string) bool {
	if isIDShaped(value) {
		return true
	}
	if len(value) == 0 || len(value) > 64 || !slugRe.MatchString(value) {
		return false
	}
	if strings.Count(value, ".") == 2 && len(value) > 40 {
		return false // JWT-shaped
	}
	// A long separator-free alphanumeric run is a token/hash
	// shape, not a slug (nanoid/cuid/ULID stay under the cap).
	if len(value) > 32 && !strings.ContainsAny(value, "-_.~") {
		return false
	}
	return true
}

// normaliseValue folds spellings of the same identifier: UUID
// and ObjectId hex case, and leading-zero integers.
func normaliseValue(value string) string {
	if uuidRe.MatchString(value) || objectIDRe.MatchString(value) {
		return strings.ToLower(value)
	}
	if numericRe.MatchString(value) {
		trimmed := strings.TrimLeft(value, "0")
		if trimmed == "" {
			return "0"
		}
		return trimmed
	}
	if strings.HasPrefix(value, "-") && numericRe.MatchString(value[1:]) {
		trimmed := strings.TrimLeft(value[1:], "0")
		if trimmed == "" {
			return "0"
		}
		return "-" + trimmed
	}
	return value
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

// distinct returns the values deduplicated, in sorted order.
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
		// a fractional value is not an identifier.
		if len(v.String()) > 100 {
			return "", false
		}
		if rat, ok := new(big.Rat).SetString(v.String()); ok && rat.IsInt() {
			return rat.Num().String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// observePath collects ID-shaped URL path segments. The parameter
// name is the preceding segment ("/api/orders/1043" -> "orders");
// a leading ID with no preceding segment is named "id". An ID
// under a session/token resource segment is credential material,
// never an observation.
func observePath(rawURL string, out *[]observation) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	for i, seg := range segments {
		if !isIDShaped(seg) {
			continue
		}
		name := "id"
		if i > 0 {
			name = segments[i-1]
		}
		if isSensitiveName(name) {
			continue
		}
		key := canonicalKey(name)
		keys := []string{key}
		if key != "id" {
			keys = append(keys, "id")
		}
		*out = append(*out, observation{
			keys:      keys,
			location:  "path",
			fieldPath: "/" + strings.Join(segments[:i+1], "/"),
			values:    []string{normaliseValue(seg)},
		})
	}
}

// normaliseParamName folds bracket parameter spellings:
// user_id[] and user_id[0] are user_id, user[id] is user_id.
func normaliseParamName(name string) string {
	name = strings.TrimSpace(name)
	open := strings.Index(name, "[")
	if open < 0 {
		return name
	}
	outer := name[:open]
	rest := name[open:]
	inners := []string{}
	for strings.HasPrefix(rest, "[") {
		close := strings.Index(rest, "]")
		if close < 0 {
			break
		}
		inners = append(inners, rest[1:close])
		rest = rest[close+1:]
	}
	for _, inner := range inners {
		if inner == "" || numericRe.MatchString(inner) {
			continue
		}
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
			if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
				shaped = true
			}
		}
		if !isIDName(name) && !shaped {
			continue
		}
		values := collectableValues(rawValues)
		if len(values) == 0 {
			continue
		}
		*out = append(*out, observation{
			keys:      []string{canonicalKey(name)},
			location:  location,
			fieldPath: rawName,
			values:    values,
		})
	}
}

// observeQuery collects ID-shaped query parameters.
func observeQuery(rawURL string, out *[]observation) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	observePairs(parsePairs(parsed.RawQuery), "query", out)
}

// observeJSON walks a parsed JSON body collecting ID-shaped
// fields. List items share the list's field path; an array value
// under an ID-like key with more than one distinct ID is kept
// as an array observation (the batch shape). A sensitive key is
// never an observation, and neither is a bare id nested under a
// sensitive parent object.
func observeJSON(value any, path string, parentKey string, out *[]observation) {
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			ckey := canonicalKey(key)
			bareUnderSensitive := ckey == "id" && isSensitiveName(parentKey)
			if !isSensitiveName(key) && !bareUnderSensitive {
				if arr, ok := item.([]any); ok {
					ids := []string{}
					for _, elem := range arr {
						if s, ok := scalarID(elem); ok && isCollectableValue(s) {
							ids = append(ids, normaliseValue(s))
						}
					}
					if isIDName(key) && len(distinct(ids)) > 1 {
						*out = append(*out, observation{
							keys:      []string{ckey},
							location:  "body",
							fieldPath: childPath,
							scope:     path,
							values:    distinct(ids),
							isArray:   true,
						})
					}
				} else if s, ok := scalarID(item); ok && isCollectableValue(s) {
					// A UUID/ObjectId-shaped string under any name
					// is an opaque ID; a plain value needs an
					// ID-shaped name.
					if isIDName(key) || uuidRe.MatchString(s) || objectIDRe.MatchString(s) {
						*out = append(*out, observation{
							keys:      []string{ckey},
							location:  "body",
							fieldPath: childPath,
							scope:     path,
							values:    []string{normaliseValue(s)},
						})
					}
				}
			}
			observeJSON(item, childPath, key, out)
		}
	case []any:
		for _, item := range v {
			observeJSON(item, path, parentKey, out)
		}
	}
}

// observeBody collects ID-shaped parameters from the request
// body: JSON bodies are walked; anything else that parses as
// form-encoded pairs is treated as a form body. A body that is
// neither yields nothing.
func observeBody(body string, out *[]observation) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		parsed, err := jsonx.Parse([]byte(trimmed))
		if err != nil {
			return
		}
		observeJSON(parsed, "", "", out)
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
		// Group observations by canonical key.
		byKey := map[string][]observation{}
		keyOrder := []string{}
		for _, obs := range observations {
			for _, key := range obs.keys {
				if _, ok := byKey[key]; !ok {
					keyOrder = append(keyOrder, key)
				}
				byKey[key] = append(byKey[key], obs)
			}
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
						IdentityLabel: exchange.IdentityLabel,
						Method:        exchange.Method,
						URL:           models.RedactURL(exchange.URL),
						Parameter:     key,
						Kind:          KindArrayID,
						Locations:     map[string][]string{"body": o.values},
					})
				}
			}
			// Duplicate shape: the query or body carrying more
			// than one distinct value for the key. The path is
			// excluded — a nested path carries two resource ids
			// by design — and a bare body "id" is judged within
			// its parent object, so {"user":{"id":1},
			// "order":{"id":2}} is two objects, not a duplicate.
			// Aliased named keys at any body level still count.
			for _, loc := range []string{"query", "body"} {
				groups := map[string][]string{}
				groupOrder := []string{}
				for _, o := range obs {
					if o.location != loc {
						continue
					}
					scope := ""
					if loc == "body" && key == "id" {
						scope = o.scope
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
						IdentityLabel: exchange.IdentityLabel,
						Method:        exchange.Method,
						URL:           models.RedactURL(exchange.URL),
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
						IdentityLabel: exchange.IdentityLabel,
						Method:        exchange.Method,
						URL:           models.RedactURL(exchange.URL),
						Parameter:     key,
						Kind:          KindCrossLocation,
						Locations:     locations,
					})
				}
			}
		}
		// Deterministic order within the exchange.
		sort.SliceStable(found, func(a, b int) bool {
			if kindRank[found[a].Kind] != kindRank[found[b].Kind] {
				return kindRank[found[a].Kind] < kindRank[found[b].Kind]
			}
			return found[a].Parameter < found[b].Parameter
		})
		conflicts = append(conflicts, found...)
	}
	return conflicts
}
