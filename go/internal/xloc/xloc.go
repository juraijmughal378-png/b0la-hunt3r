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
// in round 2. Only ID-shaped names and ID-shaped values are
// collected — a session/token-shaped name (token, session, csrf,
// auth, password, secret, api key) is never an observation, so
// no auth material can land in a report. Values shown are object
// IDs from the operator's own recordings, the same as `analyze`
// and `ids` already print.
package xloc

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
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
	values    []string
	isArray   bool
}

// denyNames are normalised parameter names that are never
// identifier observations: session and auth material. A UUID
// under `session` is a session id, not an object id.
var denyNames = map[string]bool{
	"token": true, "session": true, "csrf": true, "auth": true,
	"password": true, "secret": true, "apikey": true,
	"accesskey": true, "sessionid": true, "authtoken": true,
}

// snake normalises a parameter name the way ownership normalises
// volatile keys: camelCase is split, then everything is lowered.
func snake(name string) string {
	return strings.ToLower(camelSplit.ReplaceAllString(name, "${1}_${2}"))
}

// canonicalKey reduces a parameter name to its matching key:
// separators stripped, a trailing "id" removed ("user_id" and
// "userId" both become "user"), the bare name "id" staying "id".
// A resource name from a path segment ("orders") is singularised
// lightly ("order") so it matches the parameter form.
func canonicalKey(name string) string {
	s := snake(name)
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	if s == "id" {
		return "id"
	}
	if strings.HasSuffix(s, "id") {
		s = s[:len(s)-2]
	}
	if s == "" {
		return "id"
	}
	// Light singularisation for path resource names: "orders" ->
	// "order". Guarded so "address", "status" and "class" survive.
	if strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") &&
		!strings.HasSuffix(s, "us") && !strings.HasSuffix(s, "is") && len(s) > 2 {
		s = s[:len(s)-1]
	}
	return s
}

// isIDName reports whether a parameter name marks an identifier:
// the bare "id", or a name ending in "id" after normalisation.
func isIDName(name string) bool {
	s := snake(name)
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	return s == "id" || strings.HasSuffix(s, "id")
}

// isIDShaped reports whether a value looks like an object ID:
// an integer, a UUID, or a 24-hex ObjectId — the ownership
// module's rule.
func isIDShaped(value string) bool {
	return numericRe.MatchString(value) ||
		uuidRe.MatchString(value) ||
		objectIDRe.MatchString(value)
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
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return v.String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// observePath collects ID-shaped URL path segments. The parameter
// name is the preceding segment ("/api/orders/1043" -> "orders");
// a leading ID with no preceding segment is named "id".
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
		key := canonicalKey(name)
		keys := []string{key}
		if key != "id" {
			keys = append(keys, "id")
		}
		*out = append(*out, observation{
			keys:      keys,
			location:  "path",
			fieldPath: "/" + strings.Join(segments[:i+1], "/"),
			values:    []string{seg},
		})
	}
}

// observeQuery collects ID-shaped query parameters, keeping
// duplicate occurrences: url.ParseQuery groups them per name.
func observeQuery(rawURL string, out *[]observation) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		key := canonicalKey(name)
		if denyNames[key] {
			continue
		}
		values := query[name]
		// An ID parameter is one whose name marks an identifier,
		// or whose values are ID-shaped (opaque IDs travel under
		// arbitrary names). Bare numerics under a non-ID name
		// (page=2, limit=10) are pagination, not identifiers.
		shaped := false
		for _, v := range values {
			if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
				shaped = true
			}
		}
		if !isIDName(name) && !shaped {
			continue
		}
		*out = append(*out, observation{
			keys:      []string{key},
			location:  "query",
			fieldPath: name,
			values:    distinct(values),
		})
	}
}

// observeJSON walks a parsed JSON body collecting ID-shaped
// fields. List items share the list's field path; an array value
// under an ID-like key with more than one distinct ID is kept
// as an array observation (the batch shape).
func observeJSON(value any, path string, out *[]observation) {
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			ckey := canonicalKey(key)
			if !denyNames[ckey] {
				if arr, ok := item.([]any); ok {
					ids := []string{}
					for _, elem := range arr {
						if s, ok := scalarID(elem); ok && isIDShaped(s) {
							ids = append(ids, s)
						}
					}
					if isIDName(key) && len(distinct(ids)) > 1 {
						*out = append(*out, observation{
							keys:      []string{ckey},
							location:  "body",
							fieldPath: childPath,
							values:    distinct(ids),
							isArray:   true,
						})
					}
				} else if s, ok := scalarID(item); ok {
					if isIDName(key) || isIDShaped(s) {
						// A UUID-shaped string under any name is
						// an opaque ID; a plain string under a
						// non-ID name is not.
						if isIDName(key) || uuidRe.MatchString(s) || objectIDRe.MatchString(s) {
							*out = append(*out, observation{
								keys:      []string{ckey},
								location:  "body",
								fieldPath: childPath,
								values:    []string{s},
							})
						}
					}
				}
			}
			observeJSON(item, childPath, out)
		}
	case []any:
		for _, item := range v {
			observeJSON(item, path, out)
		}
	}
}

// observeBody collects ID-shaped parameters from the request
// body: JSON bodies are walked; anything else that parses as
// form-encoded pairs is treated as a form body. A body that is
// neither yields nothing.
func observeBody(body string, out *[]observation) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		parsed, err := jsonx.Parse([]byte(body))
		if err != nil {
			return
		}
		observeJSON(parsed, "", out)
		return
	}
	form, err := url.ParseQuery(trimmed)
	if err != nil {
		return
	}
	names := make([]string, 0, len(form))
	for name := range form {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		key := canonicalKey(name)
		if denyNames[key] {
			continue
		}
		values := form[name]
		shaped := false
		for _, v := range values {
			if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
				shaped = true
			}
		}
		if !isIDName(name) && !shaped {
			continue
		}
		*out = append(*out, observation{
			keys:      []string{key},
			location:  "body",
			fieldPath: name,
			values:    distinct(values),
		})
	}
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
			// Duplicate shape: one location carrying more than
			// one distinct value for the key.
			for _, loc := range locationOrder {
				if values, ok := byLocation[loc]; ok && len(values) > 1 {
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
