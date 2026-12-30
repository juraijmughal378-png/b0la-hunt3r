// Package ownership is the ownership map: which identity owns
// which object (Go port).
//
// The map learns from recorded exchanges: every object ID an
// identity is seen touching is attributed to that identity, first
// owner wins. An ID later seen under a different identity is a
// conflict — the original owner is kept and the conflict stays
// visible via Conflicts, because the Oracle treats conflicted
// objects as unusable evidence (they are often shared or public
// objects, not BOLA targets).
//
// Objects are keyed by (object ID, endpoint family), not by bare
// ID: some apps (Juice Shop) reuse the same numeric ID in several
// tables — alice's address 7, alice's card 7 and bob's basket 7 are
// three different objects that a bare-ID map cannot tell apart
// (verified live, 2026-12-03). The endpoint family is the source
// endpoint with concrete IDs normalised away, so the same route for
// different objects shares a family. OwnerOf remains a bare-ID
// lookup and is only meaningful when the ID is unambiguous;
// OwnerOfAt resolves an ID within one endpoint's family.
//
// A conflict is narrow: the same (family, ID) claimed by two
// identities — one attribution must be wrong. The same bare ID
// claimed by different identities in different families is
// cross-collection ID reuse, not a conflict: each (family, ID)
// attribution is sound, but the bare ID is ambiguous and OwnerOf
// cannot be trusted for it. Conflicts reports only true conflicts;
// AmbiguousIDs reports the reuse.
//
// IDs extracted from a JSON body are keyed more finely than path
// IDs: their family is the endpoint family plus the field path the
// ID was found at (ExtractObjectRefs), e.g.
// `vehicle/vehicles#vehicles.id` vs
// `vehicle/vehicles#vehicles.owner_id`. Route-level families alone
// were too coarse for body IDs — list responses nest many kinds of
// sub-object IDs whose small integer values collided inside the
// single list family and produced false conflicts (19 in the
// 2026-12-03 crAPI lab map; see docs/lab-ownership-findings.md).
// Path-segment IDs keep the plain endpoint family: the route itself
// names their kind.
//
// The map also marks shared objects: when two different identities
// fetch the same (family, ID) with a GET and receive identical
// content for that object — the response body for a path ID, the
// containing JSON object for a body-extracted ID — the object is
// public/shared content, not private evidence. Since 2026-12-04 a
// second, representation-tolerant rule runs alongside: when the
// containing objects are not identical but their core projections
// agree — scalar fields only, volatile bookkeeping fields
// (timestamps, counters) removed, at least two non-ID scalar fields
// required — the object is also marked shared. That is the
// list-view/detail-view case: one public object, two shapes. The
// loosening is conservative in the direction that matters — it can
// only reclassify objects both identities already received in
// their own traffic; an object only one identity ever fetched can
// never be marked. Such objects are queryable via IsShared /
// SharedObjects so evidence logic can exclude them. (A conflict is
// still recorded for them: first-owner-wins is unchanged. Shared
// marking is the separate signal that says "this conflict is a
// public object, not a map error and not a BOLA target".)
//
// Conflicts split the same way: SharedConflicts returns the
// conflicts whose object is marked shared (public content both
// identities legitimately read — noise, not a target), and
// NonSharedConflicts returns the rest, the conflicts worth
// investigating. Conflicts still returns every conflict, split or
// not, so the split never hides a signal — it labels it.
//
// Mirrors b0la_hunt3r/ownership.py.
package ownership

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
	camelSplit = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// isIDField reports whether a JSON field name names an
// object ID: id, *_id, or camelCase *Id / *ID
// (ownerId, userID). Lookalikes ending in lowercase
// "id" (valid, grid, covid) are not ID fields.
func isIDField(key string) bool {
	// Disguised spellings judge as the field they imitate:
	// owner_id<ZW> counted as content and marked identical
	// shells shared (2026-12-26 review).
	key = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return foldDisguisedRune(r)
	}, key)
	lowered := strings.ToLower(key)
	if lowered == "id" || strings.HasSuffix(lowered, "_id") {
		return true
	}
	if strings.HasSuffix(key, "Id") || strings.HasSuffix(key, "ID") {
		prefix := key[:len(key)-2]
		return prefix != "" && !strings.HasSuffix(prefix, "_")
	}
	return false
}

// NormalizeLabel folds identity-label padding: format
// characters drop, controls/whitespace break fields,
// first field wins. Case is preserved. Homoglyph,
// fullwidth and styled spellings fold to the Latin label
// they imitate, and a secret/email/oversized label
// redacts to {redacted}~hash. Exported so every consumer
// that compares a label against a map owner (the access
// matrix) folds exactly as the map did when it learned
// the owner — a second, weaker fold there derived the
// owner as a non-owner and fabricated policy violations
// (lane M wave2, 2026-12-30).
func NormalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if folded, ok := labelHomoglyphs[r]; ok {
			return folded
		}
		return foldDisguisedRune(r)
	}, label)
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	// A secret/email/comma-forging or oversized label never
	// prints (2026-12-26 review, sibling precedent): it
	// redacts with a hash suffix so distinct labels stay
	// distinct owners.
	if strings.ContainsAny(label, "@,=") || containsSecretShape(label) ||
		models.IsTokenPathSegment(label) ||
		len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

var labelHomoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
}

func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
		"whsec_", "npm_", "pypi-", "-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

// normalizeMethod upper-cases and drops whitespace and
// controls, keeping token characters.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(method) {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// canonicalID folds ID spellings that name the same
// object: numeric leading zeros (signed too, so -05, -5
// and -0/0 collide), UUID/ObjectId case.
// The raw first-seen spelling is kept on the stored
// object; only map keys use the canonical form.
func canonicalID(id string) string {
	if numericRe.MatchString(id) {
		trimmed := strings.TrimLeft(strings.TrimPrefix(id, "-"), "0")
		if trimmed == "" {
			return "0"
		}
		if strings.HasPrefix(id, "-") {
			return "-" + trimmed
		}
		return trimmed
	}
	if uuidRe.MatchString(id) || objectIDRe.MatchString(id) {
		return strings.ToLower(id)
	}
	return id
}

// safeObjectID redacts a secret-shaped ID value with a
// hash suffix so distinct values stay distinct without
// printing the secret (review 2026-12-28): a whsec_…
// string in an id field was stored and returned verbatim.
func safeObjectID(id string) string {
	if containsSecretShape(id) || models.IsTokenPathSegment(id) {
		sum := sha256.Sum256([]byte(id))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return id
}

// scrubSourceEndpoint strips userinfo, query and fragment
// from a stored "METHOD url" endpoint (review
// 2026-12-28): credentials in the recorded URL must not
// ride into AllObjects/evidence verbatim.
func scrubSourceEndpoint(endpoint string) string {
	method, raw, found := strings.Cut(endpoint, " ")
	if !found {
		method, raw = "", endpoint
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		// Unparseable: keep only up to any query/fragment.
		raw = strings.TrimSpace(raw)
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		if method != "" {
			return method + " " + raw
		}
		return raw
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	if method != "" {
		return method + " " + parsed.String()
	}
	return parsed.String()
}

// contentDigest is a stable fingerprint of a parsed JSON value
// (key order aside).
func contentDigest(value any) string {
	canonical, err := jsonx.Canonical(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// isVolatileKey reports whether a field name is bookkeeping whose
// value legitimately changes between two fetches of the same
// object: timestamps (*_at, timestamp) and counters (*_count,
// count, views, likes, …). The key is normalised to snake_case
// first, so camelCase spellings (CreatedAt, commentCount) are
// caught as well.
func isVolatileKey(key string) bool {
	snake := strings.ToLower(camelSplit.ReplaceAllString(key, "${1}_${2}"))
	return strings.HasSuffix(snake, "_at") ||
		strings.HasSuffix(snake, "_count") ||
		snake == "timestamp" || snake == "count" ||
		snake == "views" || snake == "likes" || snake == "downloads"
}

// coreProjection is the representation-tolerant core of a
// containing object: its scalar leaves flattened to (normalised
// path, value) pairs, sorted by path. Nested objects are walked
// (depth-limited) and their leaves keyed by path with "." normalised
// to "_", so a nested `author.id` and a flat `author_id` land on
// the same key; lists are not descended into (their contents vary
// most between representations); volatile bookkeeping leaves
// (timestamps, counters) are dropped.
//
// It returns nil when fewer than two non-ID scalar leaves survive:
// an object that is only `{id: …, one field}` has no core worth
// matching, and an ID alone must never be the match.
func coreProjection(container *jsonx.Object) []models.CoreProjectionPair {
	leaves := make(map[string]any)
	idPaths := make(map[string]bool)
	ambiguous := false

	var walk func(value any, path, key string, level int)
	walk = func(value any, path, key string, level int) {
		if obj, ok := value.(*jsonx.Object); ok && level <= 4 {
			for _, childKey := range obj.Keys {
				child := childKey
				if path != "" {
					child = path + "_" + childKey
				}
				walk(obj.Values[childKey], child, childKey, level+1)
			}
			return
		}
		switch value.(type) {
		case nil, string, json.Number, float64, bool:
			// scalar leaf
		default:
			return // lists (and anything else) are not descended into
		}
		if path == "" || isVolatileKey(key) || isEnvelopeKey(key) {
			// Envelope leaves (success/message/code/…) are
			// not object content: a core of
			// {success:true, message:"ok"} matching across
			// identities is two shells agreeing, not a
			// public object (lane AF, 2026-12-25).
			return
		}
		// A flat "a_b" leaf and a nested a.b leaf share one
		// path. If they disagree, one would silently mask
		// the other and two different private objects could
		// compare core-equal; such a core proves nothing.
		if existing, ok := leaves[path]; ok && !scalarEqual(existing, value) {
			ambiguous = true
		}
		leaves[path] = value
		if isIDField(key) {
			idPaths[path] = true
		}
	}

	walk(container, "", "", 0)
	if ambiguous {
		return nil
	}
	nonID := 0
	for path := range leaves {
		if !idPaths[path] {
			nonID++
		}
	}
	if nonID < 2 {
		return nil
	}
	paths := make([]string, 0, len(leaves))
	for path := range leaves {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := make([]models.CoreProjectionPair, 0, len(paths))
	for _, path := range paths {
		out = append(out, models.CoreProjectionPair{Path: path, Value: leaves[path]})
	}
	return out
}

// scalarEqual compares two JSON scalar values the way Python does:
// numbers compare numerically (7 == 7.0), everything else by
// strict equality.
func scalarEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	an, aIsNum := a.(json.Number)
	bn, bIsNum := b.(json.Number)
	if aIsNum && bIsNum {
		return numbersEqual(an, bn)
	}
	if aIsNum || bIsNum {
		return false
	}
	return a == b
}

// numbersEqual compares two JSON numbers numerically.
func numbersEqual(a, b json.Number) bool {
	ai, aErr := strconv.ParseInt(a.String(), 10, 64)
	bi, bErr := strconv.ParseInt(b.String(), 10, 64)
	if aErr == nil && bErr == nil {
		return ai == bi
	}
	// Exact decimal comparison without materialising the
	// value (review 2026-12-28): big.Rat.SetString on
	// 1e9999999999 tried to build an astronomically large
	// rational from a 14-char literal, despite the old
	// length bound. Canonical form is sign + digit string
	// + exponent (big.Int, never expanded).
	ca, okA := canonicalDecimal(a.String())
	cb, okB := canonicalDecimal(b.String())
	if okA && okB {
		return ca == cb
	}
	return a.String() == b.String()
}

// canonicalDecimal renders a JSON number as
// sign|digits|exponent with leading/trailing zeros folded
// into the exponent; zero is unsigned "0".
func canonicalDecimal(s string) (string, bool) {
	orig := s
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	exp := new(big.Int)
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, ok := new(big.Int).SetString(s[i+1:], 10)
		if !ok {
			return "", false
		}
		exp = e
		s = s[:i]
	}
	intPart, fracPart := s, ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart, fracPart = s[:i], s[i+1:]
	}
	digits := intPart + fracPart
	for _, c := range digits {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	if digits == "" {
		return "", false
	}
	exp.Sub(exp, big.NewInt(int64(len(fracPart))))
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0", true
	}
	trimmed := strings.TrimRight(digits, "0")
	exp.Add(exp, big.NewInt(int64(len(digits)-len(trimmed))))
	sign := "+"
	if neg {
		sign = "-"
	}
	_ = orig
	return sign + "|" + trimmed + "|" + exp.String(), true
}

// coreEqual reports whether two core projections are exactly equal
// (same paths, same scalar values). A core that merely carries
// less does not match.
func coreEqual(a, b []models.CoreProjectionPair) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Path != b[i].Path || !scalarEqual(a[i].Value, b[i].Value) {
			return false
		}
	}
	return true
}

// idTriple is one (ID candidate, field path, containing object)
// collected from a parsed JSON value.
type idTriple struct {
	id        string
	fieldPath string
	container *jsonx.Object
}

// idsFromJSON collects (ID candidate, field path, containing
// object) triples from a parsed JSON value, in walk order. The
// field path is the dot-joined chain of object keys leading to
// the ID (owner.user_id, items.order_id); list items keep the path
// of the list itself, so every element of one list shares a field
// path. The containing object is the innermost dict holding the
// ID — the object the ID names — and fingerprints its content.
func idsFromJSON(value any, path string, container *jsonx.Object, out *[]idTriple) {
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if isIDField(key) {
				if idStr, ok := idString(item); ok && idStr != "" {
					*out = append(*out, idTriple{idStr, childPath, v})
				}
			}
			idsFromJSON(item, childPath, v, out)
		}
	case []any:
		for _, item := range v {
			idsFromJSON(item, path, container, out)
		}
	case string:
		if uuidRe.MatchString(v) {
			*out = append(*out, idTriple{v, path, container})
		}
	}
}

// idString renders a JSON value as an ID candidate when it is a
// string or an integer (Python: isinstance(item, (str, int))).
// Integer syntax is checked textually, not via ParseInt:
// snowflake-scale IDs overflow int64 and are still IDs.
func idString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return safeObjectID(v), true
	case json.Number:
		if numericRe.MatchString(v.String()) {
			return v.String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// idsFromBody collects ID triples from a JSON body; a non-JSON or
// empty body yields none.
func idsFromBody(body string, out *[]idTriple) {
	if body == "" {
		return
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return
	}
	idsFromJSON(parsed, "", nil, out)
}

// ExtractObjectRefs returns candidate object IDs from one
// exchange, each with its family and a fingerprint of the object's
// content, deduplicated by (ID, family) in first-seen order:
// ID-shaped URL path segments (endpoint family; content = the
// response body), then JSON request-body IDs, then JSON
// response-body IDs (endpoint family + "#" + field path; content =
// the containing JSON object).
func ExtractObjectRefs(exchange models.Exchange) []models.ObjectRef {
	endpoint := exchange.Method + " " + exchange.URL
	baseFamily := EndpointFamily(endpoint, "")
	// A shell body ({}, {"id":7}, {"success":true}, [],
	// null) carries no object content: identical shells
	// received by two identities prove both got a shell,
	// not that the object is public, so a path ref into
	// one gets no content hash for shared marking — the
	// same rule body-extracted ID-only slices already had
	// (lane M, 2026-12-23).
	responseDigest := ""
	if bodyCarriesObjectContent(exchange.ResponseBody) {
		responseDigest = sha256Hex(exchange.ResponseBody)
	}
	refs := []models.ObjectRef{}
	parsedURL, err := url.Parse(exchange.URL)
	path := ""
	if err == nil {
		// EscapedPath (review 2026-12-28): splitting the
		// decoded Path turned %2F into a separator,
		// forging nested routes and phantom IDs
		// (/files/42%2F99 yielded 42 and 99).
		path = parsedURL.EscapedPath()
	}
	for _, rawSegment := range strings.Split(path, "/") {
		segment := rawSegment
		if decoded, derr := url.PathUnescape(rawSegment); derr == nil {
			segment = decoded
		}
		if segment != "" && isIDShaped(segment) {
			refs = append(refs, models.ObjectRef{
				ObjectID:    segment,
				Family:      EndpointFamily(endpoint, segment),
				ContentHash: responseDigest,
			})
		}
	}
	for _, body := range []string{exchange.RequestBody, exchange.ResponseBody} {
		var triples []idTriple
		idsFromBody(body, &triples)
		for _, triple := range triples {
			family := baseFamily
			if triple.fieldPath != "" {
				family = baseFamily + "#" + triple.fieldPath
			}
			// A slice holding only ID fields and envelope
			// keys (or a bare ID string) carries no object
			// content: identical copies of
			// {"id":42,"success":true} prove both identities
			// saw a shell, not that the object is public, so
			// it gets no content hash for shared marking —
			// the same shell rule the path-ID body already
			// had (lane AF, 2026-12-25; before this, an
			// envelope-only list slice marked the private
			// detail object shared and downgraded it).
			digest := ""
			var core []models.CoreProjectionPair
			if triple.container != nil && hasContentScalar(triple.container, "") {
				digest = contentDigest(triple.container)
				core = coreProjection(triple.container)
			}
			refs = append(refs, models.ObjectRef{
				ObjectID:       triple.id,
				Family:         family,
				ContentHash:    digest,
				CoreProjection: core,
			})
		}
	}
	seen := make(map[[2]string]bool)
	result := []models.ObjectRef{}
	for _, ref := range refs {
		key := [2]string{canonicalID(ref.ObjectID), ref.Family}
		if !seen[key] {
			seen[key] = true
			result = append(result, ref)
		}
	}
	return result
}

// bodyCarriesObjectContent reports whether a response body
// carries object content worth fingerprinting for shared
// marking. A JSON shell — empty object/array, null, a bare
// bool/number, ID fields only, or envelope keys only
// ({"success":true}, {"error":null}) — carries none. A bare
// JSON string is content (a text-valued object).
// Non-JSON text is content as before: an identical page is
// the pre-existing shared signal.
func bodyCarriesObjectContent(body string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return true
	}
	if s, ok := parsed.(string); ok {
		return strings.TrimSpace(s) != ""
	}
	if _, isObj := parsed.(*jsonx.Object); !isObj {
		if _, isArr := parsed.([]any); !isArr {
			return false // null, bare bool/number: a shell
		}
	}
	return hasContentScalar(parsed, "")
}

// envelopeOnlyKeys are JSON keys that describe the response
// envelope, not the object: a body carrying only these (and
// ID fields) is a shell however identical two copies are.
var envelopeOnlyKeys = map[string]bool{
	"success": true, "ok": true, "error": true, "errors": true,
	"message": true, "code": true, "meta": true,
	"status": true, "result": true,
}

// isEnvelopeKey reports whether a field name is an
// envelope key, judging disguised spellings as the key
// they imitate (lane CB wave11, 2026-12-30): a
// "success<ZW>", fullwidth, homoglyph or combining-mark
// spelling counted as object content, so identical
// envelope shells marked a private object shared — the
// same disguise isIDField already folds for ID fields.
func isEnvelopeKey(key string) bool {
	folded := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if latin, ok := labelHomoglyphs[r]; ok {
			return latin
		}
		return foldDisguisedRune(r)
	}, key)
	return envelopeOnlyKeys[strings.ToLower(folded)]
}

// hasContentScalar reports whether a JSON value carries any
// scalar content under a non-ID, non-envelope field name:
// {"success":true} is not object content.
func hasContentScalar(value any, key string) bool {
	switch v := value.(type) {
	case *jsonx.Object:
		for _, childKey := range v.Keys {
			if hasContentScalar(v.Values[childKey], childKey) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range v {
			if hasContentScalar(item, key) {
				return true
			}
		}
		return false
	case nil:
		return false
	default:
		return !isIDField(key) && !isEnvelopeKey(key)
	}
}

// ExtractObjectIDs returns candidate object IDs from one exchange,
// deduplicated, first-seen order: ID-shaped URL path segments,
// then JSON request-body IDs, then JSON response-body IDs.
func ExtractObjectIDs(exchange models.Exchange) []string {
	seen := make(map[string]bool)
	result := []string{}
	for _, ref := range ExtractObjectRefs(exchange) {
		if !seen[canonicalID(ref.ObjectID)] {
			seen[canonicalID(ref.ObjectID)] = true
			result = append(result, ref.ObjectID)
		}
	}
	return result
}

// EndpointFamily normalises an endpoint ("<METHOD> <url>") to its
// route family: the URL path with every ID-shaped segment (and the
// segment equal to objectID, when given) replaced by "{id}" and
// every token-shaped segment by "{redacted}" (wave 9). Two
// calls to the same route for different objects share a family.
func EndpointFamily(endpoint, objectID string) string {
	raw := strings.TrimSpace(endpoint)
	if i := strings.Index(raw, " "); i >= 0 {
		raw = strings.TrimSpace(raw[i+1:])
	}
	parsed, err := url.Parse(raw)
	path := ""
	if err == nil {
		path = parsed.EscapedPath()
	}
	parts := []string{}
	for _, rawSegment := range strings.Split(path, "/") {
		segment := rawSegment
		if decoded, derr := url.PathUnescape(rawSegment); derr == nil {
			segment = decoded
			// An encoded slash/backslash stays visibly
			// encoded in the family so /notes%2Fexport
			// never pools with /notes/export (2026-12-28).
			lowerRaw := strings.ToLower(rawSegment)
			if strings.Contains(lowerRaw, "%2f") {
				segment = strings.ReplaceAll(segment, "/", "%2F")
			}
			if strings.Contains(lowerRaw, "%5c") {
				segment = strings.ReplaceAll(segment, `\`, "%5C")
			}
		}
		if segment == "" {
			continue
		}
		switch {
		case segment == objectID && objectID != "" || isIDShaped(segment):
			parts = append(parts, "{id}")
		case models.IsTokenPathSegment(segment) ||
			strings.Contains(segment, "@"):
			parts = append(parts, "{redacted}")
		case len(segment) >= 20:
			parts = append(parts, "{id}")
		default:
			parts = append(parts, models.FoldPathSegment(strings.Map(func(r rune) rune {
				if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) {
					return -1
				}
				if r >= 0xff01 && r <= 0xff5e {
					return r - 0xfee0
				}
				return foldDisguisedRune(r)
			}, segment)))
		}
	}
	return strings.Join(parts, "/")
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// conflict is one true ownership conflict: (objectID, keptOwner,
// rejectedOwner, family). The family is kept so the conflict can
// be checked against the shared set, which is keyed by
// (objectID, family). Deduplication is on the (objectID, kept,
// rejected) triple only — the same bare ID can conflict in a path
// family and in a per-field body family at once, and that is one
// conflict, not two. Every family the triple conflicted in is
// remembered, and the shared check is conservative: the conflict
// counts as shared only when all of those families are shared, so
// a body family shared on core projection alone — whenever it was
// recorded — never hides a conflict whose path family differs.
type conflict struct {
	ObjectID      string
	KeptOwner     string
	RejectedOwner string
	Family        string
	// Families is every family the triple conflicted in.
	// The conflict counts as shared only when ALL of them
	// are shared: an early shared list sighting must not
	// file a later private detail conflict as noise.
	Families []string
}

// OwnershipMap is an (object ID, endpoint family) -> owning
// identity map, learned from exchanges.
//
// First owner wins within a family: an ID attributed to one
// identity in a family is never silently re-attributed to
// another. A second identity claiming the same (family, ID) is a
// conflict and is recorded as one. The same bare ID claimed by
// different identities in different families is cross-collection
// reuse — both attributions are kept, no conflict is recorded,
// and the reuse is visible via AmbiguousIDs.
//
// Body-extracted IDs live in per-field families (endpoint family
// + "#" + field path, see ExtractObjectRefs), so nested IDs of
// different kinds in one response do not collide.
//
// Independently of ownership, the map tracks GET fetches: when two
// identities fetch the same (family, ID) and receive identical
// content for that object, the object is marked shared (public
// content) and can be queried with IsShared / SharedObjects.
type OwnershipMap struct {
	objects     map[[2]string]models.OwnedObject
	order       [][2]string
	conflicts   []conflict
	fetchHashes map[[2]string]map[string]string
	fetchCores  map[[2]string]map[string][]models.CoreProjectionPair
	shared      map[[2]string]bool
}

// NewOwnershipMap returns an empty ownership map.
func NewOwnershipMap() *OwnershipMap {
	return &OwnershipMap{
		objects:     make(map[[2]string]models.OwnedObject),
		fetchHashes: make(map[[2]string]map[string]string),
		fetchCores:  make(map[[2]string]map[string][]models.CoreProjectionPair),
		shared:      make(map[[2]string]bool),
	}
}

// Observe learns from one exchange; it returns only newly learned
// objects.
//
// Every extracted ID is attributed to exchange.IdentityLabel
// unless it is already owned by someone else in the same family —
// that is a conflict and the first owner is kept. Path IDs are
// claimed in the endpoint family, body IDs in their per-field
// family.
//
// For a 2xx GET, the exchange also feeds shared-object detection:
// if another identity previously fetched the same (family, ID)
// and received identical content for that object, the object is
// marked shared (see IsShared).
func (m *OwnershipMap) Observe(exchange models.Exchange) []models.OwnedObject {
	label := NormalizeLabel(exchange.IdentityLabel)
	if label == "" {
		return []models.OwnedObject{}
	}
	endpoint := normalizeMethod(exchange.Method) + " " + exchange.URL
	// Refused/failed touches claim nothing (review
	// 2026-12-27): an attacker probing first and being
	// refused must not become the recorded owner. Status
	// 0 (transport failure, no response) claims nothing
	// either (2026-12-28).
	if exchange.Status < 200 || exchange.Status >= 300 {
		return []models.OwnedObject{}
	}
	// An ID asserted only in the request body is the
	// requester's claim, not evidence of ownership
	// (2026-12-28): claim from path + response only.
	// ExtractObjectIDs still surfaces request IDs as
	// candidates.
	claimExchange := exchange
	claimExchange.RequestBody = ""
	refs := ExtractObjectRefs(claimExchange)
	scope := originScope(exchange.URL)
	learned := []models.OwnedObject{}
	for _, ref := range refs {
		if obj, ok := m.claimInFamily(ref.ObjectID, label, scopedFamily(scope, ref.Family), endpoint, nil); ok {
			learned = append(learned, obj)
		}
	}
	// Shared marking is about content RECEIVED: re-extract
	// without the request body so identical requests cannot
	// mark a private object shared, and a request slice
	// cannot shadow the response slice of the same family.
	// An empty response carries no object content either.
	if normalizeMethod(exchange.Method) == "GET" && exchange.Status >= 200 && exchange.Status < 300 &&
		strings.TrimSpace(exchange.ResponseBody) != "" {
		received := exchange
		received.RequestBody = ""
		for _, ref := range ExtractObjectRefs(received) {
			if ref.ContentHash != "" {
				m.noteFetch(ref.ObjectID, scopedFamily(scope, ref.Family), label, ref.ContentHash)
			}
			if ref.CoreProjection != nil {
				m.noteCoreFetch(ref.ObjectID, scopedFamily(scope, ref.Family), label, ref.CoreProjection)
			}
		}
	}
	return learned
}

// noteFetch records that identityLabel fetched (family, objectID)
// and received content hashing to digest; it marks the object
// shared when a different identity received identical content
// for the same (family, ID).
func (m *OwnershipMap) noteFetch(objectID, family, identityLabel, digest string) {
	key := [2]string{canonicalID(objectID), family}
	perIdentity := m.fetchHashes[key]
	if perIdentity == nil {
		perIdentity = make(map[string]string)
		m.fetchHashes[key] = perIdentity
	}
	perIdentity[identityLabel] = digest
	for otherLabel, otherDigest := range perIdentity {
		if otherLabel != identityLabel && otherDigest == digest {
			m.shared[key] = true
			return
		}
	}
}

// noteCoreFetch records the core projection of (family, objectID)
// as identityLabel received it; it marks the object shared when a
// different identity's core for the same (family, ID) is exactly
// equal — the two representations differ in nesting, list-valued
// fields, counters or timestamps, but their scalar cores are the
// same object. A core that merely carries less does not match: a
// server stripping a private field for a non-owner produces
// exactly that shape, and it must stay unmarked.
func (m *OwnershipMap) noteCoreFetch(objectID, family, identityLabel string, core []models.CoreProjectionPair) {
	key := [2]string{canonicalID(objectID), family}
	perIdentity := m.fetchCores[key]
	if perIdentity == nil {
		perIdentity = make(map[string][]models.CoreProjectionPair)
		m.fetchCores[key] = perIdentity
	}
	perIdentity[identityLabel] = core
	for otherLabel, otherCore := range perIdentity {
		if otherLabel != identityLabel && coreEqual(otherCore, core) {
			m.shared[key] = true
			return
		}
	}
}

// Register inserts a pre-built object (e.g. a planted canary
// object).
//
// Registering an ID already owned by another identity in the same
// endpoint family is a conflict, handled exactly as in Observe.
func (m *OwnershipMap) Register(obj models.OwnedObject) {
	m.claim(obj.ObjectID, obj.OwnerLabel, obj.SourceEndpoint, &obj)
}

// claim attributes objectID to ownerLabel within the endpoint
// family of sourceEndpoint (see claimInFamily).
func (m *OwnershipMap) claim(objectID, ownerLabel, sourceEndpoint string, prebuilt *models.OwnedObject) (models.OwnedObject, bool) {
	return m.claimInFamily(objectID, ownerLabel, scopedFamily(originScope(sourceEndpoint), EndpointFamily(sourceEndpoint, objectID)), sourceEndpoint, prebuilt)
}

// claimInFamily attributes objectID to ownerLabel within family;
// it returns the object and true if newly learned, and a zero
// object and false if already known in that family. It records a
// conflict only when the ID is owned by a different identity in
// this family; the same bare ID under another identity in a
// different family is cross-collection reuse and is stored
// without a conflict (see AmbiguousIDs).
func (m *OwnershipMap) claimInFamily(objectID, ownerLabel, family, sourceEndpoint string, prebuilt *models.OwnedObject) (models.OwnedObject, bool) {
	ownerLabel = NormalizeLabel(ownerLabel)
	objectID = safeObjectID(objectID)
	if objectID == "" || ownerLabel == "" {
		return models.OwnedObject{}, false
	}
	key := [2]string{canonicalID(objectID), family}
	if existing, ok := m.objects[key]; ok {
		if existing.OwnerLabel != ownerLabel {
			m.recordConflict(existing.ObjectID, existing.OwnerLabel, ownerLabel, family)
		}
		return models.OwnedObject{}, false
	}
	var obj models.OwnedObject
	if prebuilt != nil {
		obj = *prebuilt
		obj.ObjectID = objectID
		obj.OwnerLabel = ownerLabel
		obj.SourceEndpoint = scrubSourceEndpoint(obj.SourceEndpoint)
	} else {
		obj = models.OwnedObject{
			ObjectID:       objectID,
			OwnerLabel:     ownerLabel,
			SourceEndpoint: scrubSourceEndpoint(sourceEndpoint),
		}
	}
	m.objects[key] = obj
	m.order = append(m.order, key)
	return obj, true
}

func (m *OwnershipMap) recordConflict(objectID, keptOwner, rejectedOwner, family string) {
	for i := range m.conflicts {
		existing := &m.conflicts[i]
		// Dedupe on the triple: one conflict per (object, pair),
		// however many families it was seen in — but remember
		// every family for the shared classification.
		if canonicalID(existing.ObjectID) == canonicalID(objectID) && existing.KeptOwner == keptOwner && existing.RejectedOwner == rejectedOwner {
			for _, seen := range existing.Families {
				if seen == family {
					return
				}
			}
			existing.Families = append(existing.Families, family)
			return
		}
	}
	m.conflicts = append(m.conflicts, conflict{
		ObjectID: objectID, KeptOwner: keptOwner,
		RejectedOwner: rejectedOwner, Family: family,
		Families: []string{family},
	})
}

// conflictShared reports whether every family the conflict
// was seen in is marked shared.
func (m *OwnershipMap) conflictShared(c conflict) bool {
	if len(c.Families) == 0 {
		return false
	}
	for _, family := range c.Families {
		if !m.shared[[2]string{canonicalID(c.ObjectID), family}] {
			return false
		}
	}
	return true
}

// OwnerOf returns the first-seen owner of the bare ID, or "" if
// unknown.
//
// Only meaningful for unambiguous IDs: when AmbiguousIDs names
// this ID, different endpoint families attribute it to different
// identities — use OwnerOfAt there.
func (m *OwnershipMap) OwnerOf(objectID string) string {
	for _, key := range m.order {
		if key[0] == canonicalID(safeObjectID(objectID)) {
			return m.objects[key].OwnerLabel
		}
	}
	return ""
}

// OwnerOfAt returns the owner of objectID within endpoint's
// family, or "" if the map has no such attribution.
func (m *OwnershipMap) OwnerOfAt(objectID, endpoint string) string {
	family := EndpointFamily(endpoint, objectID)
	scope := originScope(endpoint)
	if obj, ok := m.objects[[2]string{canonicalID(safeObjectID(objectID)), scopedFamily(scope, family)}]; ok {
		return obj.OwnerLabel
	}
	// Origin-unknown fallback: a relative registration
	// (no origin) still resolves from an absolute
	// lookup, and a relative lookup keeps its old
	// first-seen meaning. Two known origins never pool.
	for _, key := range m.order {
		if key[0] != canonicalID(safeObjectID(objectID)) || displayFamily(key[1]) != family {
			continue
		}
		if scope == "" || familyScope(key[1]) == "" {
			return m.objects[key].OwnerLabel
		}
	}
	return ""
}

// ObjectsOwnedBy returns all objects attributed to one identity,
// in first-seen order.
func (m *OwnershipMap) ObjectsOwnedBy(ownerLabel string) []models.OwnedObject {
	ownerLabel = NormalizeLabel(ownerLabel)
	out := []models.OwnedObject{}
	for _, key := range m.order {
		if obj := m.objects[key]; obj.OwnerLabel == ownerLabel {
			out = append(out, obj)
		}
	}
	return out
}

// AllObjects returns every known object, in first-seen order.
func (m *OwnershipMap) AllObjects() []models.OwnedObject {
	out := make([]models.OwnedObject, 0, len(m.order))
	for _, key := range m.order {
		out = append(out, m.objects[key])
	}
	return out
}

// Families returns endpoint family -> the object IDs observed in
// it, sorted.
func (m *OwnershipMap) Families() map[string][]string {
	grouped := make(map[string][]string)
	for _, key := range m.order {
		grouped[displayFamily(key[1])] = append(grouped[displayFamily(key[1])], key[0])
	}
	for _, ids := range grouped {
		sort.Strings(ids)
	}
	return grouped
}

// Conflicts returns (objectID, keptOwnerLabel,
// rejectedOwnerLabel) for every true ownership conflict seen so
// far: the same object ID claimed by two identities within one
// endpoint family. Cross-collection ID reuse is not a conflict —
// see AmbiguousIDs.
func (m *OwnershipMap) Conflicts() [][3]string {
	out := make([][3]string, 0, len(m.conflicts))
	for _, c := range m.conflicts {
		out = append(out, [3]string{c.ObjectID, c.KeptOwner, c.RejectedOwner})
	}
	return out
}

// SharedConflicts returns the conflicts whose object is marked
// shared (see IsShared): both identities fetched the same object
// and received identical content, so the object is public content
// both were supposed to read. These are not BOLA targets and not
// map errors — they are the public-data noise a conflict count
// must not be read as. First-seen order, same shape as Conflicts.
func (m *OwnershipMap) SharedConflicts() [][3]string {
	out := [][3]string{}
	for _, c := range m.conflicts {
		if m.conflictShared(c) {
			out = append(out, [3]string{c.ObjectID, c.KeptOwner, c.RejectedOwner})
		}
	}
	return out
}

// NonSharedConflicts returns the conflicts whose object is not
// marked shared: the conflicts worth investigating as possible
// BOLA targets. First-seen order, same shape as Conflicts.
// Together with SharedConflicts it partitions Conflicts exactly.
func (m *OwnershipMap) NonSharedConflicts() [][3]string {
	out := [][3]string{}
	for _, c := range m.conflicts {
		if !m.conflictShared(c) {
			out = append(out, [3]string{c.ObjectID, c.KeptOwner, c.RejectedOwner})
		}
	}
	return out
}

// AmbiguousIDs returns bare IDs attributed to different
// identities in different endpoint families:
// {objectID: [(family, ownerLabel), ...]}, pairs in first-seen
// order.
//
// This is cross-collection ID reuse, not a conflict: each
// (family, ID) attribution is sound, but the bare ID alone does
// not identify one object, so OwnerOf must not be trusted for
// these IDs — resolve them with OwnerOfAt. An ID owned by a
// single identity across several families is unambiguous and does
// not appear here.
func (m *OwnershipMap) AmbiguousIDs() map[string][][2]string {
	pairsByID := make(map[string][][2]string)
	ownersByID := make(map[string]map[string]bool)
	for _, key := range m.order {
		obj := m.objects[key]
		pairsByID[key[0]] = append(pairsByID[key[0]], [2]string{displayFamily(key[1]), obj.OwnerLabel})
		if ownersByID[key[0]] == nil {
			ownersByID[key[0]] = make(map[string]bool)
		}
		ownersByID[key[0]][obj.OwnerLabel] = true
	}
	out := make(map[string][][2]string)
	for id, pairs := range pairsByID {
		if len(ownersByID[id]) > 1 {
			out[id] = pairs
		}
	}
	return out
}

// IsShared reports whether the object was fetched by two
// different identities (2xx GET) with identical content for that
// object — the response body for a path ID, the containing JSON
// object for a body-extracted ID — or, for body-extracted IDs,
// with differing representations whose core projections are
// exactly equal (see ObjectRef.CoreProjection). Either way it is
// public/shared content, not one identity's private object.
func (m *OwnershipMap) IsShared(objectID string) bool {
	for key := range m.shared {
		if key[0] == canonicalID(safeObjectID(objectID)) {
			return true
		}
	}
	return false
}

// IsSharedAt is IsShared restricted to endpoint's family
// (including its per-field body families).
func (m *OwnershipMap) IsSharedAt(objectID, endpoint string) bool {
	family := EndpointFamily(endpoint, objectID)
	scope := originScope(endpoint)
	for key := range m.shared {
		if key[0] != canonicalID(safeObjectID(objectID)) {
			continue
		}
		shown := displayFamily(key[1])
		if shown != family && !strings.HasPrefix(shown, family+"#") {
			continue
		}
		if familyScope(key[1]) == scope || scope == "" || familyScope(key[1]) == "" {
			return true
		}
	}
	return false
}

// SharedFamilies returns every endpoint family in which
// objectID is marked shared (see IsShared), sorted. The
// family is the scope of the marking: a shared sighting as
// a nested owner.id (family …#owner.id) says nothing about
// the object itself, and callers deciding a shared
// downgrade need the family to tell the two apart —
// SharedObjects alone cannot (lane M, 2026-12-23).
func (m *OwnershipMap) SharedFamilies(objectID string) []string {
	out := []string{}
	for key := range m.shared {
		if key[0] == canonicalID(safeObjectID(objectID)) {
			out = append(out, displayFamily(key[1]))
		}
	}
	sort.Strings(out)
	return out
}

// SharedObjects returns every object marked shared (see IsShared),
// in first-seen order. Evidence logic should exclude these: both
// identities were supposed to be able to read them.
func (m *OwnershipMap) SharedObjects() []models.OwnedObject {
	out := []models.OwnedObject{}
	for _, key := range m.order {
		if m.shared[key] {
			out = append(out, m.objects[key])
		}
	}
	return out
}

// originScope is the origin (scheme://host[:port],
// normalised: case, trailing dot, default port and
// loopback spellings fold) an endpoint or URL belongs
// to, or "" when it names no host. Map keys are scoped
// by it (review 2026-12-28 wave AB): families alone are
// host-blind, so the same route+ID on two origins
// pooled into a fabricated conflict and identical
// content on the other origin marked the object shared.
// The scope never prints — displayFamily strips it.
func originScope(endpoint string) string {
	raw := strings.TrimSpace(endpoint)
	if i := strings.Index(raw, " "); i >= 0 {
		raw = strings.TrimSpace(raw[i+1:])
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		}
	}
	origin := scheme + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return origin
}

// scopedFamily prefixes a display family with its
// origin scope for use as a map key.
func scopedFamily(scope, family string) string {
	return scope + "\x00" + family
}

func familyScope(scoped string) string {
	scope, _, _ := strings.Cut(scoped, "\x00")
	return scope
}

func displayFamily(scoped string) string {
	_, family, found := strings.Cut(scoped, "\x00")
	if !found {
		return scoped
	}
	return family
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
