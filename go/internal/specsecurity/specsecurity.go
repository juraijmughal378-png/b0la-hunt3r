// Package specsecurity is the OpenAPI security-scheme inventory:
// what the spec declares about authentication, operation by
// operation (Go port).
//
// SpecGuard's measurement over 272 public OpenAPI specifications
// found roughly half of all endpoints sitting in specs that leave
// their authentication undeclared — no `security` requirement on
// the operation and none at the top level. Undeclared does not
// mean unprotected; it means the contract does not say, so a
// reviewer working from the spec alone cannot tell a deliberately
// public endpoint from one whose author simply forgot to write
// the check down. Declared-public (`security: []`) is a decision;
// undeclared is a gap in the paperwork.
//
// This module inventories that paperwork: the scheme definitions
// under `components.securitySchemes`, each operation's state
// (secured / public / global / undeclared — see
// models.OperationSecurity), and any requirement that references
// a scheme the spec never defines. It reads the spec only — no
// traffic, no requests — and pairs with coverage (which
// operations exist) and the access matrix (what the recorded
// traffic actually did) without duplicating either.
//
// Mirrors b0la_hunt3r/specsecurity.py.
package specsecurity

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// SecuritySchemes returns the spec's declared security schemes:
// name -> one-line description (`http/bearer (JWT)`, `apiKey
// header X-Api-Key`, `oauth2`, …). Empty when the spec defines
// none.
// definedSchemes returns the spec's scheme definitions from
// OpenAPI 3 `components.securitySchemes` merged over Swagger
// 2.0 `securityDefinitions` (components win a name clash): a
// Swagger spec's schemes are defined, not dangling, and its
// `basic`/`apiKey`/`oauth2` definitions describe like their
// OpenAPI 3 counterparts.
func definedSchemes(spec map[string]any) map[string]any {
	merged := map[string]any{}
	if swagger, ok := spec["securityDefinitions"].(map[string]any); ok {
		for name, def := range swagger {
			merged[name] = def
		}
	}
	components, _ := spec["components"].(map[string]any)
	if schemes, ok := components["securitySchemes"].(map[string]any); ok {
		for name, def := range schemes {
			merged[name] = def
		}
	}
	return merged
}

func SecuritySchemes(spec map[string]any) map[string]string {
	schemes := definedSchemes(spec)
	if len(schemes) == 0 {
		return map[string]string{}
	}
	// Sorted iteration: sanitised names can collide (two
	// token-shaped names both render "{redacted}"), and
	// which description survives must not depend on map
	// iteration order.
	names := make([]string, 0, len(schemes))
	for name := range schemes {
		names = append(names, name)
	}
	sort.Strings(names)
	described := make(map[string]string, len(schemes))
	for _, name := range names {
		if !validSchemeName(name) {
			continue
		}
		safe := safeSchemeName(name)
		if _, taken := described[safe]; taken {
			continue
		}
		def, ok := schemes[name].(map[string]any)
		if !ok {
			described[safe] = "undeclared type"
			continue
		}
		// A scheme defined by a local $ref (a Reference
		// Object) describes as its target; an external or
		// broken reference stays "unknown" rather than
		// being fetched or guessed.
		def = resolveSchemeDef(spec, def)
		kind := safeField(def, "type", "unknown")
		switch kind {
		case "http":
			detail := safeField(def, "scheme", "")
			if bearerFormat, ok := def["bearerFormat"]; ok && truthy(bearerFormat) {
				if rendered, ok := safeScalar(bearerFormat); ok {
					if detail != "" {
						detail += " "
					}
					detail += fmt.Sprintf("(%s)", rendered)
				}
			}
			if detail == "" {
				described[safe] = "http"
			} else if strings.HasPrefix(detail, "(") {
				described[safe] = "http " + detail
			} else {
				described[safe] = "http/" + detail
			}
		case "apiKey":
			described[safe] = fmt.Sprintf("apiKey %s %s",
				safeField(def, "in", "?"), safeField(def, "name", "?"))
		default:
			described[safe] = kind
		}
	}
	return described
}

// validSchemeName reports whether a scheme name is a
// usable identifier at all: empty and whitespace-only
// names declare nothing.
func validSchemeName(name string) bool {
	return strings.TrimSpace(name) != ""
}

// safeSchemeName renders a scheme name for output. Names
// are identifiers, but a token-shaped, over-long or
// control-bearing name is treated as credential material
// (or log injection) and never printed verbatim. Padding
// and case are preserved: identity stays exact, so
// lookalikes remain distinguishable.
func safeSchemeName(name string) string {
	if len(name) > 128 || models.IsTokenPathSegment(name) {
		return "{redacted}"
	}
	return neutraliseControls(name)
}

// neutraliseControls replaces control and format
// characters with '?': ASCII and C1 controls, line and
// paragraph separators, and the Unicode format set
// (bidi overrides/isolates, zero-width and word-joiner
// characters, BOM, soft hyphen) that terminals and log
// viewers honour for spoofing. Ordinary letters —
// including non-ASCII ones — pass through, so distinct
// names stay distinct.
func neutraliseControls(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return '?'
		case r == 0x00ad, r == 0x061c, r == 0x180e,
			r >= 0x200b && r <= 0x200f,
			r == 0x2028, r == 0x2029,
			r >= 0x202a && r <= 0x202e,
			r >= 0x2060 && r <= 0x2064,
			r >= 0x2066 && r <= 0x2069,
			r == 0xfeff, r >= 0xfff9 && r <= 0xfffb,
			// Invisible tag characters, variation
			// selectors and Hangul fillers: a name
			// carrying them renders identical to the
			// plain name while staying a distinct key.
			r == 0x034f, r == 0x115f, r == 0x1160,
			r == 0x17b4, r == 0x17b5,
			r >= 0x180b && r <= 0x180d,
			r == 0x3164, r >= 0xfe00 && r <= 0xfe0f,
			r == 0xffa0, r >= 0xe0000 && r <= 0xe0fff:
			return '?'
		}
		return r
	}, s)
}

// safeStructural reports whether a description field
// value looks like the short structural token the field
// is defined to carry (a type, scheme, location, header
// name or format hint). Anything with whitespace,
// controls, punctuation outside the token set, token
// shape or excessive length is not rendered: a spec that
// mistakenly carries a credential in one of these fields
// must not leak it into a report.
func safeStructural(value string) bool {
	if value == "" || len(value) > 64 || models.IsTokenPathSegment(value) {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == '+' || r == '~':
		default:
			return false
		}
	}
	return true
}

// safeScalar renders a scalar field value, refusing
// containers outright: dumping a map/slice with %v both
// leaks whatever is nested inside and recurses without
// bound on cyclic or deeply nested values.
func safeScalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		if safeStructural(v) {
			return v, true
		}
		return "", false
	case bool:
		return pythonStr(value, ""), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case uint64:
		return strconv.FormatUint(v, 10), true
	case float64:
		// The spec loader's JSON path yields float64 and
		// its YAML path int, so native numerics are the
		// common case, not an exotic one. Non-finite
		// values are not JSON numbers and never render.
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", false
		}
		return strconv.FormatFloat(v, 'g', -1, 64), true
	case json.Number:
		// A Number is just a string underneath: render
		// only a short, syntactically valid JSON number,
		// never arbitrary or unbounded text smuggled in
		// through the type.
		if len(v) == 0 || len(v) > 64 ||
			!(v[0] == '-' || v[0] >= '0' && v[0] <= '9') ||
			!json.Valid([]byte(v)) {
			return "", false
		}
		return v.String(), true
	default:
		return "", false
	}
}

// safeField renders a description field with a leak guard:
// missing means the fallback, present null renders
// "None" (Python mirror), and a non-structural or
// container value falls back instead of being dumped.
func safeField(def map[string]any, key, fallback string) string {
	value, present := def[key]
	if !present {
		return fallback
	}
	if value == nil {
		return "None"
	}
	if rendered, ok := safeScalar(value); ok {
		return rendered
	}
	return fallback
}

// pythonStr renders a spec value the way Python's str() does for
// the scalar shapes a spec carries; missing (or nil) means the
// default.
func pythonStr(value any, def string) string {
	if value == nil {
		return def
	}
	switch v := value.(type) {
	case string:
		return v
	case bool:
		if v {
			return "True"
		}
		return "False"
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

// truthy mirrors Python truthiness for the scalar/container
// shapes a spec carries (used for bearerFormat presence).
func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case int:
		return v != 0
	case int64:
		return v != 0
	case uint64:
		return v != 0
	case float64:
		return v != 0
	case json.Number:
		f, err := v.Float64()
		return err != nil || f != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

// requirementSchemes returns scheme names from the first
// alternative of a `security` requirement list (`[{schemeA: []},
// {schemeB: []}]` -> the first alternative's names).
// Blank names are dropped and names are rendered through
// safeSchemeName, de-duplicated after sanitising. An
// entry whose value is not a list of scope strings (the
// only shape OpenAPI allows) is malformed paperwork and
// earns no name here, so it cannot make an operation
// read as secured.
func requirementSchemes(requirement any) []string {
	req, ok := requirement.([]any)
	if !ok || len(req) == 0 {
		return []string{}
	}
	first, ok := req[0].(map[string]any)
	if !ok {
		return []string{}
	}
	return alternativeSchemes(first)
}

// alternativeSchemes returns one requirement
// alternative's valid scheme names, sanitised and
// de-duplicated after sanitising, sorted.
func alternativeSchemes(alternative map[string]any) []string {
	seen := make(map[string]bool, len(alternative))
	names := make([]string, 0, len(alternative))
	for name, scopes := range alternative {
		if !validSchemeName(name) || !validScopes(scopes) {
			continue
		}
		safe := safeSchemeName(name)
		if !seen[safe] {
			seen[safe] = true
			names = append(names, safe)
		}
	}
	sort.Strings(names)
	return names
}

// validScopes reports whether a requirement entry's
// value is a list of scope strings (empty for schemes
// without scopes).
func validScopes(value any) bool {
	scopes, ok := value.([]any)
	if !ok {
		return false
	}
	for _, scope := range scopes {
		if _, ok := scope.(string); !ok {
			return false
		}
	}
	return true
}

// analyzeRequirement classifies a non-empty `security`
// requirement list. Alternatives are OR-ed, so any one
// readable alternative declares authentication: a
// malformed first alternative (null, a string, a map
// naming only blank schemes or malformed scope values)
// does not void a valid later one, and the schemes
// reported are the first valid alternative's. Only an
// empty requirement object {} is OpenAPI optional
// authentication, and it makes auth optional wherever it
// sits among the alternatives. A list with no readable
// alternative declares nothing: "undeclared", never
// "optional" or "secured". Otherwise the state is
// "secured" (the caller relabels a global requirement
// "global").
func analyzeRequirement(requirement any) (string, []string) {
	req, ok := requirement.([]any)
	if !ok || len(req) == 0 {
		return "undeclared", []string{}
	}
	optional := false
	for _, alternative := range req {
		if alt, ok := alternative.(map[string]any); ok && len(alt) == 0 {
			optional = true
		}
	}
	for _, alternative := range req {
		alt, ok := alternative.(map[string]any)
		if !ok {
			continue
		}
		if schemes := alternativeSchemes(alt); len(schemes) > 0 {
			if optional {
				// The schemes are the first valid
				// alternative's wherever the empty
				// (optional) alternative sits; reading
				// only the first alternative reported
				// optional-with-no-schemes when {} came
				// first.
				return "optional", schemes
			}
			return "secured", schemes
		}
	}
	if optional {
		return "optional", []string{}
	}
	return "undeclared", []string{}
}

// safePath renders a spec path key for output: query and
// fragment material is dropped, control characters are
// neutralised, and concrete ID/token segments fold to
// {id}/{redacted} while ordinary route words and
// {template} segments stay verbatim.
func safePath(path string) string {
	path = strings.TrimSpace(path)
	// An absolute-URL or protocol-relative path key
	// carries a host (and possibly userinfo) that is not
	// route structure and must not ride into a report:
	// only the path part is inventoried.
	if rest, ok := strings.CutPrefix(path, "//"); ok {
		path = authorityPath(rest)
	} else if i := strings.Index(path, "://"); i > 0 && isSchemeSpelling(path[:i]) {
		path = authorityPath(path[i+3:])
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = safePathSegment(part)
	}
	return strings.Join(parts, "/")
}

// authorityPath returns the path part of an authority
// plus path spelling ("host:443/users" -> "/users", a
// bare authority -> "/").
func authorityPath(rest string) string {
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[i:]
	}
	return "/"
}

// isSchemeSpelling reports whether s is a URI scheme
// spelling (letter, then letters/digits/+/-/.).
func isSchemeSpelling(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if i == 0 {
			if !letter {
				return false
			}
		} else if !letter && !(c >= '0' && c <= '9') &&
			c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return len(s) > 0
}

func safePathSegment(segment string) string {
	segment = neutraliseControls(segment)
	if len(segment) > 256 {
		return "{redacted}"
	}
	probe := segment
	if decoded, err := url.PathUnescape(segment); err == nil {
		probe = decoded
	}
	if strings.HasPrefix(probe, "{") && strings.HasSuffix(probe, "}") && len(probe) > 2 {
		inner := probe[1 : len(probe)-1]
		if models.IsTokenPathSegment(inner) {
			return "{redacted}"
		}
		if isConcreteID(inner) {
			return "{id}"
		}
		return segment
	}
	if isConcreteID(probe) {
		return "{id}"
	}
	return models.FoldPathSegment(segment)
}

// isConcreteID reports whether a segment is a concrete
// identifier value (numeric, UUID or 24-hex ObjectId)
// rather than route structure.
func isConcreteID(segment string) bool {
	if segment == "" {
		return false
	}
	digits := true
	for i := 0; i < len(segment); i++ {
		if segment[i] < '0' || segment[i] > '9' {
			digits = false
			break
		}
	}
	if digits {
		return true
	}
	if len(segment) == 24 {
		hex := true
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				hex = false
				break
			}
		}
		if hex {
			return true
		}
	}
	if len(segment) == 36 {
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return false
				}
			} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

// specOperations returns a path item's operations keyed
// by normalised (upper-case) method, in sorted raw-key
// order. Method keys are recognised under any case or
// padding spelling, matching coverage.SpecOperations: an
// operation coverage inventories must not be missing
// from the security inventory merely because its author
// capitalised "GET". Duplicate spellings of one method
// are distinct declarations and both are returned.
func specOperations(spec, itemMap map[string]any) []struct {
	method  string
	details map[string]any
} {
	known := make(map[string]bool, len(coverage.Methods))
	for _, method := range coverage.Methods {
		known[strings.ToUpper(method)] = true
	}
	keys := make([]string, 0, len(itemMap))
	for key := range itemMap {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var ops []struct {
		method  string
		details map[string]any
	}
	for _, key := range keys {
		// Trim like coverage.normalizeMethod: control and
		// format padding ("\u200bget", "\x00post") must not
		// hide an operation coverage inventories from the
		// security inventory (or its dangling references).
		method := strings.ToUpper(strings.TrimFunc(key, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r) ||
				unicode.Is(unicode.Cf, r)
		}))
		if !known[method] {
			continue
		}
		details, ok := itemMap[key].(map[string]any)
		if !ok {
			continue
		}
		// An operation declared by local $ref carries the
		// referenced operation's security declaration.
		details = resolvePathItem(spec, details)
		ops = append(ops, struct {
			method  string
			details map[string]any
		}{method, details})
	}
	return ops
}

// maxRefDepth bounds local $ref chasing: a reference
// cycle or an absurd chain resolves no further and the
// local declaration is judged as written.
const maxRefDepth = 8

// localRefTarget resolves a local JSON-pointer $ref
// ("#/components/pathItems/X", "#/paths/~1users") to the
// map it names. External references are never fetched,
// and a pointer naming a non-map resolves to nothing.
func localRefTarget(spec map[string]any, ref string) (map[string]any, bool) {
	if ref == "#" {
		return spec, true
	}
	fragment, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, false
	}
	if decoded, err := url.PathUnescape(fragment); err == nil {
		fragment = decoded
	} else {
		return nil, false
	}
	current := any(spec)
	for _, token := range strings.Split(fragment, "/") {
		token = strings.NewReplacer("~1", "/", "~0", "~").Replace(token)
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[token]
		if !ok {
			return nil, false
		}
	}
	target, ok := current.(map[string]any)
	return target, ok
}

// resolvePathItem returns a path item with a local $ref
// followed: a path declared as
// {"$ref": "#/components/pathItems/X"} inventories the
// referenced operations instead of vanishing from the
// inventory (and its scheme references count as
// referenced). Local sibling keys win over referenced
// ones; cycles and external/broken references fall back
// to the local declaration.
func resolvePathItem(spec, item map[string]any) map[string]any {
	layers := []map[string]any{item}
	seen := map[string]bool{}
	current := item
	for depth := 0; depth < maxRefDepth; depth++ {
		ref, ok := current["$ref"].(string)
		if !ok || seen[ref] {
			break
		}
		seen[ref] = true
		target, ok := localRefTarget(spec, ref)
		if !ok {
			break
		}
		layers = append(layers, target)
		current = target
	}
	if len(layers) == 1 {
		return item
	}
	merged := make(map[string]any)
	for i := len(layers) - 1; i >= 0; i-- {
		for key, value := range layers[i] {
			if key != "$ref" {
				merged[key] = value
			}
		}
	}
	return merged
}

// resolveSchemeDef follows a security scheme definition
// that is a local Reference Object to the definition it
// names, bounded and cycle-safe. An external, broken or
// cyclic reference returns the definition as written.
func resolveSchemeDef(spec, def map[string]any) map[string]any {
	seen := map[string]bool{}
	current := def
	for depth := 0; depth < maxRefDepth; depth++ {
		ref, ok := current["$ref"].(string)
		if !ok || seen[ref] {
			return current
		}
		seen[ref] = true
		target, ok := localRefTarget(spec, ref)
		if !ok {
			return def
		}
		current = target
	}
	return current
}

// SpecSecurityInventory returns every operation's
// declared-authentication state, sorted by (path, method) like
// coverage.SpecOperations.
func SpecSecurityInventory(spec map[string]any) []models.OperationSecurity {
	globalRequirement, _ := spec["security"].([]any)
	globalState, globalSchemes := "undeclared", []string{}
	if len(globalRequirement) > 0 {
		// A malformed or optional global requirement is
		// not "global" protection: analyzeRequirement
		// keeps those states honest.
		globalState, globalSchemes = analyzeRequirement(globalRequirement)
		if globalState == "secured" {
			globalState = "global"
		}
	}
	inventory := []models.OperationSecurity{}
	paths, _ := spec["paths"].(map[string]any)
	for path, item := range paths {
		if strings.HasPrefix(strings.TrimSpace(path), "x-") {
			// A specification extension, not a path
			// item: it declares no operation (review
			// 2026-12-26).
			continue
		}
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		resolvedItem := resolvePathItem(spec, itemMap)
		for _, op := range specOperations(spec, resolvedItem) {
			method, details := op.method, op.details
			var state string
			var schemes []string
			if requirement, present := details["security"]; present {
				if reqList, isList := requirement.([]any); isList && len(reqList) == 0 {
					state, schemes = "public", []string{}
				} else if isList {
					state, schemes = analyzeRequirement(requirement)
				} else {
					// Malformed security (null, string,
					// map, number) declares nothing.
					state, schemes = "undeclared", []string{}
				}
			} else {
				// Copy: entries must not share a schemes
				// slice a caller could mutate across rows.
				state, schemes = globalState, append([]string{}, globalSchemes...)
			}
			// The rendered path carries the same effective
			// server/basePath prefix coverage inventories,
			// so the two inventories name the same route
			// (and two operations differing only by server
			// prefix do not collapse into one row).
			for _, prefix := range coverage.SpecPathPrefixes(spec, resolvedItem, details) {
				fullPath := safePath(path)
				if prefix != "" {
					if strings.HasPrefix(fullPath, "/") {
						fullPath = safePath(prefix) + fullPath
					} else {
						fullPath = safePath(prefix) + "/" + fullPath
					}
				}
				inventory = append(inventory, models.OperationSecurity{
					Method:  strings.ToUpper(method),
					Path:    fullPath,
					State:   state,
					Schemes: append([]string{}, schemes...),
				})
			}
		}
	}
	// Tie-break past (path, method): distinct raw paths
	// can fold to one template, and their relative order
	// must not depend on map iteration.
	sort.Slice(inventory, func(i, j int) bool {
		a, b := inventory[i], inventory[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.State != b.State {
			return a.State < b.State
		}
		return strings.Join(a.Schemes, "\x00") < strings.Join(b.Schemes, "\x00")
	})
	return inventory
}

// validSchemeDefinition reports whether a definition actually
// defines a scheme: a map (after local $ref resolution) whose
// `type` is a known scheme type. An empty map, a non-map, an
// unknown type, or a broken/external/cyclic $ref defines
// nothing, so a requirement naming it is dangling even though
// the name appears under securitySchemes — otherwise the
// operation reads "secured" by a scheme that does not exist.
func validSchemeDefinition(spec map[string]any, def any) bool {
	defMap, ok := def.(map[string]any)
	if !ok {
		return false
	}
	resolved := resolveSchemeDef(spec, defMap)
	kind, ok := resolved["type"].(string)
	if !ok {
		return false
	}
	// Per-type required fields (review 2026-12-27): a
	// scheme that cannot be applied declares nothing.
	str := func(key string) string {
		s, _ := resolved[key].(string)
		return strings.TrimSpace(s)
	}
	switch strings.TrimSpace(kind) {
	case "apiKey":
		in := str("in")
		return str("name") != "" &&
			(in == "query" || in == "header" || in == "cookie")
	case "http":
		return str("scheme") != ""
	case "oauth2":
		if flows, ok := resolved["flows"].(map[string]any); ok {
			// OpenAPI 3: at least one real flow object.
			// A flows map naming only bogus/extension
			// keys, or a non-object flow value, cannot
			// be applied (review 2026-12-28).
			for name, flow := range flows {
				if _, isMap := flow.(map[string]any); !isMap {
					continue
				}
				switch name {
				case "implicit", "authorizationCode",
					"password", "clientCredentials":
					return true
				}
			}
			return false
		}
		// Swagger 2.0 shape (securityDefinitions): a
		// flow name plus the URL(s) that flow requires,
		// never a flows map — requiring one flagged
		// every valid Swagger oauth2 scheme dangling.
		switch str("flow") {
		case "implicit":
			return str("authorizationUrl") != ""
		case "accessCode":
			return str("authorizationUrl") != "" &&
				str("tokenUrl") != ""
		case "password", "application":
			return str("tokenUrl") != ""
		}
		return false
	case "openIdConnect":
		return str("openIdConnectUrl") != ""
	case "mutualTLS", "basic": // Swagger 2.0 basic
		return true
	}
	return false
}

// DanglingSchemeReferences returns scheme names referenced by
// some `security` requirement (operation-level or global) that
// the spec never validly defines (see validSchemeDefinition)
// — a spec bug that leaves the declared protection
// meaningless. Sorted, de-duplicated.
func DanglingSchemeReferences(spec map[string]any) []string {
	// Defined names are compared raw and exact (padding
	// and case matter); only the rendered output is
	// sanitised, so a token-shaped name is never printed
	// whether it is defined or dangling.
	defined := definedSchemes(spec)
	referenced := make(map[string]bool)
	// A requirement map without the list around it earns
	// no secured state in the inventory, but the names it
	// carries are still references: dropping them hid the
	// dangling scheme entirely (review 2026-12-26). Bare
	// string shapes stay non-references, as pinned.
	var collect func(requirement any)
	collect = func(requirement any) {
		switch req := requirement.(type) {
		case []any:
			for _, alternative := range req {
				collect(alternative)
			}
		case map[string]any:
			for name := range req {
				if validSchemeName(name) {
					referenced[name] = true
				}
			}
		}
	}
	collect(spec["security"])
	paths, _ := spec["paths"].(map[string]any)
	for path, item := range paths {
		if strings.HasPrefix(strings.TrimSpace(path), "x-") {
			continue
		}
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, op := range specOperations(spec, resolvePathItem(spec, itemMap)) {
			collect(op.details["security"])
		}
	}
	seen := make(map[string]bool)
	out := []string{}
	for name := range referenced {
		if def, ok := defined[name]; !ok || !validSchemeDefinition(spec, def) {
			if safe := safeSchemeName(name); !seen[safe] {
				seen[safe] = true
				out = append(out, safe)
			}
		}
	}
	sort.Strings(out)
	return out
}
