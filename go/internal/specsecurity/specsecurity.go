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
	"net/url"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// SecuritySchemes returns the spec's declared security schemes:
// name -> one-line description (`http/bearer (JWT)`, `apiKey
// header X-Api-Key`, `oauth2`, …). Empty when the spec defines
// none.
func SecuritySchemes(spec map[string]any) map[string]string {
	components, _ := spec["components"].(map[string]any)
	schemes, _ := components["securitySchemes"].(map[string]any)
	if schemes == nil {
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
		kind := safeField(def, "type", "unknown")
		switch kind {
		case "http":
			detail := safeField(def, "scheme", "")
			if bearerFormat, ok := def["bearerFormat"]; ok && truthy(bearerFormat) {
				if rendered, ok := safeScalar(bearerFormat); ok {
					detail += fmt.Sprintf(" (%s)", rendered)
				}
			}
			described[safe] = strings.TrimRight("http/"+detail, "/")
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
			r == 0xfeff, r >= 0xfff9 && r <= 0xfffb:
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
	seen := make(map[string]bool, len(first))
	names := make([]string, 0, len(first))
	for name, scopes := range first {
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
// requirement list. Only an empty requirement object {}
// is OpenAPI optional authentication, and it makes auth
// optional wherever it sits among the alternatives. A
// list whose first alternative is malformed (null, a
// string, a map naming only blank schemes) declares
// nothing readable: "undeclared", never "optional" or
// "secured". Otherwise the first alternative's schemes
// are the declared requirement ("secured"; the caller
// relabels a global requirement "global").
func analyzeRequirement(requirement any) (string, []string) {
	req, ok := requirement.([]any)
	if !ok || len(req) == 0 {
		return "undeclared", []string{}
	}
	for _, alternative := range req {
		if alt, ok := alternative.(map[string]any); ok && len(alt) == 0 {
			return "optional", requirementSchemes(requirement)
		}
	}
	if schemes := requirementSchemes(requirement); len(schemes) > 0 {
		return "secured", schemes
	}
	return "undeclared", []string{}
}

// safePath renders a spec path key for output: query and
// fragment material is dropped, control characters are
// neutralised, and concrete ID/token segments fold to
// {id}/{redacted} while ordinary route words and
// {template} segments stay verbatim.
func safePath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = safePathSegment(part)
	}
	return strings.Join(parts, "/")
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
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, method := range coverage.Methods {
			details, ok := itemMap[method].(map[string]any)
			if !ok {
				continue
			}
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
			inventory = append(inventory, models.OperationSecurity{
				Method:  strings.ToUpper(method),
				Path:    safePath(path),
				State:   state,
				Schemes: schemes,
			})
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

// DanglingSchemeReferences returns scheme names referenced by
// some `security` requirement (operation-level or global) that
// `components.securitySchemes` never defines — a spec bug that
// leaves the declared protection meaningless. Sorted,
// de-duplicated.
func DanglingSchemeReferences(spec map[string]any) []string {
	// Defined names are compared raw and exact (padding
	// and case matter); only the rendered output is
	// sanitised, so a token-shaped name is never printed
	// whether it is defined or dangling.
	components, _ := spec["components"].(map[string]any)
	definedSchemes, _ := components["securitySchemes"].(map[string]any)
	referenced := make(map[string]bool)
	collect := func(requirement any) {
		req, ok := requirement.([]any)
		if !ok {
			return
		}
		for _, alternative := range req {
			alt, ok := alternative.(map[string]any)
			if !ok {
				continue
			}
			for name := range alt {
				if validSchemeName(name) {
					referenced[name] = true
				}
			}
		}
	}
	collect(spec["security"])
	paths, _ := spec["paths"].(map[string]any)
	for _, item := range paths {
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, method := range coverage.Methods {
			details, ok := itemMap[method].(map[string]any)
			if !ok {
				continue
			}
			collect(details["security"])
		}
	}
	seen := make(map[string]bool)
	out := []string{}
	for name := range referenced {
		if _, ok := definedSchemes[name]; !ok {
			if safe := safeSchemeName(name); !seen[safe] {
				seen[safe] = true
				out = append(out, safe)
			}
		}
	}
	sort.Strings(out)
	return out
}
