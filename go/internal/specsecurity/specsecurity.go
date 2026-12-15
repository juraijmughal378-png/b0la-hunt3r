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
	"sort"
	"strings"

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
	described := make(map[string]string, len(schemes))
	for name, definition := range schemes {
		def, ok := definition.(map[string]any)
		if !ok {
			described[name] = "undeclared type"
			continue
		}
		kind := pythonStrPresent(def, "type", "unknown")
		switch kind {
		case "http":
			detail := pythonStrPresent(def, "scheme", "")
			if bearerFormat, ok := def["bearerFormat"]; ok && truthy(bearerFormat) {
				detail += fmt.Sprintf(" (%v)", bearerFormat)
			}
			described[name] = strings.TrimRight("http/"+detail, "/")
		case "apiKey":
			described[name] = fmt.Sprintf("apiKey %s %s",
				pythonStrPresent(def, "in", "?"), pythonStrPresent(def, "name", "?"))
		default:
			described[name] = kind
		}
	}
	return described
}

// pythonStr renders a spec value the way Python's str() does for
// the scalar shapes a spec carries; missing (or nil) means the
// default.
// pythonStrPresent distinguishes a missing key (default)
// from a present null (Python str(None) == "None").
func pythonStrPresent(def map[string]any, key, fallback string) string {
	value, present := def[key]
	if !present {
		return fallback
	}
	if value == nil {
		return "None"
	}
	return pythonStr(value, fallback)
}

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
func requirementSchemes(requirement any) []string {
	req, ok := requirement.([]any)
	if !ok || len(req) == 0 {
		return []string{}
	}
	first, ok := req[0].(map[string]any)
	if !ok {
		return []string{}
	}
	names := make([]string, 0, len(first))
	for name := range first {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// SpecSecurityInventory returns every operation's
// declared-authentication state, sorted by (path, method) like
// coverage.SpecOperations.
func SpecSecurityInventory(spec map[string]any) []models.OperationSecurity {
	globalRequirement, _ := spec["security"].([]any)
	hasGlobal := len(globalRequirement) > 0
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
					schemes = requirementSchemes(requirement)
					if len(schemes) == 0 {
						// [{}] is OpenAPI optional auth;
						// a list naming no scheme is not
						// plain secured.
						state = "optional"
					} else {
						state = "secured"
					}
				} else {
					// Malformed security (null, string,
					// map, number) declares nothing.
					state, schemes = "undeclared", []string{}
				}
			} else if hasGlobal {
				state = "global"
				schemes = requirementSchemes(globalRequirement)
			} else {
				state, schemes = "undeclared", []string{}
			}
			inventory = append(inventory, models.OperationSecurity{
				Method:  strings.ToUpper(method),
				Path:    path,
				State:   state,
				Schemes: schemes,
			})
		}
	}
	sort.Slice(inventory, func(i, j int) bool {
		if inventory[i].Path != inventory[j].Path {
			return inventory[i].Path < inventory[j].Path
		}
		return inventory[i].Method < inventory[j].Method
	})
	return inventory
}

// DanglingSchemeReferences returns scheme names referenced by
// some `security` requirement (operation-level or global) that
// `components.securitySchemes` never defines — a spec bug that
// leaves the declared protection meaningless. Sorted,
// de-duplicated.
func DanglingSchemeReferences(spec map[string]any) []string {
	defined := SecuritySchemes(spec)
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
				referenced[name] = true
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
	out := []string{}
	for name := range referenced {
		if _, ok := defined[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
