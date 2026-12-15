// Package identities is the identity engine, part 1: loading
// provisioned test accounts.
//
// Identities come from a local YAML file the operator controls (never
// committed with real credentials — see b0la-hunt3r.example.yaml).
// BOLA testing needs at least two identities: one that owns objects
// and at least one other whose session must NOT be able to reach
// them. The loader validates the file strictly and returns
// models.Identity values; it performs no network I/O.
//
// Config format:
//
//	identities:
//	  - label: alice
//	    auth_headers:
//	      Authorization: "Bearer <token>"
//	  - label: bob
//	    cookies:
//	      session: "<session-cookie>"
//
// Each identity must carry non-empty auth material in AuthHeaders
// and/or Cookies; an identity with neither could only ever produce
// anonymous traffic, which would silently corrupt the ownership map.
//
// Mirrors b0la_hunt3r/identities.py.
package identities

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MinIdentities is the minimum number of identities cross-identity
// testing requires.
const MinIdentities = 2

// IdentityConfigError is returned when an identities file is missing,
// malformed or invalid (Python: IdentityConfigError).
type IdentityConfigError struct {
	Msg string
}

func (e *IdentityConfigError) Error() string { return e.Msg }

func configError(format string, args ...any) *IdentityConfigError {
	return &IdentityConfigError{Msg: fmt.Sprintf(format, args...)}
}

// LoadIdentities loads and validates identities from a YAML file.
//
// Returns the identities in file order. Returns an
// *IdentityConfigError if the file cannot be read or parsed, defines
// fewer than MinIdentities identities, reuses a label, or gives an
// identity no auth material.
func LoadIdentities(path string) ([]models.Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, configError("Cannot read identities file %s: %v", path, err)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(raw, &node); err != nil {
		return nil, configError("Identities file %s is not valid YAML: %v", path, err)
	}
	data, err := nodeToAny(&node)
	if err != nil {
		return nil, configError("Identities file %s is not valid YAML: %v", path, err)
	}
	return ParseIdentities(data)
}

// ParseIdentities validates already-parsed YAML data and builds
// Identity values.
func ParseIdentities(data any) ([]models.Identity, error) {
	m, ok := data.(map[any]any)
	if !ok {
		return nil, configError("Identities config must be a mapping with an 'identities' list.")
	}
	entries, ok := m["identities"].([]any)
	if !ok {
		return nil, configError("Identities config must be a mapping with an 'identities' list.")
	}
	if len(entries) < MinIdentities {
		return nil, configError(
			"At least %d identities are required for cross-identity testing; got %d.",
			MinIdentities, len(entries),
		)
	}
	identities := make([]models.Identity, 0, len(entries))
	seenLabels := make(map[string]bool, len(entries))
	for i, entry := range entries {
		id, err := parseEntry(entry, i, seenLabels)
		if err != nil {
			return nil, err
		}
		identities = append(identities, id)
	}
	return identities, nil
}

func parseEntry(entry any, index int, seenLabels map[string]bool) (models.Identity, error) {
	where := fmt.Sprintf("identities[%d]", index)
	m, ok := entry.(map[any]any)
	if !ok {
		return models.Identity{}, configError("%s must be a mapping with a 'label'.", where)
	}
	label, _ := m["label"].(string)
	// Normalise surrounding whitespace so "alice" and
	// " alice " cannot become two distinct identities
	// that look identical in reports.
	label = strings.TrimSpace(label)
	if label == "" {
		return models.Identity{}, configError("%s has a missing or empty 'label'.", where)
	}
	if seenLabels[label] {
		return models.Identity{}, configError("Duplicate identity label '%s' in %s.", label, where)
	}
	seenLabels[label] = true

	authHeaders, err := parseStrMap(m["auth_headers"], where+".auth_headers")
	if err != nil {
		return models.Identity{}, err
	}
	cookies, err := parseStrMap(m["cookies"], where+".cookies")
	if err != nil {
		return models.Identity{}, err
	}
	if len(authHeaders) == 0 && len(cookies) == 0 {
		return models.Identity{}, configError(
			"Identity '%s' has no auth material: set non-empty 'auth_headers' and/or 'cookies'.",
			label,
		)
	}
	return models.Identity{Label: label, AuthHeaders: authHeaders, Cookies: cookies}, nil
}

// parseStrMap coerces a YAML mapping to map[string]string; absent
// means empty.
func parseStrMap(value any, where string) (map[string]string, error) {
	result := make(map[string]string)
	if value == nil {
		return result, nil
	}
	m, ok := value.(map[any]any)
	if !ok {
		return nil, configError("%s must be a mapping of name to value.", where)
	}
	for key, val := range m {
		ks, ok := key.(string)
		if !ok || strings.TrimSpace(ks) == "" {
			return nil, configError("%s contains an empty or non-string name.", where)
		}
		vs, ok := val.(string)
		if !ok || strings.TrimSpace(vs) == "" {
			return nil, configError("%s['%s'] must be a non-empty string.", where, ks)
		}
		result[ks] = vs
	}
	return result, nil
}

// nodeToAny converts a yaml.Node tree into plain Go values shaped
// like PyYAML's safe_load output: mappings as map[any]any, sequences
// as []any, scalars as string/int/bool/float64/nil.
func nodeToAny(n *yaml.Node) (any, error) {
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return nodeToAny(n.Content[0])
	case yaml.MappingNode:
		m := make(map[any]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, err := nodeToAny(n.Content[i])
			if err != nil {
				return nil, err
			}
			v, err := nodeToAny(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case yaml.SequenceNode:
		s := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := nodeToAny(c)
			if err != nil {
				return nil, err
			}
			s = append(s, v)
		}
		return s, nil
	case yaml.AliasNode:
		return nodeToAny(n.Alias)
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, err
		}
		return v, nil
	}
	return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
}
