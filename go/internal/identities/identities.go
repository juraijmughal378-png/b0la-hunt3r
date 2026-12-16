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
//	    role: admin            # optional: admin|user|anonymous
//	    auth_headers:
//	      Authorization: "Bearer <token>"
//	  - label: bob
//	    cookies:
//	      session: "<session-cookie>"
//
// The optional role tag (2026-12-16) declares what the
// provisioned account is supposed to be. Absent means
// "user" (EffectiveRole) and is never enforced, so old
// files behave exactly as before; an unknown role is a
// load error, never silently ignored. When a role IS
// declared, function-level checks refuse before traffic
// if the admin identity is not role admin or the
// low-privilege identity is role admin
// (CheckFunctionRoles) — the operator's labels alone no
// longer have to be trusted blindly.
//
// Each identity must carry non-empty auth material in AuthHeaders
// and/or Cookies; an identity with neither could only ever produce
// anonymous traffic, which would silently corrupt the ownership map.
// That rule is unchanged for role: anonymous — the tag
// describes the account, the synthetic unauthenticated
// leg in the probes is what sends no credentials.
//
// Mirrors b0la_hunt3r/identities.py.
package identities

import (
	"fmt"
	"os"
	"strings"
	"time"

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

	role, err := parseRole(m, where, label)
	if err != nil {
		return models.Identity{}, err
	}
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
	return models.Identity{Label: label, Role: role, AuthHeaders: authHeaders, Cookies: cookies}, nil
}

// parseRole reads the optional role tag. Absent returns
// "" (undeclared; EffectiveRole defaults it to user).
// A present role must be a string naming admin, user or
// anonymous (case/space tolerant, stored normalised);
// anything else — unknown word, empty, non-string — is
// a load error, because a mistyped role that was
// silently dropped would disable the very enforcement
// the operator asked for.
func parseRole(m map[any]any, where, label string) (string, error) {
	raw, present := m["role"]
	if !present {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", configError(
			"Identity '%s' has a non-string 'role' in %s; want admin, user or anonymous.",
			label, where)
	}
	role := strings.ToLower(strings.TrimSpace(s))
	if !models.ValidRole(role) {
		return "", configError(
			"Identity '%s' has unknown role %q in %s; want admin, user or anonymous (or omit 'role').",
			label, s, where)
	}
	return role, nil
}

// CheckFunctionRoles enforces declared roles for a
// function-level (BFLA) probe: the admin baseline
// identity must not be declared non-admin, and the
// low-privilege identity must not be declared admin.
// Undeclared roles are not enforced — files written
// before role tags existed keep working, with the
// operator's --admin/--as designation trusted as
// before. Callers run this before any traffic.
func CheckFunctionRoles(admin, low models.Identity) error {
	if admin.Role != "" && admin.Role != models.RoleAdmin {
		return configError(
			"admin identity '%s' is declared role %q, not \"admin\"; refusing before traffic (fix the role tag or pick the admin identity)",
			admin.Label, admin.Role)
	}
	if low.Role == models.RoleAdmin {
		return configError(
			"low-privilege identity '%s' is declared role \"admin\"; a function-level check against an admin proves nothing, refusing before traffic (fix the role tag or pick a non-admin identity)",
			low.Label)
	}
	return nil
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

// Bounds for nodeToAny (fuzz wave 2026-12-16): a real
// identities file is a handful of levels deep and a few
// hundred nodes at most. The caps turn hostile shapes —
// a self-referential alias (infinite recursion, stack
// overflow), deeply nested flow collections, and anchor
// expansion blow-ups (each alias re-expands its target)
// — into a plain config error instead of a crash or a
// memory blow-up.
const (
	maxYAMLDepth = 128
	maxYAMLNodes = 100000
)

// nodeToAny converts a yaml.Node tree into plain Go values shaped
// like PyYAML's safe_load output: mappings as map[any]any, sequences
// as []any, scalars as string/int/bool/float64/nil.
func nodeToAny(n *yaml.Node) (any, error) {
	w := &nodeWalker{budget: maxYAMLNodes, active: map[*yaml.Node]bool{}}
	return w.walk(n, 0)
}

type nodeWalker struct {
	budget int
	// active holds container nodes on the current
	// expansion path; re-entering one means an alias
	// cycle. Sibling reuse of an anchor is fine — the
	// node leaves active when its expansion returns.
	active map[*yaml.Node]bool
}

func (w *nodeWalker) walk(n *yaml.Node, depth int) (any, error) {
	if n == nil {
		return nil, fmt.Errorf("unsupported YAML alias with no target")
	}
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting deeper than %d levels", maxYAMLDepth)
	}
	w.budget--
	if w.budget < 0 {
		return nil, fmt.Errorf("YAML expands beyond %d nodes (anchor expansion?)", maxYAMLNodes)
	}
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return w.walk(n.Content[0], depth+1)
	case yaml.MappingNode, yaml.SequenceNode:
		if w.active[n] {
			return nil, fmt.Errorf("YAML alias cycle: a node contains itself")
		}
		w.active[n] = true
		defer delete(w.active, n)
		if n.Kind == yaml.SequenceNode {
			s := make([]any, 0, len(n.Content))
			for _, c := range n.Content {
				v, err := w.walk(c, depth+1)
				if err != nil {
					return nil, err
				}
				s = append(s, v)
			}
			return s, nil
		}
		m := make(map[any]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, err := w.walk(n.Content[i], depth+1)
			if err != nil {
				return nil, err
			}
			// A complex key (sequence/mapping, or a
			// !!binary scalar decoding to []byte) is
			// unhashable: using it as a map key panics.
			// Reject it as malformed config instead.
			if !hashableYAMLKey(k) {
				return nil, fmt.Errorf("unsupported YAML mapping key of type %T", k)
			}
			v, err := w.walk(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case yaml.AliasNode:
		return w.walk(n.Alias, depth+1)
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, err
		}
		return v, nil
	}
	return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
}

// hashableYAMLKey reports whether a decoded YAML value
// can be a Go map key: the scalar shapes yaml.v3
// produces, minus []byte (!!binary).
func hashableYAMLKey(k any) bool {
	switch k.(type) {
	case nil, string, bool, int, int64, uint64, float64, time.Time:
		return true
	}
	return false
}
