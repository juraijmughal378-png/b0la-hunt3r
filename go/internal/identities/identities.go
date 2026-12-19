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
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MinIdentities is the minimum number of identities cross-identity
// testing requires.
const MinIdentities = 2

// maxIdentitiesFile bounds the config read: a real
// identities file is a few hundred bytes.
const maxIdentitiesFile = 1 << 20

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
	f, err := os.Open(path)
	if err != nil {
		return nil, configError("Cannot read identities file %s: %v", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentitiesFile+1))
	if err != nil {
		return nil, configError("Cannot read identities file %s: %v", path, err)
	}
	if len(raw) > maxIdentitiesFile {
		return nil, configError(
			"Identities file %s is too large (over %d bytes); refusing to parse.",
			path, maxIdentitiesFile)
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
	if err := checkDistinctCredentials(identities); err != nil {
		return nil, err
	}
	return identities, nil
}

// checkDistinctCredentials refuses identities that are
// one principal wearing two labels (2026-12-19): a
// cross-identity replay between them reaches the
// owner's own data, which the oracle would read as a
// confirmed BOLA. Two shapes are refused: sharing a
// principal credential (Authorization /
// Proxy-Authorization / Cookie header value), and one
// identity's whole auth material being contained in
// another's (identical sets included). Sharing a
// non-principal header or cookie while the principal
// credential differs — one app API key, two sessions —
// stays allowed. Error text names labels only, never
// credential values.
func checkDistinctCredentials(ids []models.Identity) error {
	principalOwner := make(map[string]string)
	// pairOwners maps a canonical credential pair to the
	// identities carrying it, for the containment check.
	// Recording is capped per pair: a pair carried by
	// very many identities is a shared app key, not a
	// principal, and the cap keeps a crafted file from
	// making the pairwise counting quadratic.
	const maxPairOwners = 128
	pairOwners := make(map[string][]int)
	pairCounts := make([]int, len(ids))
	for j, id := range ids {
		pairs := canonicalCredentialPairs(id)
		pairCounts[j] = len(pairs)
		shared := make(map[int]int)
		for _, p := range pairs {
			if name, ok := principalPair(p); ok {
				if owner, dup := principalOwner[p]; dup {
					return configError(
						"Identities '%s' and '%s' share the same %s credential; cross-identity testing between them would test one account against itself — provision distinct accounts.",
						owner, id.Label, name)
				}
				principalOwner[p] = id.Label
			}
			for _, i := range pairOwners[p] {
				shared[i]++
				if shared[i] == pairCounts[j] || shared[i] == pairCounts[i] {
					return configError(
						"Identities '%s' and '%s' carry the same auth material (one identity's credentials are contained in the other's); cross-identity testing between them would test one account against itself — provision distinct accounts.",
						ids[i].Label, id.Label)
				}
			}
		}
		for _, p := range pairs {
			if len(pairOwners[p]) < maxPairOwners {
				pairOwners[p] = append(pairOwners[p], j)
			}
		}
	}
	return nil
}

// canonicalCredentialPairs renders an identity's auth
// material as comparable strings: header names folded
// to lower case (HTTP field names are
// case-insensitive), header values whitespace-collapsed
// with the auth scheme folded (schemes are
// case-insensitive, tokens are not), cookie names
// exact (cookie names are case-sensitive).
func canonicalCredentialPairs(id models.Identity) []string {
	pairs := make([]string, 0, len(id.AuthHeaders)+len(id.Cookies))
	for name, value := range id.AuthHeaders {
		lower := strings.ToLower(strings.TrimSpace(name))
		v := strings.Join(strings.Fields(value), " ")
		if lower == "authorization" || lower == "proxy-authorization" {
			if scheme, rest, ok := strings.Cut(v, " "); ok {
				v = strings.ToLower(scheme) + " " + rest
			}
		}
		pairs = append(pairs, "h\x00"+lower+"\x00"+v)
	}
	for name, value := range id.Cookies {
		pairs = append(pairs, "c\x00"+strings.TrimSpace(name)+"\x00"+strings.TrimSpace(value))
	}
	return pairs
}

// principalPair reports whether a canonical pair is a
// principal-bearing header, returning its display name.
func principalPair(p string) (string, bool) {
	parts := strings.SplitN(p, "\x00", 3)
	if len(parts) != 3 || parts[0] != "h" {
		return "", false
	}
	switch parts[1] {
	case "authorization":
		return "Authorization", true
	case "proxy-authorization":
		return "Proxy-Authorization", true
	case "cookie":
		return "Cookie", true
	}
	return "", false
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
	for _, r := range label {
		// Combining marks (NFD spellings, variation
		// selectors), non-ASCII spaces and fullwidth
		// forms render identically to another label
		// while comparing unequal byte-wise — the same
		// report-versus-reality gap as controls/format
		// characters, so they are refused the same way.
		// Precomposed unicode labels stay allowed.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) ||
			(r != ' ' && unicode.Is(unicode.Zs, r)) ||
			(r >= '\uff01' && r <= '\uff5e') {
			return models.Identity{}, configError(
				"%s label contains control, format or visually ambiguous characters; refusing a label that would look different in reports than it acts.", where)
		}
	}
	// Whitespace runs collapse for duplicate detection:
	// "alice bob" and "alice  bob" are one label in a
	// report, so they cannot be two identities.
	labelKey := strings.ToLower(strings.Join(strings.Fields(label), " "))
	if seenLabels[labelKey] {
		return models.Identity{}, configError("Duplicate identity label '%s' in %s.", label, where)
	}
	seenLabels[labelKey] = true

	role, err := parseRole(m, where, label)
	if err != nil {
		return models.Identity{}, err
	}
	authHeaders, err := parseStrMap(m["auth_headers"], where+".auth_headers", true)
	if err != nil {
		return models.Identity{}, err
	}
	cookies, err := parseStrMap(m["cookies"], where+".cookies", false)
	if err != nil {
		return models.Identity{}, err
	}
	if len(authHeaders) == 0 && len(cookies) == 0 {
		return models.Identity{}, configError(
			"Identity '%s' has no auth material: set non-empty 'auth_headers' and/or 'cookies'.",
			label,
		)
	}
	if err := checkTypoFields(m, where); err != nil {
		return models.Identity{}, err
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
		// The rejected value is not echoed: a token
		// pasted into the role slot must not land in
		// error output or logs.
		return "", configError(
			"Identity '%s' has unknown role in %s; want admin, user or anonymous (or omit 'role').",
			label, where)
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
	// Do not trust that callers built identities
	// through the loader: normalise declared roles the
	// same way parseRole does, refuse unknown declared
	// roles on either side (a low identity declared
	// "ADMIN", " admin " or an unrecognised word must
	// not slip past), and refuse the same identity on
	// both sides. Labels are folded before echoing so a
	// hostile label cannot forge log lines; role values
	// are never echoed.
	adminRole := strings.ToLower(strings.TrimSpace(admin.Role))
	lowRole := strings.ToLower(strings.TrimSpace(low.Role))
	if adminRole != "" && !models.ValidRole(adminRole) {
		return configError(
			"admin identity '%s' has an unknown declared role; refusing before traffic (fix the role tag or pick the admin identity)",
			safeLabel(admin.Label))
	}
	if lowRole != "" && !models.ValidRole(lowRole) {
		return configError(
			"low-privilege identity '%s' has an unknown declared role; refusing before traffic (fix the role tag or pick a non-admin identity)",
			safeLabel(low.Label))
	}
	if a, l := strings.TrimSpace(admin.Label), strings.TrimSpace(low.Label); a != "" && strings.EqualFold(a, l) {
		return configError(
			"admin and low-privilege identities are the same identity '%s'; a function-level check of an account against itself proves nothing, refusing before traffic",
			safeLabel(admin.Label))
	}
	if adminRole != "" && adminRole != models.RoleAdmin {
		return configError(
			"admin identity '%s' is declared a non-admin role, not \"admin\"; refusing before traffic (fix the role tag or pick the admin identity)",
			safeLabel(admin.Label))
	}
	if lowRole == models.RoleAdmin {
		return configError(
			"low-privilege identity '%s' is declared role \"admin\"; a function-level check against an admin proves nothing, refusing before traffic (fix the role tag or pick a non-admin identity)",
			safeLabel(low.Label))
	}
	return nil
}

// safeLabel folds control/format characters to spaces
// so an unvalidated label cannot forge log lines or
// terminal escapes when echoed in an error.
func safeLabel(label string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(label))
}

// parseStrMap coerces a YAML mapping to map[string]string; absent
// means empty.
func parseStrMap(value any, where string, headers bool) (map[string]string, error) {
	result := make(map[string]string)
	if value == nil {
		return result, nil
	}
	m, ok := value.(map[any]any)
	if !ok {
		return nil, configError("%s must be a mapping of name to value.", where)
	}
	seen := make(map[string]bool, len(m))
	for key, val := range m {
		ks, ok := key.(string)
		if !ok || strings.TrimSpace(ks) == "" {
			return nil, configError("%s contains an empty or non-string name.", where)
		}
		ks = strings.TrimSpace(ks)
		if !validCredentialName(ks, headers) {
			return nil, configError(
				"%s contains an invalid %s name; refusing a name that could smuggle extra material.",
				where, map[bool]string{true: "header", false: "cookie"}[headers])
		}
		if seen[strings.ToLower(ks)] {
			return nil, configError(
				"%s contains duplicate name '%s' in different cases; only one would ride, nondeterministically.",
				where, ks)
		}
		seen[strings.ToLower(ks)] = true
		vs, ok := val.(string)
		if !ok || strings.TrimSpace(vs) == "" {
			return nil, configError("%s['%s'] must be a non-empty string.", where, ks)
		}
		if strings.ContainsAny(vs, "\r\n\x00") {
			return nil, configError(
				"%s['%s'] contains characters that would smuggle extra %s; refusing.",
				where, ks, map[bool]string{true: "headers", false: "cookies"}[headers])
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
			if _, dup := m[k]; dup {
				// The key is not echoed: a credential
				// pasted into key position must not land
				// in error output or logs.
				return nil, fmt.Errorf(
					"duplicate YAML key; refusing to silently keep only the last value")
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

// checkTypoFields refuses near-miss spellings of the
// known entry fields: a typo'd 'rolee' would silently
// disable the role enforcement the operator asked for,
// while genuinely unknown fields (team:, notes:) stay
// ignored as before.
func checkTypoFields(m map[any]any, where string) error {
	known := []string{"label", "role", "auth_headers", "cookies"}
	for key := range m {
		ks, ok := key.(string)
		if !ok {
			continue
		}
		lower := strings.ToLower(ks)
		for _, k := range known {
			if ks == k {
				goto next
			}
			if lower == k {
				// A case variant ('Role:') is not read
				// by the loader, so treating it as known
				// would silently drop the declaration —
				// for role that fails open. Refuse it
				// and name the exact field instead.
				return configError(
					"%s contains field %q; field names are case-sensitive — use '%s'.",
					where, ks, k)
			}
		}
		for _, k := range known {
			if editDistance(lower, k) <= 1 ||
				editDistance(strings.ReplaceAll(lower, "-", "_"), k) <= 1 ||
				strings.TrimSuffix(lower, "s") == k ||
				lower == k+"s" {
				// %q, not '%s': a field name carrying
				// terminal escapes must come back
				// escaped, never raw.
				return configError(
					"%s contains field %q, which looks like a misspelling of '%s'; refusing to silently ignore it.",
					where, ks, k)
			}
		}
	next:
	}
	return nil
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// validCredentialName: header names are RFC 9110 tokens;
// cookie names exclude separators and controls.
func validCredentialName(name string, header bool) bool {
	for _, r := range name {
		if r <= ' ' || r >= 0x7f {
			return false
		}
		if header {
			if strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
				return false
			}
		} else if strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
			return false
		}
	}
	return name != ""
}
