package identities

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Fuzz wave 2026-12-16: identities had no fuzz target.
// Drives the exact LoadIdentities parse path (yaml.v3
// node tree -> nodeToAny -> ParseIdentities) minus the
// file read. Seeds mirror the existing fixtures (two
// identities, declared role, anchor reuse) with
// non-credential placeholder values, plus the shapes
// that crashed the loader before this wave: a complex
// (sequence/mapping) mapping key panicked on hashing,
// and a self-referential alias recursed until stack
// overflow. Invariants on success: at least
// MinIdentities identities, unique trimmed non-empty
// labels, a declared role is valid, and every identity
// carries non-empty auth material with non-empty
// names/values.
func FuzzParseIdentitiesYAML(f *testing.F) {
	f.Add([]byte("identities:\n  - label: alice\n    role: admin\n    auth_headers: {X-Identity: alice}\n  - label: bob\n    auth_headers: {X-Identity: bob}\n"))
	f.Add([]byte("identities:\n  - label: alice\n    cookies: {marker: &m one}\n  - label: bob\n    cookies: {marker: *m}\n"))
	f.Add([]byte("identities: []\n"))
	f.Add([]byte(""))
	f.Add([]byte("identities:\n  - label: alice\n  - label: alice\n"))
	f.Add([]byte("? [1, 2]: x\n"))
	f.Add([]byte("? {a: b}: x\n"))
	f.Add([]byte("? !!binary aGk=: x\n"))
	f.Add([]byte("a: &x\n  b: *x\n"))
	f.Add([]byte("identities: &x\n  - label: alice\n    auth_headers: {X-Identity: alice}\n  - *x\n"))
	f.Add([]byte("base: &b {label: alice, auth_headers: {X-Identity: alice}}\nidentities:\n  - <<: *b\n  - label: bob\n    auth_headers: {X-Identity: bob}\n"))
	f.Add([]byte("identities:\n  - label: 42\n    role: [admin]\n    auth_headers: {X-Identity: 7}\n  - label: bob\n    cookies: {marker: two}\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 16384 {
			return
		}
		var node yaml.Node
		if err := yaml.Unmarshal(raw, &node); err != nil {
			return
		}
		data, err := nodeToAny(&node)
		if err != nil {
			return
		}
		ids, err := ParseIdentities(data)
		if err != nil {
			return
		}
		if len(ids) < MinIdentities {
			t.Fatalf("accepted %d identities, want >= %d", len(ids), MinIdentities)
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if id.Label == "" || id.Label != strings.TrimSpace(id.Label) {
				t.Fatalf("label %q empty or untrimmed", id.Label)
			}
			if seen[id.Label] {
				t.Fatalf("duplicate label %q accepted", id.Label)
			}
			seen[id.Label] = true
			if id.Role != "" && !models.ValidRole(id.Role) {
				t.Fatalf("invalid role %q accepted", id.Role)
			}
			if len(id.AuthHeaders) == 0 && len(id.Cookies) == 0 {
				t.Fatalf("identity %q has no auth material", id.Label)
			}
			for _, m := range []map[string]string{id.AuthHeaders, id.Cookies} {
				for k, v := range m {
					if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
						t.Fatalf("identity %q has empty auth entry %q=%q", id.Label, k, v)
					}
				}
			}
		}
	})
}
