package identities

import (
	"strings"
	"testing"
)

// Lane O 2026-12-25: a secret pasted into the label slot
// or into a credential-field name was echoed verbatim in
// loader errors.
func TestSecretShapedLabelAndFieldNotEchoed20261225(t *testing.T) {
	_, err := ParseIdentities(map[any]any{"identities": []any{
		map[any]any{"label": "sk_live_supersecretvalue",
			"role": "bogus", "cookies": map[any]any{"session": "x"}},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "z"}},
	}})
	if err == nil || strings.Contains(err.Error(), "supersecretvalue") {
		t.Errorf("secret label echoed: %v", err)
	}
	_, err = ParseIdentities(map[any]any{"identities": []any{
		map[any]any{"label": "alice",
			"cookies":                   map[any]any{"session": "x"},
			"token_supersecretvalue123": "y"},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "z"}},
	}})
	if err == nil || strings.Contains(err.Error(), "supersecretvalue") {
		t.Errorf("secret field name echoed: %v", err)
	}
	// Ordinary labels and field names still print.
	_, err = ParseIdentities(map[any]any{"identities": []any{
		map[any]any{"label": "alice", "role": "bogus",
			"cookies": map[any]any{"session": "x"}},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "z"}},
	}})
	if err == nil || !strings.Contains(err.Error(), "alice") {
		t.Errorf("ordinary label should still print: %v", err)
	}
}
