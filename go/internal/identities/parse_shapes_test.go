package identities

import "testing"

func TestParseIdentitiesRejectsShapes(t *testing.T) {
	entry := func(label string, extra map[any]any) map[any]any {
		m := map[any]any{"label": label, "auth_headers": map[any]any{"Authorization": "Bearer x"}}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := []any{
		"not a map",
		map[any]any{"identities": "nope"},
		map[any]any{"identities": []any{entry("alice", nil)}},
		map[any]any{"identities": []any{"nope", entry("bob", nil)}},
		map[any]any{"identities": []any{entry(" ", nil), entry("bob", nil)}},
		map[any]any{"identities": []any{entry("alice", nil), entry("alice", nil)}},
		map[any]any{"identities": []any{
			entry("alice", map[any]any{"auth_headers": "nope"}), entry("bob", nil)}},
		map[any]any{"identities": []any{
			entry("alice", map[any]any{"cookies": map[any]any{1: "x"}}), entry("bob", nil)}},
		map[any]any{"identities": []any{
			entry("alice", map[any]any{"cookies": map[any]any{"s": " "}}), entry("bob", nil)}},
		map[any]any{"identities": []any{
			map[any]any{"label": "alice"}, entry("bob", nil)}},
	}
	for i, c := range cases {
		if _, err := ParseIdentities(c); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}
