package identities

import (
	"strings"
	"testing"
)

func wave57Entry(label string, extra map[any]any) map[any]any {
	m := map[any]any{
		"label":        label,
		"auth_headers": map[any]any{"Authorization": "Bearer tok-" + label},
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// Wave 57: a near-miss spelling of a known field (the
// typo that silently disables role enforcement) is a
// load error; genuinely unknown fields stay ignored.
func TestWave57TypoFieldsRefused(t *testing.T) {
	for _, key := range []string{"rolee", "roles", "labe1", "auth-header", "cookie"} {
		_, err := ParseIdentities(map[any]any{"identities": []any{
			wave57Entry("alice", map[any]any{key: "admin"}),
			wave57Entry("bob", nil),
		}})
		if err == nil {
			t.Fatalf("field %q accepted, want typo refusal", key)
		}
		if strings.Contains(err.Error(), "tok-") {
			t.Fatalf("error leaks credential: %v", err)
		}
	}
	ids, err := ParseIdentities(map[any]any{"identities": []any{
		wave57Entry("alice", map[any]any{"team": "blue"}),
		wave57Entry("bob", nil),
	}})
	if err != nil || len(ids) != 2 {
		t.Fatalf("unknown field: ids=%v err=%v", ids, err)
	}
}

// Wave 57: header/cookie names and values that would
// smuggle extra headers or cookies are refused, and
// case-variant duplicate header names cannot both ride.
func TestWave57CredentialSmugglingRefused(t *testing.T) {
	bad := []map[any]any{
		{"auth_headers": map[any]any{"Authorization": "Bearer x\r\nInjected: y"}},
		{"auth_headers": map[any]any{"Bad Header": "x"}},
		{"auth_headers": map[any]any{"Authorization": "Bearer a", "authorization": "Bearer b"}},
		{"cookies": map[any]any{"session": "abc\r\nInjected: y"}},
		{"cookies": map[any]any{"bad=name": "abc"}},
		{"cookies": map[any]any{"session": "abc", "Session": "def"}},
	}
	for _, extra := range bad {
		entry := map[any]any{"label": "alice"}
		for k, v := range extra {
			entry[k] = v
		}
		_, err := ParseIdentities(map[any]any{"identities": []any{
			entry, wave57Entry("bob", nil),
		}})
		if err == nil {
			t.Fatalf("extra %v accepted, want refusal", extra)
		}
	}
}

// Wave 57: labels carrying controls/format characters,
// and case-variant duplicate labels, are refused — they
// look identical in reports while acting distinct.
func TestWave57LabelShapesRefused(t *testing.T) {
	for _, label := range []string{"alice\nFAKE", "alice\u200b", "al\x00ice", "alice\u202e"} {
		_, err := ParseIdentities(map[any]any{"identities": []any{
			wave57Entry(label, nil), wave57Entry("bob", nil),
		}})
		if err == nil {
			t.Fatalf("label %q accepted, want refusal", label)
		}
	}
	_, err := ParseIdentities(map[any]any{"identities": []any{
		wave57Entry("alice", nil), wave57Entry("Alice", nil),
	}})
	if err == nil {
		t.Fatal("case-variant duplicate labels accepted")
	}
}

// Wave 57: duplicate YAML keys do not silently hide the
// first value (a second identities:/label: wins today).
func TestWave57DuplicateYAMLKeysRefused(t *testing.T) {
	_, err := LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    label: mallory
    auth_headers:
      Authorization: "Bearer tok-a"
  - label: bob
    cookies:
      session: "cookie-b"
`))
	if err == nil {
		t.Fatal("duplicate label key accepted")
	}
	_, err = LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer tok-a"
      Authorization: "Bearer tok-b"
  - label: bob
    cookies:
      session: "cookie-b"
`))
	if err == nil {
		t.Fatal("duplicate header key accepted")
	}
}

// Wave 57: an oversized identities file is refused
// before parsing instead of being read unbounded.
func TestWave57OversizedFileRefused(t *testing.T) {
	big := "identities:\n" + strings.Repeat("# pad\n", 300000)
	_, err := LoadIdentities(writeConfig(t, big))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v, want too-large refusal", err)
	}
}
