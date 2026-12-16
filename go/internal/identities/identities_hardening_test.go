package identities

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Hardening tests: refusal cases must return *IdentityConfigError and
// no identities, valid auth material must round-trip exactly, unknown
// fields must not silently become auth material, and error text must
// never echo secret values from the config file.

func hardeningEntry(label string) map[any]any {
	return map[any]any{
		"label":        label,
		"auth_headers": map[any]any{"Authorization": "Bearer hardening-token-" + label},
	}
}

func assertConfigError(t *testing.T, err error, wantSub string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var cfgErr *IdentityConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("err = %v (%T), want *IdentityConfigError", err, err)
	}
	if wantSub != "" && !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("err = %q, want substring %q", err.Error(), wantSub)
	}
}

func TestHardeningDuplicateLabelsRefused(t *testing.T) {
	// Exact duplicate in a pair.
	ids, err := ParseIdentities(map[any]any{"identities": []any{
		hardeningEntry("alice"), hardeningEntry("alice"),
	}})
	if ids != nil {
		t.Fatalf("ids = %v, want nil on error", ids)
	}
	assertConfigError(t, err, "Duplicate identity label 'alice'")

	// Duplicate appearing later, after distinct labels, is also refused.
	ids, err = ParseIdentities(map[any]any{"identities": []any{
		hardeningEntry("alice"), hardeningEntry("bob"), hardeningEntry("alice"),
	}})
	if ids != nil {
		t.Fatalf("ids = %v, want nil on error", ids)
	}
	assertConfigError(t, err, "identities[2]")

	// Same refusal through the file loader.
	_, err = LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer hardening-token-a"
  - label: alice
    cookies:
      session: "hardening-cookie-b"
`))
	assertConfigError(t, err, "Duplicate identity label 'alice'")
}

func TestHardeningFewerThanMinimumRefused(t *testing.T) {
	if MinIdentities != 2 {
		t.Fatalf("MinIdentities = %d, want 2", MinIdentities)
	}
	for _, tc := range []struct {
		name    string
		entries []any
		wantSub string
	}{
		{"zero", []any{}, "got 0"},
		{"one", []any{hardeningEntry("alice")}, "got 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := ParseIdentities(map[any]any{"identities": tc.entries})
			if ids != nil {
				t.Fatalf("ids = %v, want nil on error", ids)
			}
			assertConfigError(t, err, "At least 2 identities are required")
			assertConfigError(t, err, tc.wantSub)
		})
	}

	// Empty list in a file is refused the same way.
	_, err := LoadIdentities(writeConfig(t, "identities: []\n"))
	assertConfigError(t, err, "got 0")
}

func TestHardeningEmptyLabelRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry map[any]any
	}{
		{"empty string", map[any]any{"label": "", "auth_headers": map[any]any{"Authorization": "Bearer x"}}},
		{"whitespace only", map[any]any{"label": "  \t ", "auth_headers": map[any]any{"Authorization": "Bearer x"}}},
		{"missing", map[any]any{"auth_headers": map[any]any{"Authorization": "Bearer x"}}},
		{"nil", map[any]any{"label": nil, "auth_headers": map[any]any{"Authorization": "Bearer x"}}},
		{"non-string number", map[any]any{"label": 42, "auth_headers": map[any]any{"Authorization": "Bearer x"}}},
		{"non-string bool", map[any]any{"label": true, "auth_headers": map[any]any{"Authorization": "Bearer x"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := ParseIdentities(map[any]any{"identities": []any{
				tc.entry, hardeningEntry("bob"),
			}})
			if ids != nil {
				t.Fatalf("ids = %v, want nil on error", ids)
			}
			assertConfigError(t, err, "missing or empty 'label'")
		})
	}

	// Empty label in the second entry of a file is refused too.
	_, err := LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer hardening-token-a"
  - label: ""
    cookies:
      session: "hardening-cookie-b"
`))
	assertConfigError(t, err, "identities[1] has a missing or empty 'label'")
}

func TestHardeningAuthHeadersAndCookiesParsed(t *testing.T) {
	ids, err := LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer hardening-token-a:with:colons"
      X-Api-Key: "hardening-key-a=with=equals"
    cookies:
      session: "hardening-cookie-a; Path=/"
      csrf: "hardening-csrf-a"
  - label: bob
    cookies:
      session: "hardening-cookie-b"
  - label: carol
    auth_headers:
      Authorization: "Bearer hardening-token-c"
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("len(ids) = %d, want 3", len(ids))
	}
	labels := []string{ids[0].Label, ids[1].Label, ids[2].Label}
	if !reflect.DeepEqual(labels, []string{"alice", "bob", "carol"}) {
		t.Fatalf("labels = %v, want file order [alice bob carol]", labels)
	}
	// Both auth headers and cookies on one identity round-trip exactly,
	// including punctuation inside quoted values.
	wantHeaders := map[string]string{
		"Authorization": "Bearer hardening-token-a:with:colons",
		"X-Api-Key":     "hardening-key-a=with=equals",
	}
	if !reflect.DeepEqual(ids[0].AuthHeaders, wantHeaders) {
		t.Fatalf("alice auth headers = %v, want %v", ids[0].AuthHeaders, wantHeaders)
	}
	wantCookies := map[string]string{
		"session": "hardening-cookie-a; Path=/",
		"csrf":    "hardening-csrf-a",
	}
	if !reflect.DeepEqual(ids[0].Cookies, wantCookies) {
		t.Fatalf("alice cookies = %v, want %v", ids[0].Cookies, wantCookies)
	}
	// Absent sections come back as empty (non-nil) maps, not the other
	// identity's material.
	if !reflect.DeepEqual(ids[1].AuthHeaders, map[string]string{}) {
		t.Fatalf("bob auth headers = %v, want empty", ids[1].AuthHeaders)
	}
	if !reflect.DeepEqual(ids[1].Cookies, map[string]string{"session": "hardening-cookie-b"}) {
		t.Fatalf("bob cookies = %v", ids[1].Cookies)
	}
	if !reflect.DeepEqual(ids[2].Cookies, map[string]string{}) {
		t.Fatalf("carol cookies = %v, want empty", ids[2].Cookies)
	}
}

func TestHardeningUnknownFieldsHandling(t *testing.T) {
	// Unknown fields at the top level and inside an entry are ignored:
	// loading succeeds and only label/role/auth_headers/cookies are
	// carried. ('role' itself is a known field since 2026-12-16 and
	// an unknown role value is a load error — see role_test.go.)
	ids, err := LoadIdentities(writeConfig(t, `
version: 1
notes: operator scratch space
identities:
  - label: alice
    team: blue
    auth_headers:
      Authorization: "Bearer hardening-token-a"
  - label: bob
    team: red
    cookies:
      session: "hardening-cookie-b"
`))
	if err != nil {
		t.Fatalf("unknown fields should be ignored, got error: %v", err)
	}
	if len(ids) != 2 || ids[0].Label != "alice" || ids[1].Label != "bob" {
		t.Fatalf("ids = %+v", ids)
	}

	// A misspelled auth field is just an unknown field: it must NOT
	// count as auth material, so the identity is refused rather than
	// silently running anonymous.
	_, err = LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_header:
      Authorization: "Bearer hardening-token-a"
  - label: bob
    cookies:
      session: "hardening-cookie-b"
`))
	assertConfigError(t, err, "has no auth material")

	// Same for a misspelled cookies field.
	_, err = ParseIdentities(map[any]any{"identities": []any{
		map[any]any{"label": "alice", "cookie": map[any]any{"session": "hardening-cookie-a"}},
		hardeningEntry("bob"),
	}})
	assertConfigError(t, err, "has no auth material")
}

func TestHardeningMalformedYAMLDoesNotLeakSecrets(t *testing.T) {
	const canary = "HARDENING-CANARY-SECRET-9f27"
	cases := map[string]string{
		"unclosed flow after secret": `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer ` + canary + `"
  - label: bob
    cookies: [unclosed
`,
		"bad mapping on secret line": `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer ` + canary + `": extra
  - label: bob
    cookies:
      session: "hardening-cookie-b"
`,
		"tab indentation after secret": "identities:\n" +
			"  - label: alice\n" +
			"    auth_headers:\n" +
			"      Authorization: \"Bearer " + canary + "\"\n" +
			"\t- label: bob\n",
		"unclosed quote holding secret": `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer ` + canary + `
  - label: bob
`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			ids, err := LoadIdentities(writeConfig(t, text))
			if ids != nil {
				t.Fatalf("ids = %v, want nil on error", ids)
			}
			assertConfigError(t, err, "not valid YAML")
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaks secret value: %q", err.Error())
			}
		})
	}

	// Validation errors on otherwise parseable files must not echo
	// secret values either (duplicate label / missing auth cases).
	for name, text := range map[string]string{
		"duplicate label": `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer ` + canary + `"
  - label: alice
    cookies:
      session: "` + canary + `-cookie"
`,
		"missing auth": `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer ` + canary + `"
  - label: bob
`,
		"empty label": `
identities:
  - label: ""
    auth_headers:
      Authorization: "Bearer ` + canary + `"
  - label: bob
    cookies:
      session: "hardening-cookie-b"
`,
	} {
		t.Run("validation/"+name, func(t *testing.T) {
			_, err := LoadIdentities(writeConfig(t, text))
			assertConfigError(t, err, "")
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaks secret value: %q", err.Error())
			}
		})
	}
}
