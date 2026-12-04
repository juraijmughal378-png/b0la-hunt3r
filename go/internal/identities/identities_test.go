package identities

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Mirrors tests/test_identities.py case for case.

const validConfig = `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
    cookies:
      session: "cookie-b"
`

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identities.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidLoad(t *testing.T) {
	identities, err := LoadIdentities(writeConfig(t, validConfig))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	labels := []string{identities[0].Label, identities[1].Label}
	if !reflect.DeepEqual(labels, []string{"alice", "bob"}) {
		t.Fatalf("labels = %v, want [alice bob]", labels)
	}
	if !reflect.DeepEqual(identities[0].AuthHeaders, map[string]string{"Authorization": "Bearer token-a"}) {
		t.Fatalf("alice auth headers = %v", identities[0].AuthHeaders)
	}
	if !reflect.DeepEqual(identities[0].Cookies, map[string]string{}) {
		t.Fatalf("alice cookies = %v, want empty", identities[0].Cookies)
	}
	if !reflect.DeepEqual(identities[1].AuthHeaders, map[string]string{}) {
		t.Fatalf("bob auth headers = %v, want empty", identities[1].AuthHeaders)
	}
	if !reflect.DeepEqual(identities[1].Cookies, map[string]string{"session": "cookie-b"}) {
		t.Fatalf("bob cookies = %v", identities[1].Cookies)
	}
}

func TestFewerThanTwoIdentitiesRejected(t *testing.T) {
	text := `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
`
	_, err := LoadIdentities(writeConfig(t, text))
	var cfgErr *IdentityConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v, want *IdentityConfigError", err)
	}
}

func TestDuplicateLabelsRejected(t *testing.T) {
	text := `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: alice
    cookies:
      session: "cookie-b"
`
	_, err := LoadIdentities(writeConfig(t, text))
	var cfgErr *IdentityConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v, want *IdentityConfigError", err)
	}
}

func TestMissingAuthRejected(t *testing.T) {
	text := `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
`
	_, err := LoadIdentities(writeConfig(t, text))
	var cfgErr *IdentityConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v, want *IdentityConfigError", err)
	}
}

func TestEmptyAuthRejected(t *testing.T) {
	text := `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
    auth_headers: {}
    cookies: {}
`
	_, err := LoadIdentities(writeConfig(t, text))
	var cfgErr *IdentityConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("got %v, want *IdentityConfigError", err)
	}
}
