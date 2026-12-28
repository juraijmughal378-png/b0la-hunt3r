package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review 2026-12-28 (wave X): YAML merge keys / aliases
// silently aliased one identity's fields into another
// (bob inheriting alice's email+password, or a flow
// inheriting another flow's login URL) — the identities
// loader refuses merge keys; the session loaders must
// not be the weaker door. Spell the fields out.
func TestReview20261228bMergeKeyAliasingRefused(t *testing.T) {
	write := func(name, content string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	creds := write("creds.yaml", "credentials:\n"+
		"  alice: &alice\n"+
		"    email: alice@lab.test\n"+
		"    password: hunter2xyz\n"+
		"  bob:\n"+
		"    <<: *alice\n")
	if _, err := LoadCredentials(creds); err == nil {
		t.Error("merge-key aliased credentials loaded without error")
	} else if strings.Contains(err.Error(), "hunter2xyz") {
		t.Errorf("merge-key error leaks password: %v", err)
	}

	flows := write("flows.yaml", "flows:\n"+
		"  - &alice\n"+
		"    label: alice\n"+
		"    login_url: http://127.0.0.1:8080/login\n"+
		"    token_json_path: token\n"+
		"    header_name: Authorization\n"+
		"  - <<: *alice\n"+
		"    label: bob\n")
	if _, err := LoadLoginFlows(flows); err == nil {
		t.Error("merge-key aliased login flow loaded without error")
	}

	// Alias without a merge key (whole-entry alias) too.
	alias := write("alias.yaml", "credentials:\n"+
		"  alice: &alice\n"+
		"    email: alice@lab.test\n"+
		"    password: hunter2xyz\n"+
		"  bob: *alice\n")
	if _, err := LoadCredentials(alias); err == nil {
		t.Error("aliased credentials entry loaded without error")
	}

	// Positive controls: plain spelled-out configs load.
	plainCreds := write("plain.yaml", "credentials:\n"+
		"  alice:\n    email: alice@lab.test\n    password: hunter2xyz\n"+
		"  bob:\n    email: bob@lab.test\n    password: hunter2xyz\n")
	if got, err := LoadCredentials(plainCreds); err != nil || len(got) != 2 {
		t.Errorf("plain credentials failed: %v (%d entries)", err, len(got))
	}
	plainFlows := write("plain-flows.yaml", "flows:\n"+
		"  - label: alice\n    login_url: http://127.0.0.1:8080/login\n"+
		"    token_json_path: token\n    header_name: Authorization\n")
	if got, err := LoadLoginFlows(plainFlows); err != nil || len(got) != 1 {
		t.Errorf("plain flows failed: %v (%d entries)", err, len(got))
	}
}
