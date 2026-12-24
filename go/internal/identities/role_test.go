package identities

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Role tags (2026-12-16): optional, absent = user and
// unenforced, unknown = load error.

func roleConfig(adminRole, bobRole string) string {
	roleLine := func(role string) string {
		if role == "" {
			return ""
		}
		return "    role: " + role + "\n"
	}
	return "identities:\n" +
		"  - label: admin\n" + roleLine(adminRole) +
		"    auth_headers:\n      Authorization: \"fixture-admin\"\n" +
		"  - label: bob\n" + roleLine(bobRole) +
		"    auth_headers:\n      Authorization: \"fixture-bob\"\n"
}

func TestRoleDeclaredAndNormalised(t *testing.T) {
	ids, err := LoadIdentities(writeConfig(t, roleConfig(" Admin ", "USER")))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ids[0].Role != models.RoleAdmin || ids[0].EffectiveRole() != models.RoleAdmin {
		t.Fatalf("admin role = %q/%q", ids[0].Role, ids[0].EffectiveRole())
	}
	if ids[1].Role != models.RoleUser {
		t.Fatalf("bob role = %q, want user", ids[1].Role)
	}
	ids, err = LoadIdentities(writeConfig(t, roleConfig("anonymous", "")))
	if err != nil {
		t.Fatalf("anonymous role: %v", err)
	}
	if ids[0].Role != models.RoleAnonymous {
		t.Fatalf("role = %q, want anonymous", ids[0].Role)
	}
}

func TestRoleAbsentDefaultsToUserUndeclared(t *testing.T) {
	ids, err := LoadIdentities(writeConfig(t, roleConfig("", "")))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, id := range ids {
		if id.Role != "" {
			t.Fatalf("%s Role = %q, want undeclared empty", id.Label, id.Role)
		}
		if id.EffectiveRole() != models.RoleUser {
			t.Fatalf("%s EffectiveRole = %q, want user (backward compat)", id.Label, id.EffectiveRole())
		}
	}
}

func TestRoleUnknownRejected(t *testing.T) {
	for _, role := range []string{"owner", "attacker", "superuser", "admins", "''"} {
		_, err := LoadIdentities(writeConfig(t, roleConfig(role, "user")))
		if err == nil {
			t.Fatalf("role %q loaded, want load error", role)
		}
		if !strings.Contains(err.Error(), "role") {
			t.Fatalf("role %q error = %v, want it to name the role", role, err)
		}
	}
	// Non-string roles (number, bool, list, null) are
	// load errors too, never silently dropped.
	for _, role := range []string{"1", "true", "[admin]", "~"} {
		if _, err := LoadIdentities(writeConfig(t, roleConfig(role, "user"))); err == nil {
			t.Fatalf("non-string role %q loaded, want load error", role)
		}
	}
}

func TestCheckFunctionRoles(t *testing.T) {
	id := func(label, role string) models.Identity {
		// Distinct fake material per label: material-less
		// hand-built identities are refused before traffic.
		return models.Identity{Label: label, Role: role,
			AuthHeaders: map[string]string{"Authorization": "Bearer fixture-" + label}}
	}
	cases := []struct {
		name      string
		admin     models.Identity
		low       models.Identity
		wantErrIn string // "" = allowed
	}{
		{"declared admin + user", id("admin", "admin"), id("bob", "user"), ""},
		{"declared admin + anonymous", id("admin", "admin"), id("bob", "anonymous"), ""},
		{"undeclared both (legacy file)", id("admin", ""), id("bob", ""), ""},
		{"undeclared admin + declared user", id("admin", ""), id("bob", "user"), ""},
		{"declared admin + undeclared low", id("admin", "admin"), id("bob", ""), ""},
		{"admin declared user", id("alice", "user"), id("bob", "user"), "not \"admin\""},
		{"admin declared anonymous", id("alice", "anonymous"), id("bob", "user"), "not \"admin\""},
		{"low declared admin", id("admin", "admin"), id("carol", "admin"), "declared role \"admin\""},
		{"low declared admin, admin undeclared", id("admin", ""), id("carol", "admin"), "declared role \"admin\""},
	}
	for _, tc := range cases {
		err := CheckFunctionRoles(tc.admin, tc.low)
		if tc.wantErrIn == "" {
			if err != nil {
				t.Errorf("%s: unexpected refusal: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErrIn) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.wantErrIn)
		}
	}
}
