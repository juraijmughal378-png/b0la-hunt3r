package jwtclaims

import "testing"

// Review 2026-12-28b wave AZ: membership/entitlement
// vocabulary carries authorisation weight; person and
// contact ids identify the subject.
func TestReview20261228bClaimVocabulary(t *testing.T) {
	for _, name := range []string{
		"membership", "entitlement", "access",
	} {
		if !AuthzClaimNames[name] {
			t.Errorf("authz claim %q missing", name)
		}
	}
	for _, name := range []string{
		"person_id", "personId", "contact_id", "contactId",
	} {
		if !IDClaimNames[name] {
			t.Errorf("id claim %q missing", name)
		}
	}
	// Positive controls: established names remain,
	// ordinary claims stay unclassified.
	if !AuthzClaimNames["role"] || !IDClaimNames["sub"] {
		t.Fatal("positive control lost")
	}
	if AuthzClaimNames["nickname"] || IDClaimNames["nickname"] {
		t.Fatal("ordinary claim classified")
	}
	inv := reviewInventory(t, "alice",
		map[string]any{"sub": "6", "membership": "pro", "exp": 9999999999},
		map[string]any{"alg": "HS256"})
	found := false
	for _, c := range inv.AuthzClaims {
		if c == "membership" {
			found = true
		}
	}
	if !found {
		t.Fatalf("membership not an authz claim: %+v", inv.AuthzClaims)
	}
}
