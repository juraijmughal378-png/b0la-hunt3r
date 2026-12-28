package jwtclaims

import "testing"

// Review 2026-12-28 wave S: entitlement vocabulary
// (tier/plan/level/rank) carries authorisation weight,
// and camelCase subject-id spellings identify the
// subject like their snake_case twins.
func TestReview20261228ClaimVocabulary(t *testing.T) {
	for _, name := range []string{"tier", "plan", "level", "rank"} {
		if !AuthzClaimNames[name] {
			t.Errorf("authz claim %q missing", name)
		}
	}
	for _, name := range []string{
		"accountId", "customerId", "memberId", "employeeId",
	} {
		if !IDClaimNames[name] {
			t.Errorf("id claim %q missing", name)
		}
	}
	// Positive controls: established spellings remain,
	// ordinary claims stay unclassified.
	if !AuthzClaimNames["role"] || !IDClaimNames["sub"] {
		t.Fatal("positive control lost")
	}
	if AuthzClaimNames["nickname"] || IDClaimNames["nickname"] {
		t.Fatal("ordinary claim classified")
	}
	// The new authz names flow into a real inventory
	// comparison: differing tier across identities is
	// a differing authz claim.
	inv := reviewInventory(t, "alice",
		map[string]any{"sub": "6", "tier": "free", "exp": 9999999999},
		map[string]any{"alg": "HS256"})
	found := false
	for _, c := range inv.AuthzClaims {
		if c == "tier" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tier not an authz claim: %+v", inv.AuthzClaims)
	}
}
