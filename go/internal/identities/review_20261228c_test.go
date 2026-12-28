package identities

import "testing"

// Review 2026-12-28 second pass (wave AJ): principal
// carriers outside the session/token spelling families
// — a bare user-id assertion header and the ASP.NET
// auth cookie — shared across labels beside distinct
// API keys loaded as two identities.
func TestReview20261228cPrincipalCarrierSpellings(t *testing.T) {
	_, err := reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"User-Id": "42", "X-Api-Key": "alice-key-1"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"User-Id": "42", "X-Api-Key": "bob-key-222"}},
	)
	if err == nil {
		t.Fatal("same user-id assertion loaded as two identities")
	}
	_, err = reviewIdentities(
		map[any]any{"label": "alice",
			"auth_headers": map[any]any{"X-Api-Key": "alice-key-1"},
			"cookies":      map[any]any{".AspNetCore.Cookies": "same-auth-cookie-1"}},
		map[any]any{"label": "bob",
			"auth_headers": map[any]any{"X-Api-Key": "bob-key-222"},
			"cookies":      map[any]any{".AspNetCore.Cookies": "same-auth-cookie-1"}},
	)
	if err == nil {
		t.Fatal("same ASP.NET auth cookie loaded as two identities")
	}
	// Positive control: distinct user ids / auth cookies
	// beside distinct keys load.
	_, err = reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"User-Id": "42", "X-Api-Key": "alice-key-1"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"User-Id": "43", "X-Api-Key": "bob-key-222"}},
	)
	if err != nil {
		t.Fatalf("distinct user ids refused: %v", err)
	}
	_, err = reviewIdentities(
		map[any]any{"label": "alice",
			"cookies": map[any]any{".AspNetCore.Cookies": "alice-auth-cookie"}},
		map[any]any{"label": "bob",
			"cookies": map[any]any{".AspNetCore.Cookies": "bob-auth-cookie-2"}},
	)
	if err != nil {
		t.Fatalf("distinct ASP.NET auth cookies refused: %v", err)
	}
}
