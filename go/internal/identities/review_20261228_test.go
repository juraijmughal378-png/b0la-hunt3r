package identities

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave F): same-principal shapes a
// read-only audit verified loaded as two identities.

func reviewIdentities(entries ...map[any]any) (any, error) {
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	ids, err := ParseIdentities(map[any]any{"identities": list})
	return ids, err
}

// A shared API key that is each identity's ONLY usable
// credential is one principal; a theme-cookie
// difference does not make a second account. (A shared
// app key beside distinct sessions stays allowed.)
func TestReview20261228SoleAPIKeyShared(t *testing.T) {
	_, err := reviewIdentities(
		map[any]any{"label": "alice",
			"auth_headers": map[any]any{"X-Api-Key": "same-key-123"},
			"cookies":      map[any]any{"theme": "dark"}},
		map[any]any{"label": "bob",
			"auth_headers": map[any]any{"X-Api-Key": "same-key-123"},
			"cookies":      map[any]any{"theme": "light"}},
	)
	if err == nil {
		t.Fatal("same sole API key loaded as two identities")
	}

	// Positive control: shared app key beside distinct
	// sessions is the documented allowance.
	_, err = reviewIdentities(
		map[any]any{"label": "alice",
			"auth_headers": map[any]any{"X-Api-Key": "app-key-123"},
			"cookies":      map[any]any{"session": "alice-session-1"}},
		map[any]any{"label": "bob",
			"auth_headers": map[any]any{"X-Api-Key": "app-key-123"},
			"cookies":      map[any]any{"session": "bob-session-22"}},
	)
	if err != nil {
		t.Fatalf("shared app key with distinct sessions refused: %v", err)
	}
}

// Basic/Digest credentials name their principal: the
// same username with a rotated password or a fresh
// Digest nonce/response is still one account.
func TestReview20261228BasicDigestSameUser(t *testing.T) {
	// alice:pass1 / alice:pass2
	_, err := reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": "Basic YWxpY2U6cGFzczE="}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": "Basic YWxpY2U6cGFzczI="}},
	)
	if err == nil {
		t.Fatal("same Basic username, different password loaded as two identities")
	}

	_, err = reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": `Digest username="alice", response="aaa111", nonce="n1"`}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": `Digest username="alice", response="bbb222", nonce="n2"`}},
	)
	if err == nil {
		t.Fatal("same Digest username loaded as two identities")
	}

	// Positive control: different Basic usernames load.
	_, err = reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": "Basic YWxpY2U6cGFzczE="}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": "Basic Ym9iOnBhc3Mx"}}, // bob:pass1
	)
	if err != nil {
		t.Fatalf("distinct Basic users refused: %v", err)
	}
}

// Secret-prefix list was stale beside session's
// 2026-12-26 additions: a whsec_/npm_ secret pasted as
// a label echoed verbatim into the error.
func TestReview20261228SecretLabelRedacted(t *testing.T) {
	_, err := reviewIdentities(
		map[any]any{"label": "whsec_1234567890abcdef"},
		map[any]any{"label": "bob", "cookies": map[any]any{
			"session": "bob-session-22"}},
	)
	if err == nil {
		t.Fatal("identity with no auth material loaded")
	}
	if strings.Contains(err.Error(), "whsec_") {
		t.Fatalf("secret label echoed: %v", err)
	}
}
