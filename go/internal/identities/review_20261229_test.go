package identities

import "testing"

// Review 2026-12-29 (lane E): Digest username extraction
// took the first "username=" substring, so a uri param
// carrying ?username=fake hid the real principal; scheme-
// alone token headers, pair-less Cookie headers and
// malformed Basic/Digest counted as usable principals;
// express:sess/koa:sess session cookies were not
// principal carriers.
func TestReview20261229DigestUsernameParamParsing(t *testing.T) {
	_, err := reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": `Digest uri="/x?username=fake1", username="alice", response="r1"`}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": `Digest uri="/x?username=fake2", username="alice", response="r2"`}},
	)
	if err == nil {
		t.Fatal("same Digest principal behind uri username= loaded as two identities")
	}
	// Positive control: distinct real usernames load.
	_, err = reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": `Digest uri="/x?username=fake1", username="alice", response="r1"`}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": `Digest uri="/x?username=fake1", username="bob", response="r2"`}},
	)
	if err != nil {
		t.Fatalf("distinct Digest principals refused: %v", err)
	}
}

func TestReview20261229NonCredentialPrincipalsRefused(t *testing.T) {
	pairs := []struct{ name, a, b string }{
		{"X-Auth-Token", "Bearer", "Token"},
		{"Cookie", "garbage", "other"},
		{"Cookie", "=abc", ";;;"},
		{"Authorization", "Basic dXNlcg==", "Basic !!!"},
		{"Authorization", `Digest response="aaa"`, `Digest response="bbb"`},
	}
	for _, tc := range pairs {
		_, err := reviewIdentities(
			map[any]any{"label": "alice", "auth_headers": map[any]any{tc.name: tc.a}},
			map[any]any{"label": "bob", "auth_headers": map[any]any{tc.name: tc.b}},
		)
		if err == nil {
			t.Fatalf("non-credential %s %q/%q loaded as two identities", tc.name, tc.a, tc.b)
		}
	}
	// Positive controls: real credentials load.
	_, err := reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{"X-Auth-Token": "Bearer alice-token-1"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{"Cookie": "session=bob-session-22"}},
	)
	if err != nil {
		t.Fatalf("real credentials refused: %v", err)
	}
}

func TestReview20261229FrameworkSessionCookies(t *testing.T) {
	for _, name := range []string{"express:sess", "koa:sess"} {
		_, err := reviewIdentities(
			map[any]any{"label": "alice", "auth_headers": map[any]any{
				"X-Api-Key": "alice-key-1", "Cookie": name + "=same-session-1"}},
			map[any]any{"label": "bob", "auth_headers": map[any]any{
				"X-Api-Key": "bob-key-222", "Cookie": name + "=same-session-1"}},
		)
		if err == nil {
			t.Fatalf("same %s session loaded as two identities", name)
		}
	}
	_, err := reviewIdentities(
		map[any]any{"label": "alice", "auth_headers": map[any]any{"Cookie": "express:sess=alice-session-1"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{"Cookie": "koa:sess=bob-session-222"}},
	)
	if err != nil {
		t.Fatalf("distinct framework sessions refused: %v", err)
	}
}
