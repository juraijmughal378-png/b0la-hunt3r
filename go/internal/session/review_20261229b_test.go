package session

import "testing"

// Review 2026-12-29 lane AC second pass: cookie names
// listed twice in different case (Session / session)
// validated clean while the exact duplicate was
// refused. Cookie name matching is case-insensitive
// in common stacks (ASP.NET), so planting the token
// under both spellings is the duplicate the check
// exists to refuse.
func TestReview20261229bCookieNameCaseDuplicate(t *testing.T) {
	base := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1:8080/login",
		TokenJSONPath: "token",
	}
	for _, names := range [][]string{
		{"Session", "session"},
		{"SESSIONID", "sessionid"},
		// Positive control: exact duplicate still refused.
		{"session", "session"},
	} {
		f := base
		f.CookieNames = names
		if err := f.Validate(); err == nil {
			t.Errorf("cookie names %v validated clean", names)
		}
	}
	// Distinct names stay clean.
	f := base
	f.CookieNames = []string{"session", "csrf"}
	if err := f.Validate(); err != nil {
		t.Errorf("distinct cookie names refused: %v", err)
	}
}
