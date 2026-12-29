package session

import "testing"

// Review 2026-12-29 lane AU third pass: cookie names
// listed twice with one spelling percent-encoded
// (%73ession / session, session%5fid / session_id)
// validated clean while the exact and case-variant
// duplicates were refused. Stacks that decode cookie
// names before matching see one cookie planted twice.
// A double-encoded spelling is a different name and
// stays clean, as do distinct names.
func TestReview20261229cCookieNameEncodedDuplicate(t *testing.T) {
	base := LoginFlow{
		Label: "alice", LoginURL: "http://127.0.0.1:8080/login",
		TokenJSONPath: "token",
	}
	for _, names := range [][]string{
		{"%73ession", "session"},
		{"session%5fid", "session_id"},
		{"%53ESSION", "session"},
		// Positive control: exact duplicate still refused.
		{"session", "session"},
	} {
		f := base
		f.CookieNames = names
		if err := f.Validate(); err == nil {
			t.Errorf("cookie names %v validated clean", names)
		}
	}
	for _, names := range [][]string{
		{"%2573ession", "session"},
		{"session", "csrf"},
	} {
		f := base
		f.CookieNames = names
		if err := f.Validate(); err != nil {
			t.Errorf("cookie names %v refused: %v", names, err)
		}
	}
}
