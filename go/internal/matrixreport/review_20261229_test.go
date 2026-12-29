package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-29: the classic session-cookie names
// JSESSIONID and PHPSESSID matched no label in
// scrubText (the "sid"/"session" alternatives need a
// non-alphanumeric boundary the glued names do not
// have), so a session id pasted into a detail as a
// matrix/query parameter reached the client report
// verbatim, while sibling surfaces treat both names
// as credential carriers.
func TestReview20261229SessionCookieNamesRedacted(t *testing.T) {
	secret := strings.Join([]string{"quiet", "value", "7319"}, "-")
	other := strings.Join([]string{"second", "value", "4820"}, "-")
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "GET /orders/42;jsessionid=" + secret +
			" then /home?PHPSESSID=" + other,
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{secret, other} {
			if strings.Contains(out, leaked) {
				t.Errorf("%s leaks session-cookie value %q\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: session-cookie values should be visibly redacted\n%s", name, out)
		}
	}
	// Positive controls: prose naming the cookie stays,
	// and a plain labelled secret is still redacted.
	prose := Markdown([]Row{{
		Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "jsessionid rotation required; password=" + secret,
	}}, "alice", "bob")
	if !strings.Contains(prose, "jsessionid rotation required") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
	if strings.Contains(prose, secret) {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
