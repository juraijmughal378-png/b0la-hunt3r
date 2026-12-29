package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-29 second pass: the labelled-secret
// vocabulary had password/passwd but not the equally
// standard pwd, jwt or auth labels, so values under
// those names reached the client report verbatim.
// Prose naming the labels stays, and password= is
// still redacted (positive controls).
func TestReview20261229bPwdJwtAuthLabelsRedacted(t *testing.T) {
	secret := strings.Join([]string{"hunter", "value", "4820"}, "-")
	other := strings.Join([]string{"second", "value", "9134"}, "-")
	third := strings.Join([]string{"third", "value", "2751"}, "-")
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "POST /login pwd=" + secret +
			" then /home?jwt=" + other + " and ;auth=" + third,
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{secret, other, third} {
			if strings.Contains(out, leaked) {
				t.Errorf("%s leaks labelled value %q\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: values should be visibly redacted\n%s", name, out)
		}
	}
	prose := Markdown([]Row{{
		Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "pwd rotation required; jwt expired; auth required; password=" + secret,
	}}, "alice", "bob")
	if !strings.Contains(prose, "pwd rotation required") ||
		!strings.Contains(prose, "jwt expired") ||
		!strings.Contains(prose, "auth required") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
	if strings.Contains(prose, secret) {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
