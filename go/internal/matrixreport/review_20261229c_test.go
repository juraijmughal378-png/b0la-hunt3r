package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-29 third pass: the labelled-secret
// vocabulary had password/pwd but not passphrase, passcode
// or a bearer= label, so values under those names reached
// the client report verbatim. Prose naming the labels
// stays, and password= is still redacted (controls).
func TestReview20261229cPassphrasePasscodeBearerLabelsRedacted(t *testing.T) {
	first := strings.Join([]string{"first", "value", "4815"}, "-")
	second := strings.Join([]string{"second", "value", "9263"}, "-")
	third := strings.Join([]string{"third", "value", "3074"}, "-")
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "POST /login passphrase=" + first +
			" then passcode=" + second + " and bearer=" + third,
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{first, second, third} {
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
		Detail:          "passphrase rotation required; passcode expired; password=" + first,
	}}, "alice", "bob")
	if !strings.Contains(prose, "passphrase rotation required") ||
		!strings.Contains(prose, "passcode expired") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
	if strings.Contains(prose, first) {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
