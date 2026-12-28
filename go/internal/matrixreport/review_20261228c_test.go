package matrixreport

import (
	"strings"
	"testing"
)

// Review 2026-12-28 third pass: a secret label spelled
// with lookalike letters — Cyrillic/Greek homoglyphs or
// fullwidth Latin — matched no ASCII label in scrubText,
// so the value reached the client report in plain text
// even though a reviewer reads "password=…" /
// "Authorization: …" / "Bearer …" on the page. Encoded
// and invisible-in-label disguises were fixed in the
// first two passes; lookalike letters were not.
func TestReview20261228cLookalikeLabelSecretsRedacted(t *testing.T) {
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "pаssword=hunter2secret " + // Cyrillic а
			"tοken=tokvalue88 " + // Greek omicron
			"ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２ｓｅｃｒｅｔ " + // fullwidth
			"Аuthorization: Basic dXNlcjpwYXNz " + // Cyrillic А
			"Beаrer abcdefgh12345678", // Cyrillic а
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{
			"hunter2secret", "tokvalue88", "ｈｕｎｔｅｒ",
			"dXNlcjpwYXNz", "abcdefgh12345678",
		} {
			if strings.Contains(out, leaked) {
				t.Errorf("%s leaks lookalike-label secret %q\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: lookalike-label secrets should be visibly redacted\n%s", name, out)
		}
	}
	// Positive controls: ordinary non-Latin prose is not
	// mangled or redacted, prose after a label word stays,
	// and a plain labelled secret is still redacted.
	prose := Markdown([]Row{{
		Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "привет мир; password reset required; password=hunter2secret",
	}}, "alice", "bob")
	if !strings.Contains(prose, "привет мир") {
		t.Errorf("non-Latin prose mangled\n%s", prose)
	}
	if !strings.Contains(prose, "password reset required") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
	if strings.Contains(prose, "hunter2secret") {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
