package matrixreport

import (
	"strings"
	"testing"
)

// Wave T lane A (2026-12-28): a labelled secret whose
// separator is entity- or percent-encoded
// ("password&#61;…", "api_key%3D…") slipped past scrubText
// because labelledRe only recognised a literal ':'/'=', so
// the credential value reached the client report in plain
// text (and the entity form renders as "password=…" when
// the Markdown is rendered, since '&' was not escaped).
func TestReview20261228EncodedSeparatorSecretsRedacted(t *testing.T) {
	rows := []Row{{
		Name: "read", Method: "GET", Verdict: "CONFIRMED",
		Class: "object_read", Reportable: true, CleanupVerified: true,
		Detail: "password&#61;hunter2secret api_key%3Dkeyvalue99 " +
			"token&#x3a;tokvalue88 client_secret&equals;shhhvalue77",
	}}
	for name, out := range map[string]string{
		"markdown": Markdown(rows, "alice", "bob"),
		"html":     HTML(rows, "alice", "bob"),
	} {
		for _, leaked := range []string{
			"hunter2secret", "keyvalue99", "tokvalue88", "shhhvalue77",
		} {
			if strings.Contains(out, leaked) {
				t.Errorf("%s leaks encoded-separator secret %q\n%s", name, leaked, out)
			}
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: encoded-separator secrets should be visibly redacted\n%s", name, out)
		}
	}
	// The Markdown renderer must not let an entity in row
	// text decode on render (&#61; -> '=').
	md := Markdown(rows, "alice", "bob")
	if strings.Contains(md, "&#61;") || strings.Contains(md, "&#x3a;") {
		t.Errorf("markdown leaves decodable entities unescaped\n%s", md)
	}
	// Positive controls: ordinary prose and a benign
	// ampersand still render, and a plain labelled secret
	// is still redacted.
	prose := Markdown([]Row{{
		Name: "login check", Method: "GET", Verdict: "NOT_CONFIRMED",
		CleanupVerified: true,
		Detail:          "fish & chips; password reset required; password=hunter2secret",
	}}, "alice", "bob")
	if !strings.Contains(prose, "password reset required") {
		t.Errorf("ordinary prose over-redacted\n%s", prose)
	}
	if strings.Contains(prose, "hunter2secret") {
		t.Errorf("plain labelled secret leaked\n%s", prose)
	}
}
