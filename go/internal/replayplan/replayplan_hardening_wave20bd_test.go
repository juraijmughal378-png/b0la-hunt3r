package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 20BD: matrix-parameter spellings of auth segments
// ("login;jsessionid=…") and OAuth endpoints spelled
// without an "oauth" segment must not draft write checks.
func TestWave20BDMatrixAuthAndOAuthSegments(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/login;x/42",
		"https://lab.example/api/login;jsessionid=abc/42",
		"https://lab.example/api/session;v=1/42",
		"https://lab.example/api/authorize/42",
		"https://lab.example/api/authorization/42",
		"https://lab.example/api/revoke/42",
		"https://lab.example/api/userinfo/42",
		"https://lab.example/.well-known/jwks/42",
		"https://lab.example/openid/42",
	} {
		if checks := Draft([]models.Exchange{owner("GET", u)}, "alice"); len(checks) != 0 {
			t.Errorf("%s drafted %v, want none", u, names(checks))
		}
	}
	// Ordinary matrix parameters still draft, with the
	// session-id matrix value stripped as credential.
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes;jsessionid=SECRET20a/42"),
	}, "alice")
	if len(checks) != 4 {
		t.Fatalf("notes with matrix param drafted %v, want 4", names(checks))
	}
	if strings.Contains(checks[0].ReadURL, "SECRET20a") {
		t.Errorf("jsessionid leaked into draft: %s", checks[0].ReadURL)
	}
}

// Wave 20BD: nested/bracketed and joined sensitive query
// spellings must not leak into a drafted plan.
func TestWave20BDSensitiveQuerySpellings(t *testing.T) {
	u := "https://lab.example/api/notes/42?view=full" +
		"&user[token]=SECRET20b&token[]=SECRET20c" +
		"&authorization=SECRET20d&sessionid=SECRET20e" +
		"&authtoken=SECRET20f&csrftoken=SECRET20g" +
		"&privatekey=SECRET20h&jsessionid=SECRET20i" +
		"&ns:secret=SECRET20j"
	checks := Draft([]models.Exchange{owner("GET", u)}, "alice")
	if len(checks) != 4 {
		t.Fatalf("drafted %v, want 4", names(checks))
	}
	for _, c := range checks {
		for _, leak := range []string{"SECRET20"} {
			if strings.Contains(c.ReadURL, leak) {
				t.Errorf("check %s leaks %q: %s", c.Name, leak, c.ReadURL)
			}
		}
		if !strings.Contains(c.ReadURL, "view=full") {
			t.Errorf("check %s dropped ordinary param: %s", c.Name, c.ReadURL)
		}
	}
}

// Wave 20BD: an auth/introspection field hiding as a
// second root field, behind a fragment spread, or inside
// an inline fragment must refuse the whole document —
// checking only the first root field drafted it.
func TestWave20BDGraphQLHiddenRootFields(t *testing.T) {
	for label, body := range map[string]string{
		"second root deleteAccount":  `{"query":"mutation { updateNote(id: \"1\") { id } deleteAccount { id } }"}`,
		"second root changePassword": `{"query":"mutation { updateNote(id: \"1\") { id } changePassword { ok } }"}`,
		"second root introspection":  `{"query":"query { document(id: \"1\") { id } __schema { types { name } } }"}`,
		"fragment login":             `{"query":"mutation { ...M } fragment M on Mutation { login(username: \"a\") { token } }"}`,
		"fragment introspection":     `{"query":"query { ...Q } fragment Q on Query { __type(name: \"X\") { name } }"}`,
		"inline fragment login":      `{"query":"mutation { ... on Mutation { login(username: \"a\") { token } } }"}`,
		"aliased second root":        `{"query":"mutation { updateNote(id: \"1\") { id } x: login(username: \"a\") { token } }"}`,
		"directive second root":      `{"query":"query { document(id: \"1\") { id } session @include(if: true) { id } }"}`,
	} {
		if checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice"); len(checks) != 0 {
			t.Errorf("%s drafted %v, want none", label, names(checks))
		}
	}
	// Legitimate multi-root and fragment documents still
	// draft; nested auth-named subfields are not root
	// fields and do not refuse.
	for label, body := range map[string]string{
		"two legit roots":   `{"query":"query { document(id: \"1\") { id } me { id } }"}`,
		"fragment legit":    `{"query":"query { ...Q } fragment Q on Query { document(id: \"1\") { id } }"}`,
		"inline legit":      `{"query":"query { ... on Query { document(id: \"1\") { id } } }"}`,
		"nested session":    `{"query":"query { document(id: \"1\") { author { sessionCount } } }"}`,
		"directive legit":   `{"query":"query($v: Boolean!) { document(id: \"1\") @include(if: $v) { id } }"}`,
		"args with objects": `{"query":"mutation { updateNote(input: {id: \"1\", tags: [\"a\"]}) { id } }"}`,
		"delete note":       `{"query":"mutation { deleteNote(id: \"1\") { id } }"}`,
	} {
		checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice")
		if len(checks) != 1 {
			t.Errorf("%s drafted %v, want 1", label, names(checks))
		}
	}
}
