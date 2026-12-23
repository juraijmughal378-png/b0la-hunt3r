package replayplan

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 18B: a credential or canary value riding in an
// innocuously named GraphQL variable, or as an inline
// string literal in the document, must refuse the whole
// exchange — the rebuilt envelope is saved into the draft
// plan verbatim, so drafting it leaks the owner's
// credential / manufactures marker proof. Inert lookalikes
// ("basic-auth", a bare scheme name) still draft.
func TestDraftWave18BGraphQLCredentialValuesRefused(t *testing.T) {
	refused := map[string]string{
		"bearer variable":  `{"query":"query($note: String) { document(note: $note) { id } }","variables":{"note":"Bearer sekret123"}}`,
		"basic nested var": `{"query":"query($input: In) { document(input: $input) { id } }","variables":{"input":{"note":"Basic dXNlcjpwYXNz"}}}`,
		"canary variable":  `{"query":"query($note: String) { document(note: $note) { id } }","variables":{"note":"b0la-canary-abc123"}}`,
		"inline literal":   `{"query":"query { document(note: \"Bearer sekret123\") { id } }"}`,
		"canary literal":   `{"query":"query { document(note: \"b0la-canary-abc123\") { id } }"}`,
	}
	for name, body := range refused {
		if checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice"); len(checks) != 0 {
			t.Errorf("%s drafted %v, want refusal", name, names(checks))
		}
	}
	inert := `{"query":"query($note: String) { document(note: $note) { id } }","variables":{"note":"basic-auth"}}`
	if checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, inert)}, "alice"); len(checks) != 1 {
		t.Errorf("inert basic-auth value refused: %v", names(checks))
	}
}

// Wave 18B: auth root fields spelled as a verb phrase
// (authenticateUser, logInUser, signInUser, authentication)
// are login surface, not object writes. Ordinary fields
// that merely contain the letters (author, signage) draft.
func TestDraftWave18BAuthRootSpellings(t *testing.T) {
	for _, field := range []string{
		"authenticateUser", "authenticate", "authentication",
		"logInUser", "signInUser", "signUpUser", "logOutUser",
	} {
		body := `{"query":"mutation { ` + field + ` { token } }"}`
		if checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice"); len(checks) != 0 {
			t.Errorf("%s drafted %v, want refusal", field, names(checks))
		}
	}
	for _, field := range []string{"author", "signage", "logistics"} {
		body := `{"query":"query { ` + field + `(id: 1) { id } }"}`
		if checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice"); len(checks) != 1 {
			t.Errorf("inert %s refused: %v", field, names(checks))
		}
	}
}

// Wave 18B: the same GraphQL endpoint spelled with host
// case, a trailing dot, the default port and reordered
// ordinary query parameters is one endpoint for snapshot
// pairing and deduplication, even though the drafted URL
// keeps the recorded spelling.
func TestDraftWave18BEndpointSpellingPairing(t *testing.T) {
	checks := Draft([]models.Exchange{
		gqlOwner("POST", "https://LAB.example.:443/graphql?b=2&a=1", gqlMutationBody),
		gqlOwner("POST", "https://lab.example/graphql?a=1&b=2", gqlQueryBody),
		gqlOwner("POST", "https://lab.example/graphql?a=1&b=2", gqlQueryBody),
	}, "alice")
	if len(checks) != 2 {
		t.Fatalf("checks = %v, want write+read only", names(checks))
	}
	if checks[0].Kind != "write" || checks[0].ReadBody != gqlQueryBody {
		t.Errorf("mutation snapshot not paired across endpoint spellings: %+v", checks[0])
	}
}

// Wave 18B: credential values and sensitive names in a
// drafted URL are stripped however they are encoded —
// Basic as well as Bearer, and double-percent-encoded
// spellings a decoding server would still read.
func TestDraftWave18BURLCredentialEncodings(t *testing.T) {
	for _, raw := range []string{
		"https://lab.example/notes/42?note=Basic%20dXNlcjpwYXNz&view=full",
		"https://lab.example/notes/42?note=Bearer%2520sekret&view=full",
		"https://lab.example/notes/42?%2574oken=sekret&view=full",
		"https://lab.example/notes/42?note=b0la%252dcanary-abc&view=full",
	} {
		checks := Draft([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: raw},
		}, "alice")
		if len(checks) == 0 {
			t.Fatalf("%s drafted nothing", raw)
		}
		for _, c := range checks {
			for _, u := range []string{c.ReadURL, c.WriteURL, c.RestoreURL} {
				if strings.Contains(u, "sekret") || strings.Contains(u, "dXNlcjpwYXNz") ||
					strings.Contains(u, "canary") {
					t.Errorf("%s leaked into drafted URL %s", raw, u)
				}
				if u != "" && !strings.Contains(u, "view=full") {
					t.Errorf("ordinary query dropped from %s", u)
				}
			}
		}
	}
}

// Wave 18B: an encoded slash is one path segment, not a
// separator — /notes/42%2Fexport must not invent an
// export action (or a notes object set) the recording
// never showed, and /users/7/notes/42%2Fexport must not
// draft the parent user as the object. Fail closed.
func TestDraftWave18BEncodedSlashNotSeparator(t *testing.T) {
	for _, raw := range []string{
		"https://lab.example/notes/42%2Fexport",
		"https://lab.example/users/7/notes/42%2Fexport",
		"https://lab.example/notes%2Flogin/42",
		"https://lab.example/notes/42%5Cexport",
	} {
		checks := Draft([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: raw},
		}, "alice")
		if len(checks) != 0 {
			t.Errorf("%s drafted %v, want nothing", raw, names(checks))
		}
	}
	// A plain recorded export still drafts its action.
	checks := Draft([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://lab.example/notes/42/export"},
	}, "alice")
	found := false
	for _, c := range checks {
		if c.Name == "read-notes-export-{id}" {
			found = true
		}
	}
	if !found {
		t.Errorf("plain export action lost: %v", names(checks))
	}
}

// Wave 18B: peer swap matching ignores the ordinary query
// string (the emitted swap URLs strip it anyway), so
// owner ?view=full and peer ?view=summary still pair.
func TestDraftWave18BPeerSwapQueryMismatch(t *testing.T) {
	checks := DraftWithPeer([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://lab.example/users/7/notes/42?view=full"},
		{IdentityLabel: "bob", Method: "GET", URL: "https://lab.example/users/9/notes/43?view=summary"},
	}, "alice", "bob")
	joined := strings.Join(names(checks), " ")
	if !strings.Contains(joined, "parent-swap") || !strings.Contains(joined, "child-swap") {
		t.Errorf("swap checks missing across query spellings: %v", names(checks))
	}
	for _, c := range checks {
		if strings.Contains(c.Name, "swap") && strings.Contains(c.ReadURL, "?") {
			t.Errorf("swap URL carries a query: %s", c.ReadURL)
		}
	}
}
