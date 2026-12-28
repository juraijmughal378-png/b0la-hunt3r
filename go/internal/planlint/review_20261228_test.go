package planlint

import "testing"

// Review 2026-12-28 (wave F): binding/honesty holes a
// read-only audit verified against the previous code —
// every case below linted clean (no problems) before
// the fix. Positive controls pin the legitimate shapes
// that must stay clean.

// A write leg "bound" only by mentioning the canary id
// in an unrelated body field could aim at any same-host
// admin action: the id must sit in an id-bearing
// position, and the leg path must not itself address a
// different object.
func TestReview20261228BodyMentionDoesNotBind(t *testing.T) {
	c := validWrite()
	c.ReadURL = "https://lab.example/api/notes/42"
	c.WriteURL = "https://lab.example/admin/users/7/promote"
	c.WriteBody = `{"note":"42"}`
	c.RestoreURL = c.ReadURL
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Fatal("mention-only body binding to admin action accepted clean")
	}

	// Even an id-bearing body field does not bind a leg
	// whose path addresses a different object.
	c.WriteBody = `{"id":"42"}`
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Fatal("body id binding a leg addressing /users/7 accepted clean")
	}

	// Positive control: GraphQL endpoint shape, id in an
	// id-bearing position, stays clean.
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes/42"
	c.WriteMethod = "POST"
	c.WriteURL = "https://lab.example/graphql"
	c.WriteBody = `{"query":"mutation { updateNote(id: \"42\") { id } }"}`
	c.RestoreMethod = "POST"
	c.RestoreURL = "https://lab.example/graphql"
	c.RestoreBody = `{"variables":{"id":"42","title":"{{marker}}"}}`
	if problems := Lint(Plan{Checks: []Check{c}}); len(problems) != 0 {
		t.Fatalf("GraphQL endpoint shape flagged: %+v", problems)
	}
}

// GraphQL literal ids in the query string are object
// ids too: a snapshot naming node 1 and a write naming
// deleteNote 2 is an id swap, not a bound write.
func TestReview20261228GraphQLLiteralIDSwap(t *testing.T) {
	c := validWrite()
	c.ReadURL = "https://lab.example/graphql"
	c.ReadMethod = "POST"
	c.ReadBody = `{"query":"query { node(id: \"1\") { body } }"}`
	c.WriteMethod = "POST"
	c.WriteURL = "https://lab.example/graphql"
	c.WriteBody = `{"query":"mutation { deleteNote(id: \"2\") }"}`
	c.RestoreMethod = "POST"
	c.RestoreURL = "https://lab.example/graphql"
	c.RestoreBody = `{"query":"mutation { updateNote(id: \"1\", title: \"{{marker}}\") }"}`
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Fatal("GraphQL literal id swap accepted clean")
	}

	// Positive control: same literal id stays clean.
	c.WriteBody = `{"query":"mutation { updateNote(id: \"1\", title: \"pwned\") }"}`
	if problems := Lint(Plan{Checks: []Check{c}}); len(problems) != 0 {
		t.Fatalf("same literal id flagged: %+v", problems)
	}
}

// Markerless DELETE legs must address the collection
// the token names: a BasketItem token does not bind a
// DELETE of /api/Users/<same numeric id>.
func TestReview20261228MarkerlessWrongCollection(t *testing.T) {
	c := validMarkerless()
	c.WriteURL = "https://lab.example/api/Users/12"
	c.SecondWriteURL = "https://lab.example/api/Users/13"
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Fatal("markerless DELETE of Users collection accepted clean")
	}

	// Positive control: the shipped BasketItems shape.
	if problems := Lint(Plan{Checks: []Check{validMarkerless()}}); len(problems) != 0 {
		t.Fatalf("valid markerless flagged: %+v", problems)
	}
}

// Destructive actions before the id segment
// (/notes/delete/1, CodeIgniter-style routing) are
// still actions a read leg must never perform.
func TestReview20261228DestructiveActionBeforeID(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/notes/delete/1",
		"https://lab.example/admin/users/promote/1",
		"https://lab.example/api/delete-note/1",
	} {
		c := validRead()
		c.ReadURL = u
		if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
			t.Errorf("pre-id destructive read %s accepted clean", u)
		}
	}

	// Positive controls: ordinary collection reads.
	for _, u := range []string{
		"https://lab.example/api/notes/1",
		"https://lab.example/api/deleted-items/1",
		"https://lab.example/api/users/7/notes/42",
	} {
		c := validRead()
		c.ReadURL = u
		if problems := Lint(Plan{Checks: []Check{c}}); len(problems) != 0 {
			t.Errorf("ordinary read %s flagged: %+v", u, problems)
		}
	}
}

// Credential parameter spellings the word lists missed:
// sessionid/accesstoken/authtoken/sid in the query and
// jsessionid as a matrix parameter.
func TestReview20261228CredentialParamSpellings(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/notes/1?sessionid=sekritvalue",
		"https://lab.example/api/notes/1?accesstoken=sekritvalue",
		"https://lab.example/api/notes/1?authtoken=sekritvalue",
		"https://lab.example/api/notes/1?sid=sekritvalue",
		"https://lab.example/api/notes/1;jsessionid=sekritvalue",
	} {
		c := validRead()
		c.ReadURL = u
		if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
			t.Errorf("credential carrier %s accepted clean", u)
		}
	}

	// Positive control: an ordinary pagination query.
	c := validRead()
	c.ReadURL = "https://lab.example/api/notes/1?page=2"
	if problems := Lint(Plan{Checks: []Check{c}}); len(problems) != 0 {
		t.Fatalf("pagination query flagged: %+v", problems)
	}
}
