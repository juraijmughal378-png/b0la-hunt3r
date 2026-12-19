package replayplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

func gqlOwner(method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method, URL: url, Status: 200, RequestBody: body}
}

const (
	gqlQueryBody    = `{"query":"query($id: ID!) { document(id: $id) { id body } }","variables":{"id":"Document:1"}}`
	gqlMutationBody = `{"query":"mutation($id: ID!) { deleteDocument(id: $id) { id deleted } }","variables":{"id":"Document:1"}}`
	gqlEndpoint     = "https://lab.example/graphql"
)

// A recorded query drafts a read check replayed as POST
// with the query envelope in read_body; a recorded
// mutation drafts a write check with the mutation in
// write_body and the query (never the mutation) as its
// snapshot read leg.
func TestDraftGraphQLQueryAndMutation(t *testing.T) {
	checks := Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, gqlQueryBody),
		gqlOwner("POST", gqlEndpoint, gqlMutationBody),
	}, "alice")
	if len(checks) != 2 {
		t.Fatalf("checks = %d %v, want 2", len(checks), names(checks))
	}
	read, write := checks[0], checks[1]
	if read.Name != "gql-read-document" || read.Kind != "read" {
		t.Errorf("read check = %+v", read)
	}
	if read.ReadURL != gqlEndpoint || read.ReadMethod != "POST" || read.ReadBody != gqlQueryBody {
		t.Errorf("read leg = %s %s %s", read.ReadMethod, read.ReadURL, read.ReadBody)
	}
	if read.WriteMethod != "" || read.WriteURL != "" || read.WriteBody != "" {
		t.Errorf("read check carries write fields: %+v", read)
	}
	if write.Name != "gql-write-delete-document" || write.Kind != "write" {
		t.Errorf("write check = %+v", write)
	}
	if write.WriteMethod != "POST" || write.WriteURL != gqlEndpoint || write.WriteBody != gqlMutationBody {
		t.Errorf("write leg = %s %s %s", write.WriteMethod, write.WriteURL, write.WriteBody)
	}
	if write.ReadURL != gqlEndpoint || write.ReadMethod != "POST" || write.ReadBody != gqlQueryBody {
		t.Errorf("write snapshot leg = %s %s %s, want the recorded query", write.ReadMethod, write.ReadURL, write.ReadBody)
	}
	if write.RestoreURL != "" || write.RestoreMethod != "" || write.RestoreBody != "" {
		t.Errorf("GraphQL write must not invent a restore: %+v", write)
	}
	for _, c := range checks {
		if strings.Contains(c.ReadBody, "mutation") {
			t.Errorf("check %s drafts a mutation as a read leg: %s", c.Name, c.ReadBody)
		}
		if c.ReadBody != "" && !stateverify.IsGraphQLQueryBody(c.ReadBody) {
			t.Errorf("check %s read_body fails the snapshot gate: %s", c.Name, c.ReadBody)
		}
	}
	if stateverify.IsGraphQLQueryBody(write.WriteBody) {
		t.Errorf("mutation write_body passed the query gate: %s", write.WriteBody)
	}
}

// A mutation recorded before (or without) any query still
// drafts as a write; without a recorded query there is no
// read_body to invent, and the mutation is never drafted
// as the read leg.
func TestDraftGraphQLMutationSnapshotPairing(t *testing.T) {
	checks := Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, gqlMutationBody),
		gqlOwner("POST", gqlEndpoint, gqlQueryBody),
	}, "alice")
	if len(checks) != 2 || checks[0].Kind != "write" || checks[0].ReadBody != gqlQueryBody {
		t.Fatalf("mutation-first pairing = %+v", checks)
	}

	checks = Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, gqlMutationBody),
	}, "alice")
	if len(checks) != 1 {
		t.Fatalf("mutation-only checks = %v, want 1", names(checks))
	}
	c := checks[0]
	if c.Kind != "write" || c.WriteBody != gqlMutationBody || c.ReadURL != gqlEndpoint {
		t.Errorf("mutation-only check = %+v", c)
	}
	if c.ReadBody != "" || c.ReadMethod != "" {
		t.Errorf("mutation-only check invented a read leg: %+v", c)
	}
}

// The snapshot paired with a mutation prefers a recorded
// query whose variables name the same object, even when
// that query exchange deduplicates into an earlier read
// check.
func TestDraftGraphQLSnapshotPrefersSameObject(t *testing.T) {
	q := func(id string) string {
		return `{"query":"query($id: ID!) { document(id: $id) { id body } }","variables":{"id":"` + id + `"}}`
	}
	m := `{"query":"mutation($id: ID!) { deleteDocument(id: $id) { id } }","variables":{"id":"Document:2"}}`
	checks := Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, q("Document:1")),
		gqlOwner("POST", gqlEndpoint, q("Document:2")),
		gqlOwner("POST", gqlEndpoint, m),
	}, "alice")
	if len(checks) != 2 {
		t.Fatalf("checks = %v, want one read + one write", names(checks))
	}
	if checks[0].ReadBody != q("Document:1") {
		t.Errorf("read check body = %s, want first concrete query", checks[0].ReadBody)
	}
	if checks[1].ReadBody != q("Document:2") {
		t.Errorf("write snapshot = %s, want the Document:2 query", checks[1].ReadBody)
	}
}

// GraphQL-over-GET is drafted as a POST read_body
// envelope, with the GraphQL and credential parameters
// stripped from the drafted URL.
func TestDraftGraphQLGetQuery(t *testing.T) {
	u := gqlEndpoint + "?query=query+%7B+me+%7B+id+%7D+%7D&operationName=&access_token=tok-123&view=full"
	checks := Draft([]models.Exchange{gqlOwner("GET", u, "")}, "alice")
	if len(checks) != 1 {
		t.Fatalf("checks = %v, want 1", names(checks))
	}
	c := checks[0]
	if c.Kind != "read" || c.ReadMethod != "POST" {
		t.Errorf("GET query drafted as %+v", c)
	}
	if !stateverify.IsGraphQLQueryBody(c.ReadBody) || !strings.Contains(c.ReadBody, "me") {
		t.Errorf("read_body = %s", c.ReadBody)
	}
	if strings.Contains(c.ReadURL, "query=") || strings.Contains(c.ReadURL, "tok-123") ||
		!strings.Contains(c.ReadURL, "view=full") {
		t.Errorf("read_url = %q, want GraphQL/credential params stripped", c.ReadURL)
	}
}

// Shorthand and fragment-carrying queries draft; the
// same operation recorded twice drafts once.
func TestDraftGraphQLShapesAndDedupe(t *testing.T) {
	checks := Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, `{"query":"{ me { id } }"}`),
		gqlOwner("POST", gqlEndpoint, `{"query":"{ me { id } }"}`),
		gqlOwner("POST", gqlEndpoint, `{"query":"query Doc { document(id: \"1\") { ...F } } fragment F on Document { id body }","operationName":"Doc"}`),
		gqlOwner("POST", gqlEndpoint, gqlMutationBody),
		gqlOwner("POST", gqlEndpoint, gqlMutationBody),
	}, "alice")
	want := []string{"gql-read-me", "gql-read-document", "gql-write-delete-document"}
	if got := names(checks); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("names = %v, want %v", got, want)
	}
}

// Anything that is not exactly one query or one mutation
// operation is never drafted — in particular never as a
// read leg — and a refused GraphQL exchange does not
// fall back to REST write checks on its URL.
func TestDraftGraphQLRefusals(t *testing.T) {
	for label, ex := range map[string]models.Exchange{
		"subscription":      gqlOwner("POST", gqlEndpoint, `{"query":"subscription { documentChanged { id } }"}`),
		"batch":             gqlOwner("POST", gqlEndpoint, `[{"query":"query { me { id } }"},{"query":"mutation { deleteDocument(id: \"1\") { id } }"}]`),
		"mixed document":    gqlOwner("POST", gqlEndpoint, `{"query":"query Q { me { id } } mutation M { deleteDocument(id: \"1\") { id } }","operationName":"Q"}`),
		"two queries":       gqlOwner("POST", gqlEndpoint, `{"query":"query A { me { id } } query B { me { id } }","operationName":"A"}`),
		"operationName off": gqlOwner("POST", gqlEndpoint, `{"query":"query A { me { id } }","operationName":"B"}`),
		"persisted only":    gqlOwner("POST", gqlEndpoint, `{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`),
		"login mutation":    gqlOwner("POST", gqlEndpoint, `{"query":"mutation($u: String!, $p: String!) { login(username: $u, password: $p) { token } }","variables":{"u":"alice","p":"s3cr3t"}}`),
		"sensitive vars":    gqlOwner("POST", gqlEndpoint, `{"query":"query($t: String!) { me { id } }","variables":{"accessToken":"tok-123"}}`),
		"marker in body":    gqlOwner("POST", gqlEndpoint, `{"query":"mutation { updateDocument(id: \"1\", body: \"{{marker}}\") { id } }"}`),
		"introspection":     gqlOwner("POST", gqlEndpoint, `{"query":"query { __schema { types { name } } }"}`),
		"duplicate keys":    gqlOwner("POST", gqlEndpoint, `{"query":"query { me { id } }","query":"mutation { deleteDocument(id: \"1\") { id } }"}`),
		"case-variant key":  gqlOwner("POST", gqlEndpoint, `{"Query":"query { me { id } }"}`),
		"trailing JSON":     gqlOwner("POST", gqlEndpoint, `{"query":"query { me { id } }"} {"query":"mutation { x { id } }"}`),
		"auth path":         gqlOwner("POST", "https://lab.example/auth/graphql", gqlQueryBody),
		"non-owner":         {IdentityLabel: "bob", Method: "POST", URL: gqlEndpoint, RequestBody: gqlQueryBody},
		"batch object URL":  gqlOwner("POST", "https://lab.example/api/notes/42", `[{"query":"mutation { deleteDocument(id: \"1\") { id } }"}]`),
	} {
		if checks := Draft([]models.Exchange{ex}, "alice"); len(checks) != 0 {
			t.Errorf("%s: got %v, want no checks", label, names(checks))
		}
	}
}

// A GraphQL exchange on an object-like URL drafts only
// the GraphQL check, not REST PUT/PATCH/DELETE checks;
// ordinary REST exchanges in the same recording are
// unaffected and order is preserved.
func TestDraftGraphQLMixedWithREST(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes/42"),
		gqlOwner("POST", "https://lab.example/api/notes/42", gqlMutationBody),
		gqlOwner("POST", gqlEndpoint, gqlQueryBody),
	}, "alice")
	want := []string{
		"read-notes-{id}", "put-notes-{id}", "patch-notes-{id}", "delete-notes-{id}",
		"gql-write-delete-document", "gql-read-document",
	}
	if got := names(checks); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("names = %v, want %v", got, want)
	}
	// The mutation's snapshot comes from the query on a
	// different endpoint only if no same-endpoint query
	// exists — here none does, so no read_body is paired
	// across endpoints.
	if checks[4].ReadBody != "" {
		t.Errorf("cross-endpoint snapshot paired: %s", checks[4].ReadBody)
	}
}

func TestDraftGraphQLJSONTags(t *testing.T) {
	checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, gqlQueryBody)}, "alice")
	raw, err := json.Marshal(checks[0])
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["read_method"] != "POST" || fields["read_body"] != gqlQueryBody {
		t.Errorf("marshalled check = %s", raw)
	}
}

// A mutation riding a GET URL is still drafted as a POST
// write, never as a read; two carriers at once, a real
// second operation after a comment, inline credential
// arguments and duplicate variable keys are refused,
// while "mutation" inside a string literal or comment
// does not false-refuse a query.
func TestDraftGraphQLCarrierEdges(t *testing.T) {
	u := gqlEndpoint + "?query=mutation+%7B+deleteDocument%28id%3A+%221%22%29+%7B+id+%7D+%7D"
	checks := Draft([]models.Exchange{gqlOwner("GET", u, "")}, "alice")
	if len(checks) != 1 || checks[0].Kind != "write" || checks[0].WriteMethod != "POST" ||
		!strings.Contains(checks[0].WriteBody, "deleteDocument") || checks[0].ReadBody != "" {
		t.Fatalf("GET mutation drafted as %+v", checks)
	}
	for label, ex := range map[string]models.Exchange{
		"body and URL carriers": gqlOwner("POST", gqlEndpoint+"?query=query+%7B+me+%7B+id+%7D+%7D", gqlMutationBody),
		"op after comment":      gqlOwner("POST", gqlEndpoint, `{"query":"query { me { id } } # note\nmutation { deleteDocument(id: \"1\") { id } }"}`),
		"inline password arg":   gqlOwner("POST", gqlEndpoint, `{"query":"mutation { login(username: \"alice\", password: \"s3cr3t\") { token } }"}`),
		"duplicate var keys":    gqlOwner("POST", gqlEndpoint, `{"query":"query($id: ID!) { document(id: $id) { id } }","variables":{"id":"Document:1","id":"Document:2"}}`),
		"apiKey variable":       gqlOwner("POST", gqlEndpoint, `{"query":"query($k: String!) { document(id: $k) { id } }","variables":{"apiKey":"k-123"}}`),
	} {
		if got := Draft([]models.Exchange{ex}, "alice"); len(got) != 0 {
			t.Errorf("%s: got %v, want no checks", label, names(got))
		}
	}
	for label, body := range map[string]string{
		"mutation in literal": `{"query":"query { search(text: \"mutation { deleteDocument }\") { id } }"}`,
		"mutation in comment": `{"query":"query { me { id } } # mutation { deleteDocument }"}`,
		"key global-id var":   `{"query":"query($key: ID!) { node(id: $key) { id } }","variables":{"key":"Document:1"}}`,
		"aliased root":        `{"query":"query { doc: document(id: \"1\") { id } }"}`,
	} {
		got := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice")
		if len(got) != 1 || got[0].Kind != "read" || got[0].ReadMethod != "POST" {
			t.Errorf("%s: got %+v, want one POST read check", label, got)
		}
	}
	if got := Draft([]models.Exchange{
		gqlOwner("POST", gqlEndpoint, `{"query":"query { doc: document(id: \"1\") { id } }"}`),
	}, "alice"); len(got) != 1 || got[0].Name != "gql-read-document" {
		t.Errorf("aliased root name = %v, want gql-read-document", names(got))
	}
}

// The rebuilt envelope drops extensions and unknown keys
// (no recorded credential rides along), string-encoded
// variables are normalised to an object, and a REST
// search body with a plain "query" field still drafts
// as REST.
func TestDraftGraphQLEnvelopeHygiene(t *testing.T) {
	body := `{"query":"query($id: ID!) { document(id: $id) { id } }","variables":"{\"id\":\"Document:1\"}","extensions":{"persistedQuery":{"sha256Hash":"abc"}},"auth":"Bearer tok-123"}`
	checks := Draft([]models.Exchange{gqlOwner("POST", gqlEndpoint, body)}, "alice")
	if len(checks) != 1 {
		t.Fatalf("checks = %v, want 1", names(checks))
	}
	for _, leak := range []string{"tok-123", "persistedQuery", "extensions", "auth"} {
		if strings.Contains(checks[0].ReadBody, leak) {
			t.Errorf("read_body %s leaks %q", checks[0].ReadBody, leak)
		}
	}
	if !strings.Contains(checks[0].ReadBody, `"variables":{"id":"Document:1"}`) {
		t.Errorf("string variables not normalised: %s", checks[0].ReadBody)
	}
	rest := Draft([]models.Exchange{
		gqlOwner("POST", "https://lab.example/api/notes/42", `{"query":"hello world"}`),
	}, "alice")
	if len(rest) != 4 || rest[0].Name != "read-notes-{id}" {
		t.Errorf("REST search body drafted as %v, want the REST set", names(rest))
	}
}
