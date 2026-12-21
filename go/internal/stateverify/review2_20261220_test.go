package stateverify

// Reviewer second pass, 2026-12-20 (wave27 BR). Each test
// asserts the safety contract the package already claims:
// snapshot legs are reads, write targets are bound to the
// canary object, identities are distinct, and cleanup is
// only "verified" when the final state is actually known.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// A snapshot GET carrying a method-override tunnel
// (_method=DELETE in the query, or an override header the
// replay engine carries over) is a destructive owner leg
// on frameworks honouring override — the allow-writes
// engine does not gate tunnels, so Run must refuse before
// any traffic, exactly like a GraphQL mutation snapshot.
func TestReview2SnapshotMethodOverrideRefusedBeforeTraffic(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"note-1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	reads := map[string]models.Exchange{
		"query _method":        {Method: "GET", URL: srv.URL + "/notes/note-1?_method=DELETE"},
		"semicolon _method":    {Method: "GET", URL: srv.URL + "/notes/note-1?x=1;_method=DELETE"},
		"encoded _method":      {Method: "GET", URL: srv.URL + "/notes/note-1?%5fmethod=delete"},
		"POST query _method":   {Method: "POST", URL: srv.URL + "/notes/note-1?_method=PUT", RequestBody: `{"query":"query { node { id } }"}`},
		"override header":      {Method: "GET", URL: srv.URL + "/notes/note-1", RequestHeaders: []models.HeaderRecord{{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"}}},
		"override header alt":  {Method: "GET", URL: srv.URL + "/notes/note-1", RequestHeaders: []models.HeaderRecord{{Name: "x-method-override", Present: true, Value: "DELETE"}}},
		"persisted query body": {Method: "POST", URL: srv.URL + "/graphql", RequestBody: `{"query":"query { node { id } }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`},
		"doc_id body":          {Method: "POST", URL: srv.URL + "/graphql", RequestBody: `{"query":"query { node { id } }","doc_id":"12345"}`},
		"doc_id url":           {Method: "GET", URL: srv.URL + "/graphql?doc_id=12345"},
		"semicolon query":      {Method: "GET", URL: srv.URL + "/graphql?x=1;query=" + url.QueryEscape("mutation { deleteDocument { id } }")},
		"case variant query":   {Method: "GET", URL: srv.URL + "/graphql?Query=" + url.QueryEscape("mutation { deleteDocument { id } }")},
	}
	for name, read := range reads {
		hits.Store(0)
		// Bind the write to the read path so only the
		// snapshot-carrier gate can refuse the run.
		ru, _ := url.Parse(read.URL)
		_, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  read,
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + ru.Path},
		})
		if err == nil {
			t.Errorf("%s: destructive snapshot carrier was not refused", name)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("%s: %d request(s) reached the server before refusal; want 0", name, n)
		}
	}
}

// Target binding must survive path normalisation: a write
// URL that traverses out of the canary path, a root read
// that "binds" every path on the host, and a GraphQL body
// that merely contains the object id as a substring of a
// longer id are not bound to the canary object.
func TestReview2TargetBindingTraversalAndSubstring(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"http://h/notes/note-1", "http://h/notes/note-1/../note-2"},
		{"http://h/notes", "http://h/notes/../admin"},
		{"http://h/notes/note-1", "http://h/notes/note-1/%2e%2e/note-2"},
		{"http://h/notes/note-1", `http://h/notes/note-1/..\note-2`},
		{"http://h/", "http://h/admin"},
		{"http://h", "http://h/admin"},
		{"http://h/notes/note-1", "http://h/./notes/note-1"},
	} {
		if sameObjectTarget(c.a, c.b) {
			t.Errorf("sameObjectTarget(%q,%q)=true, want false", c.a, c.b)
		}
	}
	// Controls: legitimate parent/child binding still holds.
	if !sameObjectTarget("http://h/notes/note-1", "http://h/notes/note-1/trash") {
		t.Error("legitimate child path refused")
	}
	// GraphQL body binding: id as substring of a longer id,
	// cross-scheme, and a traversing write URL must refuse;
	// a delimited id must still bind.
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"variables":{"id":"g12"}}`}) {
		t.Error("substring id g1 inside g12 accepted as binding")
	}
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "https://h/graphql", RequestBody: `{"variables":{"id":"g1"}}`}) {
		t.Error("cross-scheme graphql body accepted")
	}
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql/../admin", RequestBody: `{"variables":{"id":"g1"}}`}) {
		t.Error("traversing graphql write URL accepted")
	}
	if !bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"query":"mutation { deleteDocument(id: \"g1\") { id } }"}`}) {
		t.Error("delimited graphql id refused")
	}
}

// Labels differing only by case are the same identity in
// the oracle; Run must refuse them before sending a write,
// not judge after. Same for the same credential spelled
// with a tab after Bearer.
func TestReview2CaseVariantLabelsAndBearerTabRefused(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	bob.Label = "Alice"
	if _, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
	}); err == nil || !strings.Contains(err.Error(), "distinct named identities") {
		t.Fatalf("case-variant identity labels not refused pre-traffic: err=%v", err)
	}
	srv2, marker2, alice2, bob2 := setup(t, true)
	bob2.AuthHeaders = map[string]string{
		"Authorization": strings.Replace(alice2.AuthHeaders["Authorization"], "Bearer ", "Bearer\t", 1),
	}
	if _, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice2, As: bob2, Marker: marker2,
		Read:  models.Exchange{Method: "GET", URL: srv2.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv2.URL + "/notes/note-1"},
	}); err == nil {
		t.Fatal("same credential with Bearer-tab spelling accepted")
	}
}

// A settle read that fails in transport leaves the final
// state unknown: cleanup must not read "verified / object
// unchanged" off the last good post-state, and a supplied
// restore must be attempted.
func TestReview2SettleTransportFailureCleanupHonest(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var gets atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			// pre, stability, post succeed; the settle
			// read (4th) and any later read hang up.
			if gets.Add(1) >= 4 {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, herr := hj.Hijack()
					if herr == nil {
						_ = conn.Close()
						return
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "note-1", "body": "secret " + marker})
		case http.MethodDelete:
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":"forbidden"}`)
		}
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:      models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:     models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1"},
		PostReads: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("verdict=%s, want INCONCLUSIVE (%s)", res.Decision.Verdict, res.Decision.Reason)
	}
	if res.CleanupVerified {
		t.Fatalf("cleanup claimed verified although the settle read failed: %s", res.CleanupDetail)
	}
}

// GraphQL gate definition scan: operation/fragment names
// are not definitions, a fragment may precede the query,
// a second (anonymous) operation is still a second
// operation, SDL definitions are not queries, and a
// U+2028 inside a comment must not hide a mutation from
// the gate while ending the comment for the server.
func TestReview2GraphQLDefinitionScan(t *testing.T) {
	accepts := []string{
		`{"query":"fragment F on Document { id } query { node { ...F } }"}`,
		`{"query":"query mutation { node { id } }","operationName":"mutation"}`,
		`{"query":"query { node { ...mutation } } fragment mutation on Document { id }"}`,
		`{"query":"query Q($x: Filter = {tags: [\"a\"]}) { node { id } }","operationName":"Q"}`,
	}
	for _, body := range accepts {
		if !IsGraphQLQueryBody(body) {
			t.Errorf("refused valid query: %s", body)
		}
	}
	refuses := []string{
		`{"query":"query { node { id } } { viewer { id } }"}`,
		`{"query":"schema { query: RootQuery }"}`,
		`{"query":"type Document { id: ID }"}`,
		"{\"query\":\"query { node { id } } # note\u2028mutation { deleteDocument { id } }\"}",
		`{"query":"query { node { id } }","extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`,
	}
	for _, body := range refuses {
		if IsGraphQLQueryBody(body) {
			t.Errorf("accepted dangerous body: %s", body)
		}
	}
}
