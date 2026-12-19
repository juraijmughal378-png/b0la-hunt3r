package stateverify

// Adversarial review tests, 2026-12-19. Each asserts the
// behaviour the snapshot gate's own safety contract
// promises; failures are bugs to fix in source, not here.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Duplicate / case-variant envelope keys: Go's decoder
// matches struct fields case-insensitively and keeps the
// LAST value, while a GraphQL-over-HTTP server looks up
// the exact key "query". A body whose exact "query" is a
// mutation but whose later "Query" is a query therefore
// passes this gate and executes the mutation as the
// owner during the snapshot leg. A strict gate must
// refuse duplicate keys outright.
func TestReviewGateRefusesDuplicateEnvelopeKeys(t *testing.T) {
	for _, body := range []string{
		// Exact key (what the server executes) is the
		// mutation; case-variant later key fools Go.
		`{"query":"mutation { deleteDocument { id } }","Query":"query { node { id } }"}`,
		// Exact duplicate: first-wins JSON parsers
		// execute the mutation, Go keeps the query.
		`{"query":"mutation { deleteDocument { id } }","query":"query { node { id } }"}`,
		// Same trick on operationName with a mutation
		// present is already refused; keep as control.
		`{"query":"query A { node { id } } mutation B { deleteDocument { id } }","operationName":"B","OperationName":"A"}`,
	} {
		if isGraphQLQueryBody(body) {
			t.Errorf("accepted duplicate-key envelope: %s", body)
		}
	}
}

// GraphQL line terminators are LF, CR and CRLF. A comment
// ends at a bare CR on a spec server, but the stripper
// only stops at LF, so a mutation after "# note\r" is
// blanked for the gate and live for the server. The
// gate's stated threat model (a server that ignores
// operationName must not run the mutation) is defeated.
func TestReviewGateRefusesCRTerminatedCommentSmuggle(t *testing.T) {
	body := "{\"query\":\"query GetDoc { node { id } } # note\\rmutation { deleteDocument { id } }\",\"operationName\":\"GetDoc\"}"
	if isGraphQLQueryBody(body) {
		t.Errorf("accepted CR-comment-smuggled mutation: %s", body)
	}
}

// The snapshot gate only inspects POST bodies. A GET (or
// empty-method, which replay defaults to GET) snapshot
// leg carrying a mutation — in the standard GraphQL
// ?query= URL parameter or in a JSON body the replay
// engine happily sends with GET — is never checked, and
// is replayed as the OWNER before the write under test.
// Same for a POST whose body is a query but whose URL
// carries ?query=mutation for servers that prefer the
// URL parameter. All must be refused before any traffic.
func TestReviewSnapshotMutationLegsRefusedBeforeTraffic(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"node":{"body":"` + marker + `"}}}`))
	}))
	defer srv.Close()

	mutation := "mutation { deleteDocument(id: 1) { id } }"
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer aaa"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bbb"}}
	reads := map[string]models.Exchange{
		"GET url mutation": {
			Method: "GET",
			URL:    srv.URL + "/graphql?query=" + url.QueryEscape(mutation),
		},
		"GET body mutation": {
			Method:      "GET",
			URL:         srv.URL + "/graphql",
			RequestBody: `{"query":"` + mutation + `"}`,
		},
		"empty method body mutation": {
			Method:      "",
			URL:         srv.URL + "/graphql",
			RequestBody: `{"query":"` + mutation + `"}`,
		},
		"POST query body, url mutation": {
			Method:      "POST",
			URL:         srv.URL + "/graphql?query=" + url.QueryEscape(mutation),
			RequestBody: `{"query":"query { node { id } }"}`,
		},
	}
	for name, read := range reads {
		hits.Store(0)
		_, err := Run(context.Background(), Input{
			Engine: replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1}),
			Owner:  alice, As: bob, Marker: marker,
			Read:  read,
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/graphql"},
		})
		if err == nil {
			t.Errorf("%s: snapshot mutation leg was not refused", name)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("%s: %d request(s) reached the server before refusal; want 0", name, n)
		}
	}
}
