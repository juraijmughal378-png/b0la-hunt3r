package stateverify

// Reviewer wave 2A (2026-12-22): false-CONFIRMED audit of
// target binding, shared-credential detection and the
// markerless orchestration. Each test names a path that
// previously sent (or would judge) an unbound write.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Target binding is directional and query-aware: a write
// to the parent collection, to an item under a collection
// read, or to the same path with a different query (the
// query may carry the object id) is not bound to the
// canary object the read proved. Encoded slashes are not
// segment separators the binder may trust.
func TestWave2aTargetBindingDirectionQueryEncoding(t *testing.T) {
	unbound := [][2]string{
		{"http://h/notes/note-1", "http://h/notes"},              // parent collection write
		{"http://h/notes", "http://h/notes/note-999"},            // item under collection read
		{"http://h/notes?id=note-1", "http://h/notes?id=note-2"}, // query carries the id
		{"http://h/notes/note-1", "http://h/notes/note-1?id=note-2"},
		{"http://h/notes/note-1?fields=all", "http://h/notes/note-1"},
		{"http://h/notes/note-1", "http://h/notes/note-1%2Ftrash"},
		{"http://h/notes/note-1%2Ftrash", "http://h/notes/note-1%2Ftrash"},
		{"http://h/users/alice", "http://h/users/alice/delete"}, // pure-alpha last segment: child unbound
	}
	for _, c := range unbound {
		if sameObjectTarget(c[0], c[1]) {
			t.Errorf("sameObjectTarget(%q,%q)=true, want false", c[0], c[1])
		}
	}
	bound := [][2]string{
		{"http://h/notes/note-1", "http://h/notes/note-1"},
		{"http://h/notes/note-1", "http://h/notes/note-1/trash"},
		{"http://h/api/Addresss/7", "http://h/api/Addresss/7/restore"},
		{"http://h/notes?id=note-1", "http://h/notes?id=note-1"},
		{"http://h/users/alice", "http://h/users/alice"},
	}
	for _, c := range bound {
		if !sameObjectTarget(c[0], c[1]) {
			t.Errorf("sameObjectTarget(%q,%q)=false, want true", c[0], c[1])
		}
	}
	// GraphQL body binding: a generic collection segment is
	// not an object id, and a query carrier on either leg
	// can name a different operation/object than the body.
	if bodyAddressesObject("http://h/notes", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"variables":{"id":"notes"}}`}) {
		t.Error("collection segment 'notes' accepted as object id binding")
	}
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql?query=mutation", RequestBody: `{"variables":{"id":"g1"}}`}) {
		t.Error("query-carrier GraphQL write accepted as body-bound")
	}
	if bodyAddressesObject("http://h/notes/g1?id=g2", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"variables":{"id":"g1"}}`}) {
		t.Error("query-carrier read accepted as body-bound")
	}
	if !bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"variables":{"id":"g1"}}`}) {
		t.Error("delimited GraphQL id binding refused")
	}
}

// End to end: a collection read must not authorise a
// DELETE of an arbitrary item beneath it, however the
// marker sits in the collection body. No write traffic.
func TestWave2aCollectionReadDoesNotBindItemDelete(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"items":[{"id":"note-1","body":%q}]}`, c.Marker)
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	_, err = Run(context.Background(), Input{
		Engine: replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1}),
		Owner:  alice, As: bob, Marker: c.Marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-999"},
	})
	if err == nil {
		t.Fatal("collection read bound an arbitrary item delete")
	}
	if writes.Load() != 0 {
		t.Fatalf("write sent to unbound item: %d", writes.Load())
	}
}

// Shared-credential detection must see through cookie
// pair spellings, identity headers and encoding/scheme
// variants of the same credential.
func TestWave2aSharedCredentialSpellings(t *testing.T) {
	cases := []struct {
		name string
		a, b models.Identity
	}{
		{"cookie pair among others",
			models.Identity{Label: "alice", Cookies: map[string]string{"session": "abc123"}},
			models.Identity{Label: "bob", Cookies: map[string]string{"Cookie": "theme=dark; session=abc123"}}},
		{"cookie header vs cookie map",
			models.Identity{Label: "alice", AuthHeaders: map[string]string{"Cookie": "session=abc123; theme=dark"}},
			models.Identity{Label: "bob", Cookies: map[string]string{"session": "abc123"}}},
		{"identity header",
			models.Identity{Label: "alice", AuthHeaders: map[string]string{"X-User-Id": "alice-42"}},
			models.Identity{Label: "bob", AuthHeaders: map[string]string{"X-User-Id": "alice-42"}}},
		{"percent-encoded token",
			models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer abc-def-123"}},
			models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer abc%2Ddef%2D123"}}},
		{"basic vs bare",
			models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Basic " + "dXNl" + "cjpw" + "YXNz"}},
			models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "dXNl" + "cjpw" + "YXNz"}}},
	}
	for _, tc := range cases {
		if !sharedCredential(tc.a, tc.b) {
			t.Errorf("%s: shared credential not detected", tc.name)
		}
	}
	// Control: genuinely different credentials stay distinct,
	// including a shared tenant header (same tenant, two users).
	a := models.Identity{Label: "alice", AuthHeaders: map[string]string{
		"Authorization": "Bearer alice", "X-Tenant-Id": "tenant-1"}}
	b := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"Authorization": "Bearer bob", "X-Tenant-Id": "tenant-1"}}
	if sharedCredential(a, b) {
		t.Error("different credentials with shared tenant flagged as shared")
	}
}

// Markerless orchestration: a query carrier on the DELETE
// URL can name a different object than the path segment
// that binds the token; recorded auth on the read leg is
// refused like every other leg; and a post-state that
// flaps on an immediate re-read is inconclusive, not a
// confirmed delete.
func TestWave2aMarkerlessOrchestrationHardening(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	srv := basketServer(false)
	defer srv.Close()
	base := MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/12?id=99",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	}
	if _, err := RunMarkerlessDelete(context.Background(), base); err == nil {
		t.Error("query-carrier markerless DELETE accepted")
	}
	base.WriteURL = srv.URL + "/api/BasketItems/12"
	base.Read.RequestHeaders = []models.HeaderRecord{
		{Name: "Authorization", Value: "Bearer alice", Present: true},
	}
	if _, err := RunMarkerlessDelete(context.Background(), base); err == nil {
		t.Error("recorded auth header on markerless read leg accepted")
	}

	// Flapping post-state: object gone on the post read,
	// back on the immediate re-read (resurrection /
	// pagination flap). Must not confirm.
	var reads atomic.Int32
	flap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			fmt.Fprint(w, `{"status":"success"}`)
			return
		}
		n := reads.Add(1)
		// Reads 1-2: pre + stability (both present).
		// Read 3: post (gone). Read 4+: present again.
		if n == 3 {
			fmt.Fprint(w, `{"items":[{"BasketItem":{"id":99,"BasketId":14}}]}`)
			return
		}
		fmt.Fprint(w, `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":99,"BasketId":14}}]}`)
	}))
	defer flap.Close()
	res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: flap.URL + "/api/Baskets/14"},
		WriteURL:     flap.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("flapping markerless post-state confirmed: %+v", res.Decision)
	}
	if !strings.Contains(res.Decision.Reason, "flap") &&
		res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("flapping post-state verdict=%s reason=%q", res.Decision.Verdict, res.Decision.Reason)
	}
}
