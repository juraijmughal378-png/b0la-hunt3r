package stateverify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Adversarial lane 2026-12-28 regressions.

// A markerless object that is already soft-deleted in the
// owner pre-state must refuse before any DELETE traffic
// (mirrors Run's soft-deleted pre-state gate): the row
// vanishing after B's delete would otherwise manufacture a
// confirmation for an object deleted before B acted. And a
// DELETE that soft-deletes (row survives with deleted_at
// set) is a confirmed delete, not enforcement.
func TestReview20261228MarkerlessSoftDelete(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}

	newServer := func(preDeleted bool) (*httptest.Server, *int) {
		var mu sync.Mutex
		deletes := 0
		deleted := preDeleted
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodDelete {
				deletes++
				deleted = true
				fmt.Fprint(w, `{"status":"success"}`)
				return
			}
			obj := `{"BasketItem":{"id":12,"BasketId":14,"quantity":1}}`
			if deleted {
				obj = `{"BasketItem":{"id":12,"BasketId":14,"quantity":1,"deleted_at":"2026-12-28T10:00:00Z"}}`
			}
			fmt.Fprintf(w, `{"items":[%s,{"BasketItem":{"id":99,"BasketId":14,"quantity":1}}]}`, obj)
		}))
		t.Cleanup(srv.Close)
		return srv, &deletes
	}
	run := func(srv *httptest.Server) (MarkerlessResult, error) {
		return RunMarkerlessDelete(context.Background(), MarkerlessInput{
			Engine: engine(), Owner: alice, As: bob,
			Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
			WriteURL:     srv.URL + "/api/BasketItems/12",
			ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
			ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
		})
	}

	// Already soft-deleted: refuse, send no DELETE.
	srv, deletes := newServer(true)
	if _, err := run(srv); err == nil {
		t.Fatal("already-soft-deleted markerless pre-state accepted")
	}
	if *deletes != 0 {
		t.Fatalf("DELETE sent against soft-deleted pre-state: %d", *deletes)
	}

	// Soft delete by B: confirmed, cleanup verified.
	srv, deletes = newServer(false)
	res, err := run(srv)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.CleanupVerified {
		t.Fatalf("soft delete by B must confirm with cleanup verified: %+v", res)
	}
	if *deletes != 1 {
		t.Fatalf("deletes=%d, want exactly the write under test", *deletes)
	}
	if !strings.Contains(res.Decision.Reason, "DELETE") {
		t.Fatalf("unexpected reason: %q", res.Decision.Reason)
	}
}

// sameSnapshot claims full snapshot equality for the
// stability/settle/cleanup-pair checks; it omitted
// SystematicRefusal, the field added 2026-12-26.
func TestReview20261228SameSnapshotSystematicRefusal(t *testing.T) {
	a := oracle.Snapshot{Exists: true, Status: 200, ContentHash: "x"}
	b := a
	b.SystematicRefusal = true
	if sameSnapshot(a, b) {
		t.Fatal("sameSnapshot ignores SystematicRefusal")
	}
	if !sameSnapshot(a, a) {
		t.Fatal("identical snapshots must compare equal")
	}
}
