package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// 2026-12-29 lane W (second pass): the redirect policy checked
// scope and stripped auth cross-host, but never judged the hop
// target's shape at all — an in-scope seed answering 302 to
// /notes/1/delete (or a _method tunnel / GraphQL mutation
// carrier) was followed as this identity, so the plain-GET
// crawl and the massassign re-read executed the write the seed
// gate had just refused to visit directly. A redirect hop is
// server-chosen, never operator-ordered, so a write-shaped
// target is recorded as the 3xx, not followed.
func TestLaneW20261229WriteShapedRedirectNotFollowed(t *testing.T) {
	var targetHits atomic.Int64
	mux := http.NewServeMux()
	for _, route := range []struct{ from, to string }{
		{"/to-delete", "/api/notes/1/delete"},
		{"/to-tunnel", "/api/notes/1?_method=DELETE"},
		{"/to-graphql", "/graphql?query=mutation%7BdeleteNote%7D"},
		{"/to-double", "/api/notes/1/%2564elete"},
		{"/to-benign", "/api/notes/1"},
	} {
		route := route
		mux.HandleFunc(route.from, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, route.to, http.StatusFound)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		fmt.Fprint(w, `{"ok":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	// The write-shape predicate crawl/massassign install.
	rec.SetRedirectGuard(func(target string) bool {
		if replay.DestructiveActionShape(target) ||
			replay.GraphQLCarrierUnsafe(target, "") {
			return true
		}
		v := replay.MethodTunnelVerb(target, "")
		return v != "" && !replay.NonDestructive(v)
	})
	for _, from := range []string{"/to-delete", "/to-tunnel", "/to-graphql", "/to-double"} {
		ex, err := rec.Request("GET", srv.URL+from, nil, "")
		if err != nil {
			t.Fatalf("%s: %v", from, err)
		}
		if ex.Status != http.StatusFound {
			t.Errorf("%s: status = %d, want unfollowed 302", from, ex.Status)
		}
	}
	// A POST the operator ordered still must not be bounced
	// by the server into a destructive GET.
	if ex, err := rec.Request("POST", srv.URL+"/to-delete", nil, `{"name":"a"}`); err != nil ||
		ex.Status != http.StatusFound {
		t.Errorf("POST bounce: status=%d err=%v, want unfollowed 302", ex.Status, err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("write-shaped redirect targets received %d requests, want 0", targetHits.Load())
	}
	// Positive controls: a benign redirect is still followed,
	// and a destructive path the operator orders directly is
	// still sent (that write is their explicit instruction).
	if ex, err := rec.Request("GET", srv.URL+"/to-benign", nil, ""); err != nil ||
		ex.Status != http.StatusOK {
		t.Errorf("benign redirect: status=%d err=%v, want followed 200", ex.Status, err)
	}
	if ex, err := rec.Request("DELETE", srv.URL+"/api/notes/1/delete", nil, ""); err != nil ||
		ex.Status != http.StatusOK {
		t.Errorf("direct operator DELETE: status=%d err=%v, want sent 200", ex.Status, err)
	}
	if targetHits.Load() != 2 {
		t.Fatalf("controls sent %d target requests, want 2", targetHits.Load())
	}
}
