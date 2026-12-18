package stateverify

// Delete-hardening orchestration (2026-12-18): a
// soft-deleted baseline must stop the run before any
// write is sent; a GraphQL data-null post-state is a
// verified-gone cleanup; an owner 401 post-state is
// inconclusive, never a delete finding.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestPreSoftDeletedSendsNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker +
			`","deleted_at":"2026-12-17T10:00:00Z"}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if deletes.Load() != 0 {
		t.Fatalf("write sent against soft-deleted baseline: %d deletes", deletes.Load())
	}
	if res.Decision.Verdict != oracle.Inconclusive || !res.CleanupVerified {
		t.Fatalf("got %+v cleanup=%v", res.Decision, res.CleanupVerified)
	}
}

func TestGraphQLNullPostStateCleanupVerified(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var deleted atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			deleted.Store(true)
			_, _ = w.Write([]byte(`{"data":{"deleteDocument":{"id":"1"}}}`))
			return
		}
		if deleted.Load() {
			_, _ = w.Write([]byte(`{"data":{"node":null}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"node":{"id":"1","body":"` + marker + `"}}}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read: models.Exchange{Method: "GET", URL: srv.URL + "/graphql"},
		Write: models.Exchange{Method: "POST", URL: srv.URL + "/graphql",
			RequestBody: `{"query":"mutation{deleteDocument(id:1){id}}"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed ||
		res.Decision.Class != oracle.ClassObjectDelete {
		t.Fatalf("got %+v", res.Decision)
	}
	if !res.CleanupVerified || !strings.Contains(res.CleanupDetail, "nothing left") {
		t.Fatalf("cleanup: %v %s", res.CleanupVerified, res.CleanupDetail)
	}
}

func TestOwner401PostStateInconclusive(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if reads.Add(1) > 2 { // pre + stability ok, post = expired session
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token expired"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("owner 401 post-state: got %+v, want INCONCLUSIVE", res.Decision)
	}
}

func TestSettlePollingFlappingInconclusive(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		n := reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 3 { // first post read: gone (replica), then back
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker, PostReads: 3,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("flapping post-state: %+v", res.Decision)
	}
}

func TestRestoreMarkerPresentButAlteredCleanupFails(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int32 // 0 pre, 1 deleted, 2 restored-but-trashed
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodDelete:
			phase.Store(1)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPut: // restore
			phase.Store(2)
			_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
		default:
			switch phase.Load() {
			case 1:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
			case 2:
				_, _ = w.Write([]byte(`{"id":"1","body":"` + marker +
					`","deleted_at":"2026-12-18T10:00:00Z"}`))
			default:
				_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
			}
		}
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/1",
		RequestBody: `{"body":"` + marker + `"}`}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write:   models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
		Restore: &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CleanupVerified {
		t.Fatalf("trashed restore counted clean: %s", res.CleanupDetail)
	}
	if !strings.Contains(res.CleanupDetail, "CLEANUP FAILED") {
		t.Fatalf("cleanup detail: %s", res.CleanupDetail)
	}
}

func TestWriteTargetBindingRefusesOtherObject(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-lab-credential-1"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-lab-credential-2"}}
	_, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/2"},
	})
	if err == nil {
		t.Fatal("unbound write target accepted")
	}
	if writes.Load() != 0 {
		t.Fatalf("write sent to other object: %d", writes.Load())
	}
}

func TestSameObjectTargetBoundaries(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:3000/api/Addresss/7", "http://127.0.0.1:3000/api/Addresss/7/", true},
		{"http://127.0.0.1:3000/api/Addresss/7", "http://127.0.0.1:3000/api/Addresss/7/restore", true},
		{"http://127.0.0.1:3000/api/Addresss/7", "http://127.0.0.1:3000/api/Addresss/70", false},
		{"http://127.0.0.1:3000/api/Addresss/7", "https://127.0.0.1:3000/api/Addresss/7", false},
		{"http://127.0.0.1:3000/api/Addresss/7", "http://127.0.0.1:4000/api/Addresss/7", false},
		{"not a url", "http://127.0.0.1:3000/x", false},
	}
	for _, c := range cases {
		if got := sameObjectTarget(c.a, c.b); got != c.want {
			t.Fatalf("sameObjectTarget(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"variables":{"id":"g1"}}`}) != true {
		t.Fatal("graphql body naming object refused")
	}
	if bodyAddressesObject("http://h/notes/g1", models.Exchange{
		URL: "http://other/graphql", RequestBody: `{"id":"g1"}`}) {
		t.Fatal("cross-host graphql body accepted")
	}
	if bodyAddressesObject("http://h/notes/1", models.Exchange{
		URL: "http://h/graphql", RequestBody: `{"id":"1"}`}) {
		t.Fatal("single-char id accepted as binding")
	}
}
