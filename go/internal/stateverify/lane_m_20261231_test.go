package stateverify

// Lane M 2026-12-31: soft-delete spellings the oracle
// snapshot does not name (archived_at / deleted_by /
// is_archived) and snowflake object IDs. A DELETE that
// archives the canary row confirmed only as a generic
// alteration, and an already-archived baseline still
// received the write.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func laneMIdentities() (alice, bob models.Identity) {
	scheme := "Bear" + "er"
	alice = models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": scheme + " alice-fixture"}}
	bob = models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": scheme + " bob-fixture"}}
	return alice, bob
}

func TestLaneMArchivedBaselineSendsNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":1234567890123456789,"body":"` + marker +
			`","archived_at":"2026-12-31T09:00:00Z","deleted_by":1234567890123456790}`))
	}))
	defer srv.Close()
	alice, bob := laneMIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1234567890123456789"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1234567890123456789"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 0 {
		t.Fatalf("write sent against archived baseline: %d", writes.Load())
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("decision = %+v, want INCONCLUSIVE", res.Decision)
	}
}

func TestLaneMArchiveDeleteConfirmedAsDelete(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var archived atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			archived.Store(true)
			_, _ = w.Write([]byte(`{"archived":true}`))
			return
		}
		if archived.Load() {
			_, _ = w.Write([]byte(`{"id":1234567890123456789,"body":"` + marker +
				`","is_archived":true,"archived_at":"2026-12-31T10:00:00Z"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":1234567890123456789,"body":"` + marker + `","is_archived":false}`))
	}))
	defer srv.Close()
	alice, bob := laneMIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1234567890123456789"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1234567890123456789"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || res.Decision.Class != oracle.ClassObjectDelete {
		t.Fatalf("archive delete decision = %+v, want CONFIRMED object_delete", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("soft-deleted canary cleanup not verified: %s", res.CleanupDetail)
	}
}

func TestLaneMNestedArchivedBaselineSendsNoWrite(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"item":{"meta":{"body":"` + marker +
			`"},"archived_at":"2026-12-31T09:00:00Z"}}`))
	}))
	defer srv.Close()
	alice, bob := laneMIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 0 || res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("nested archived baseline: writes=%d decision=%+v", writes.Load(), res.Decision)
	}
}

func TestLaneMForeignUnderscoreIDFieldRefused(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"42","body":"` + marker + `"}`))
	}))
	defer srv.Close()
	alice, bob := laneMIdentities()
	_, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read: models.Exchange{Method: "GET", URL: srv.URL + "/notes/42"},
		Write: models.Exchange{Method: "POST", URL: srv.URL + "/graphql",
			RequestBody: `{"query":"mutation{deleteNote}","variables":{"note_id":999,"ref":42}}`},
	})
	if err == nil || posts.Load() != 0 {
		t.Fatalf("foreign note_id write sent: err=%v posts=%d", err, posts.Load())
	}
}

func TestLaneMDiscardedAndArraySoftDeleteBaseline(t *testing.T) {
	for _, shape := range []string{
		`{"id":"42","body":"%s","discarded_at":"2026-12-31T00:00:00Z"}`,
		`{"id":"42","body":"%s","removed_at":"2026-12-31T00:00:00Z"}`,
		`{"id":"42","body":"%s","trashed":true}`,
		`[{"id":"42","body":"%s","deleted_at":"2026-12-31T00:00:00Z"}]`,
	} {
		marker, err := canary.Mint()
		if err != nil {
			t.Fatal(err)
		}
		var writes atomic.Int32
		body := fmt.Sprintf(shape, marker)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writes.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		alice, bob := laneMIdentities()
		res, err := Run(context.Background(), Input{
			Engine: engine(), Owner: alice, As: bob, Marker: marker,
			Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/42"},
			Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/42"},
		})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if writes.Load() != 0 || res.Decision.Verdict == oracle.Confirmed {
			t.Fatalf("shape %s: writes=%d decision=%+v", shape, writes.Load(), res.Decision)
		}
	}
}

func TestLaneMFloatSnowflakeNeighbourRefused(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":9007199254740993.0,"body":"note ` + marker + `"}`))
	}))
	defer srv.Close()
	alice, bob := laneMIdentities()
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/9007199254740992"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/9007199254740992"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 0 || res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("float neighbour: writes=%d decision=%+v", writes.Load(), res.Decision)
	}
}

func TestLaneMArchiveSpellingsZeroTimeUnicodeIDWave2(t *testing.T) {
	marker := "lane-m-marker-value"
	snapOf := func(body string) oracle.Snapshot {
		return snapshotFrom(replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: body}}, marker)
	}
	for _, body := range []string{
		`{"id":7,"body":"` + marker + `","status":"archived"}`,
		`{"id":7,"body":"` + marker + `","archived":true}`,
		`{"id":7,"body":"` + marker + `","is_archived":"on"}`,
		`{"id":7,"body":"` + marker + `","archived_at":true}`,
	} {
		if s := snapOf(body); !s.SoftDeleted {
			t.Fatalf("%s SoftDeleted=false, want true", body)
		}
	}
	for _, body := range []string{
		`{"id":7,"body":"` + marker + `","archived_at":"0001-01-01T00:00:00Z"}`,
		`{"id":7,"body":"` + marker + `","archived_at":"1970-01-01T00:00:00Z"}`,
		`{"id":7,"body":"` + marker + `","deleted_by":-1}`,
		`{"id":7,"body":"` + marker + `","deleted_by":"-1"}`,
	} {
		if s := snapOf(body); s.SoftDeleted {
			t.Fatalf("%s SoftDeleted=true, want false (sentinel)", body)
		}
	}
	if !bodyNamesForeignID(`{"variables":{"\u0069d":999}}`, "42") {
		t.Fatal("unicode-escaped id key evaded foreign-id binding")
	}
	if bodyNamesForeignID(`{"variables":{"\u0069d":42}}`, "42") {
		t.Fatal("unicode-escaped own id flagged foreign")
	}
}
